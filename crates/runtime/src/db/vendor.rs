use super::*;

impl TokenStore for DbTokenStore {
    fn claim(&self, key: &str) -> Result<TokenClaim> {
        self.db.block_on(async {
            use schema::token_cache::dsl;
            let mut conn = self.db.queries();
            let now = now_ts();
            let mut raw = [0_u8; 16];
            getrandom::fill(&mut raw).map_err(|e| BridgeError::Runtime(e.to_string()))?;
            let owner = hex::encode(raw);
            let claim = diesel::insert_into(dsl::token_cache)
                .values((
                    dsl::cache_key.eq(key),
                    dsl::token_value.eq(""),
                    dsl::expires_at.eq(0_i64),
                    dsl::refresh_owner.eq(Some(&owner)),
                    dsl::refresh_until.eq(now + 60),
                ))
                .on_conflict(dsl::cache_key)
                .do_update()
                .set((
                    dsl::refresh_owner.eq(Some(&owner)),
                    dsl::refresh_until.eq(now + 60),
                ));
            let available = dsl::expires_at
                .le(now)
                .and(dsl::refresh_until.le(now))
                .and(dsl::retry_at.le(now));
            if diesel::query_dsl::methods::FilterDsl::filter(claim, available)
                .execute(&mut conn)
                .await?
                == 1
            {
                return Ok(TokenClaim::Refresh(owner));
            }
            let row = dsl::token_cache
                .filter(dsl::cache_key.eq(key))
                .select((dsl::token_value, dsl::expires_at, dsl::retry_at))
                .first::<(String, i64, i64)>(&mut conn)
                .await
                .optional()?;
            match row {
                Some((token, expiry, _)) if expiry > now_ts() => Ok(TokenClaim::Fresh(token)),
                Some((_, _, retry)) if retry > now => Err(BridgeError::RateLimited(Some(
                    Duration::from_secs((retry - now) as u64),
                ))),
                _ => Ok(TokenClaim::Busy),
            }
        })
    }
    fn finish(
        &self,
        key: &str,
        owner: &str,
        token: Option<&str>,
        expires_at: i64,
        retry_at: i64,
    ) -> Result<()> {
        self.db.block_on(async {
            use schema::token_cache::dsl;
            let now = now_ts();
            if token.is_some() && expires_at <= now {
                return Err(BridgeError::NotSent(
                    "vendor token expired during refresh".into(),
                ));
            }
            let changed = diesel::update(
                dsl::token_cache
                    .filter(dsl::cache_key.eq(key))
                    .filter(dsl::refresh_owner.eq(Some(owner)))
                    .filter(dsl::refresh_until.gt(now)),
            )
            .set((
                dsl::token_value.eq(token.unwrap_or_default()),
                dsl::expires_at.eq(expires_at),
                dsl::refresh_owner.eq(None::<String>),
                dsl::refresh_until.eq(0_i64),
                dsl::retry_at.eq(retry_at),
            ))
            .execute(&mut self.db.queries())
            .await?;
            if changed != 1 {
                return Err(BridgeError::NotSent("vendor refresh lease expired".into()));
            }
            Ok(())
        })
    }
}

impl DatabaseManager {
    /// Check all applicable scopes without holding a connection while the vendor runs.
    pub async fn vendor_ready(&self, keys: &[String]) -> Result<()> {
        use schema::vendor_cooldowns::dsl;
        let until = dsl::vendor_cooldowns
            .filter(dsl::bucket.eq_any(keys))
            .select(diesel::dsl::max(dsl::until_ms))
            .first::<Option<i64>>(&mut self.queries())
            .await?;
        let now = arkret_canonical::Timestamp::now().as_millisecond();
        if let Some(end) = until.filter(|end| *end > now) {
            return Err(BridgeError::RateLimited(Some(Duration::from_millis(
                (end - now) as u64,
            ))));
        }
        Ok(())
    }
    pub async fn defer_vendor(&self, key: &str, delay: Duration) -> Result<()> {
        use schema::vendor_cooldowns::dsl;
        let until = arkret_canonical::Timestamp::now()
            .as_millisecond()
            .saturating_add(delay.as_millis().min(i64::MAX as u128) as i64)
            .saturating_add(1);
        let write = diesel::insert_into(dsl::vendor_cooldowns)
            .values((dsl::bucket.eq(key), dsl::until_ms.eq(until)))
            .on_conflict(dsl::bucket)
            .do_update()
            .set(dsl::until_ms.eq(until));
        diesel::query_dsl::methods::FilterDsl::filter(write, dsl::until_ms.lt(until))
            .execute(&mut self.queries())
            .await?;
        Ok(())
    }
}
