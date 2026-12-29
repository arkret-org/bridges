//! A live delivery has an owner. A completed one only has a retention deadline.
//! No connection or SQL transaction spans vendor or Station I/O.
use diesel::dsl::sql;
use diesel::sql_types::BigInt;

use super::schema::webhook_replay_guard::dsl;
use super::*;

pub enum DeliveryClaim {
    Completed,
    Busy,
    Acquired(DeliveryLease),
}

pub struct DeliveryLease {
    key: String,
    owner: String,
    db: Arc<DatabaseManager>,
}

const LEASE_SECONDS: i64 = 90;

// All replicas must use the same clock for takeover and fencing.
#[cfg(feature = "sqlite")]
pub(super) const CLOCK: &str = "CAST(strftime('%s', 'now') AS BIGINT)";
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
pub(super) const CLOCK: &str = "CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp())) AS BIGINT)";

impl DatabaseManager {
    pub(crate) async fn validate_delivery_schema(&self) -> Result<()> {
        dsl::webhook_replay_guard
            .select(dsl::lease_owner)
            .limit(0)
            .load::<Option<String>>(&mut self.queries())
            .await
            .map_err(|_| {
                BridgeError::Database(
                    "check webhook_replay_guard.lease_owner and access against the runtime schema"
                        .into(),
                )
            })?;
        Ok(())
    }
}

impl DbReplayGuardStore {
    pub async fn claim_delivery(&self, key: &str) -> Result<DeliveryClaim> {
        if key.trim().is_empty() {
            return Err(BridgeError::Runtime("empty delivery key".into()));
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| BridgeError::Runtime(e.to_string()))?;
        let owner = hex::encode(random);
        let mut conn = self.db.queries();
        let deadline = || sql::<BigInt>(CLOCK) + LEASE_SECONDS;
        let claim = diesel::insert_into(dsl::webhook_replay_guard)
            .values((
                dsl::replay_key.eq(key),
                dsl::lease_owner.eq(Some(&owner)),
                dsl::expires_at.eq(deadline()),
            ))
            .on_conflict(dsl::replay_key)
            .do_update()
            .set((
                dsl::lease_owner.eq(Some(&owner)),
                dsl::expires_at.eq(deadline()),
            ));
        if diesel::query_dsl::methods::FilterDsl::filter(
            claim,
            dsl::expires_at.le(sql::<BigInt>(CLOCK)),
        )
        .execute(&mut conn)
        .await?
            == 1
        {
            return Ok(DeliveryClaim::Acquired(DeliveryLease {
                key: key.into(),
                owner,
                db: self.db.clone(),
            }));
        }
        let done = dsl::webhook_replay_guard
            .filter(dsl::replay_key.eq(key))
            .filter(dsl::lease_owner.is_null())
            .filter(dsl::expires_at.gt(sql::<BigInt>(CLOCK)))
            .select(dsl::replay_key)
            .first::<String>(&mut conn)
            .await
            .optional()?;
        Ok(if done.is_some() {
            DeliveryClaim::Completed
        } else {
            DeliveryClaim::Busy
        })
    }
}

impl DeliveryLease {
    pub const RENEW_AFTER: Duration = Duration::from_secs(LEASE_SECONDS as u64 / 3);

    pub async fn renew(&self) -> Result<bool> {
        self.update(Some(&self.owner), LEASE_SECONDS).await
    }

    pub async fn settle(self, completed_ttl: Option<i64>) -> Result<bool> {
        if let Some(ttl) = completed_ttl {
            return self.update(None, ttl.max(1)).await;
        }
        let removed = diesel::delete(
            dsl::webhook_replay_guard
                .filter(dsl::replay_key.eq(&self.key))
                .filter(dsl::lease_owner.eq(&self.owner)),
        )
        .execute(&mut self.db.queries())
        .await?;
        Ok(removed == 1)
    }

    async fn update(&self, owner: Option<&str>, ttl: i64) -> Result<bool> {
        let changed = diesel::update(
            dsl::webhook_replay_guard
                .filter(dsl::replay_key.eq(&self.key))
                .filter(dsl::lease_owner.eq(&self.owner))
                .filter(dsl::expires_at.gt(sql::<BigInt>(CLOCK))),
        )
        .set((
            dsl::lease_owner.eq(owner),
            dsl::expires_at.eq(sql::<BigInt>(CLOCK) + ttl),
        ))
        .execute(&mut self.db.queries())
        .await?;
        Ok(changed == 1)
    }
}

#[cfg(all(test, any(feature = "managed-authoring", feature = "postgres")))]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn missing_lease_column_fails_at_startup() {
        let db = DatabaseManager::connect(&DatabaseConfig {
            url: ":memory:".into(),
            pool_size: 1,
        })
        .unwrap();
        diesel::sql_query("CREATE TABLE webhook_replay_guard (replay_key TEXT PRIMARY KEY, expires_at BIGINT NOT NULL)")
            .execute(&mut db.queries()).await.unwrap();
        assert!(
            db.validate_delivery_schema()
                .await
                .unwrap_err()
                .to_string()
                .contains("lease_owner")
        );
    }

    #[tokio::test]
    async fn replica_lease_retries_expires_and_fences_stale_writers() {
        #[cfg(feature = "sqlite")]
        let dir = tempfile::tempdir().unwrap();
        #[cfg(feature = "sqlite")]
        let url = dir.path().join("lease.sqlite").display().to_string();
        #[cfg(not(feature = "sqlite"))]
        let url = std::env::var("BRIDGES_TEST_DATABASE_URL").unwrap();
        let open = || {
            Arc::new(
                DatabaseManager::connect(&DatabaseConfig {
                    url: url.clone(),
                    pool_size: 1,
                })
                .unwrap(),
            )
        };
        let db = open();
        db.run_migrations(MIGRATIONS).unwrap();
        db.validate_delivery_schema().await.unwrap();
        let one = DbReplayGuardStore::new(db.clone());
        let two = DbReplayGuardStore::new(open());
        let key = format!("replica-{}", std::process::id());
        let (left, right) = tokio::join!(one.claim_delivery(&key), two.claim_delivery(&key));
        let first = match (left.unwrap(), right.unwrap()) {
            (DeliveryClaim::Acquired(lease), DeliveryClaim::Busy)
            | (DeliveryClaim::Busy, DeliveryClaim::Acquired(lease)) => lease,
            _ => panic!("exactly one replica must own the delivery"),
        };
        assert!(first.renew().await.unwrap());
        assert!(!one.contains(&key).unwrap());
        diesel::update(dsl::webhook_replay_guard.filter(dsl::replay_key.eq(&key)))
            .set(dsl::expires_at.eq(0_i64))
            .execute(&mut db.queries())
            .await
            .unwrap();
        let DeliveryClaim::Acquired(second) = two.claim_delivery(&key).await.unwrap() else {
            panic!()
        };
        assert!(!first.renew().await.unwrap());
        assert!(!first.settle(Some(60)).await.unwrap());
        assert!(second.settle(None).await.unwrap());
        let DeliveryClaim::Acquired(last) = one.claim_delivery(&key).await.unwrap() else {
            panic!()
        };
        assert!(last.settle(Some(60)).await.unwrap());
        assert!(matches!(
            two.claim_delivery(&key).await.unwrap(),
            DeliveryClaim::Completed
        ));
    }
}
