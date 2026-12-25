use super::*;

impl MessageStore {
    // The generation fences delayed completions. Only an explicit retry
    // disposition lets another consumer acquire this event for a new send.
    pub(crate) async fn claim_outbound(
        &self,
        channel: &MessageChannel,
        event: &str,
        realm: &str,
        sender: &str,
        parent: Option<&str>,
    ) -> Result<Claim> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let key = (
            &channel.protocol,
            &channel.external_instance_id,
            &channel.external_location_id,
            event,
        );
        let inserted = diesel::insert_into(dsl::outbound_intents)
            .values((
                dsl::protocol.eq(&channel.protocol),
                dsl::instance_id.eq(&channel.external_instance_id),
                dsl::app_channel_id.eq(&channel.external_location_id),
                dsl::event_id.eq(event),
                dsl::created_at.eq(now_ts()),
                dsl::disposition.eq("sending"),
                dsl::origin_realm.eq(realm),
                dsl::origin_sender.eq(sender),
                dsl::reply_to_id.eq(parent),
            ))
            .on_conflict_do_nothing()
            .execute(&mut conn)
            .await?;
        if inserted == 1 {
            return Ok(Claim::Send(1));
        }
        let (attempt, state, receipt, stored_realm, stored_sender, started, stored_parent) =
            dsl::outbound_intents
                .find(key)
                .select((
                    dsl::attempt,
                    dsl::disposition,
                    dsl::receipt,
                    dsl::origin_realm,
                    dsl::origin_sender,
                    dsl::created_at,
                    dsl::reply_to_id,
                ))
                .first::<(
                    i64,
                    String,
                    Option<String>,
                    String,
                    String,
                    i64,
                    Option<String>,
                )>(&mut conn)
                .await?;
        if stored_realm != realm || stored_sender != sender || stored_parent.as_deref() != parent {
            return Err(BridgeError::Database("outbound identity conflict".into()));
        }
        match state.as_str() {
            "retry" => {
                let next = attempt
                    .checked_add(1)
                    .ok_or_else(|| BridgeError::Database("outbound generation exhausted".into()))?;
                let changed = diesel::update(
                    dsl::outbound_intents
                        .find(key)
                        .filter(dsl::attempt.eq(attempt))
                        .filter(dsl::disposition.eq("retry")),
                )
                .set((
                    dsl::attempt.eq(next),
                    dsl::disposition.eq("sending"),
                    dsl::created_at.eq(now_ts()),
                ))
                .execute(&mut conn)
                .await?;
                if changed == 1 {
                    Ok(Claim::Send(next))
                } else {
                    Err(BridgeError::Database("concurrent outbound retry".into()))
                }
            }
            "accepted" => receipt
                .map(Claim::Accepted)
                .ok_or_else(|| BridgeError::Database("missing accepted receipt".into())),
            "unmapped" => Ok(Claim::Unmapped),
            "rejected" => Ok(Claim::Rejected),
            "authentication" => Ok(Claim::Authentication),
            "sending" => {
                // A parallel consumer must not acknowledge an active attempt.
                // After a crash fence this generation and quarantine it.
                if now_ts().saturating_sub(started) <= SEND_TIMEOUT.as_secs() as i64 + 30 {
                    return Err(BridgeError::Database(
                        "outbound attempt still running".into(),
                    ));
                }
                drop(conn);
                self.complete_outbound(channel, event, attempt, "unknown", None)
                    .await?;
                Ok(Claim::Unknown)
            }
            "unknown" => Ok(Claim::Unknown),
            _ => Err(BridgeError::Database("unknown outbound disposition".into())),
        }
    }

    pub(crate) async fn complete_outbound(
        &self,
        channel: &MessageChannel,
        event: &str,
        attempt: i64,
        state: &str,
        receipt: Option<&str>,
    ) -> Result<()> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let changed = diesel::update(
            dsl::outbound_intents
                .find((
                    &channel.protocol,
                    &channel.external_instance_id,
                    &channel.external_location_id,
                    event,
                ))
                .filter(dsl::attempt.eq(attempt))
                .filter(dsl::disposition.eq("sending")),
        )
        .set((dsl::disposition.eq(state), dsl::receipt.eq(receipt)))
        .execute(&mut conn)
        .await?;
        if changed != 1 {
            return Err(BridgeError::Database("stale outbound completion".into()));
        }
        Ok(())
    }

    /// Offline only. A receipt is persisted before mapping so repeating this
    /// operation after a crash repairs the mapping without sending again.
    pub(crate) async fn reconcile(
        self: Arc<Self>,
        channel: MessageChannel,
        event: &str,
        attempt: i64,
        receipt: Option<&str>,
    ) -> Result<()> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let key = (
            &channel.protocol,
            &channel.external_instance_id,
            &channel.external_location_id,
            event,
        );
        let (realm, sender, state, prior, parent) = dsl::outbound_intents
            .find(key)
            .filter(dsl::attempt.eq(attempt))
            .select((
                dsl::origin_realm,
                dsl::origin_sender,
                dsl::disposition,
                dsl::receipt,
                dsl::reply_to_id,
            ))
            .first::<(String, String, String, Option<String>, Option<String>)>(&mut conn)
            .await?;
        if state == "unmapped" && receipt.is_none() {
            return Err(BridgeError::Config(
                "acknowledged send requires a receipt".into(),
            ));
        }

        if matches!(state.as_str(), "unknown" | "unmapped") {
            let changed = diesel::update(
                dsl::outbound_intents
                    .find(key)
                    .filter(dsl::attempt.eq(attempt))
                    .filter(dsl::disposition.eq(&state)),
            )
            .set((
                dsl::disposition.eq(if receipt.is_some() {
                    "accepted"
                } else {
                    "rejected"
                }),
                dsl::receipt.eq(receipt),
            ))
            .execute(&mut conn)
            .await?;
            if changed != 1 {
                return Err(BridgeError::Database("concurrent reconciliation".into()));
            }
        } else if state != "accepted" || receipt.is_none() || prior.as_deref() != receipt {
            return Err(BridgeError::Config(
                "intent is not reconcilable with this decision".into(),
            ));
        }
        drop(conn);
        if let Some(id) = receipt {
            self.record_message_async(
                channel,
                serde_json::from_str(id)?,
                sender,
                event.to_owned(),
                realm,
                parent,
            )
            .await?;
        }
        Ok(())
    }
}
