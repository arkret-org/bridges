use super::*;

impl ManagedDeviceRuntime {
    pub(super) async fn reply_record(
        &self,
        ticket: &NativeReplyTicket,
    ) -> Result<Option<(String, ReplyRecord)>> {
        let store = self.store.clone();
        let key = ticket.key.clone();
        let raw = run_blocking(move || store.load(&key)).await?;
        raw.map(|raw| {
            let record: ReplyRecord = self.store.open(&ticket.key, &raw)?;
            if record.input_digest != ticket.input_digest {
                return Err(invalid(
                    "native reply input already binds another processing intent",
                ));
            }
            Ok((raw, record))
        })
        .transpose()
    }

    pub(super) async fn save_reply(
        &self,
        ticket: &NativeReplyTicket,
        previous: Option<String>,
        phase: ReplyPhase,
    ) -> Result<bool> {
        let record = ReplyRecord {
            input_digest: ticket.input_digest.clone(),
            source: ticket.source.as_deref().cloned(),
            phase,
        };
        let encrypted = self.store.seal(&ticket.key, &record)?;
        self.cas(&ticket.key, previous, encrypted).await
    }

    pub(super) async fn retained_reply_records(&self) -> Result<Vec<(String, ReplyRecord)>> {
        let store = self.store.clone();

        run_blocking(move || {
            store
                .entries_with_prefix("managed-native-reply/v1/")?
                .into_iter()
                .map(|(key, raw)| {
                    let record: ReplyRecord = store.open(&key, &raw)?;
                    Ok((key, record))
                })
                .collect::<Result<Vec<_>>>()
        })
        .await
    }
}
