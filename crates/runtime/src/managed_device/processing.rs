//! Encrypted, at-most-once external processing of an accepted native input.
//! An unknown provider result is never retried as a fresh model request.

use super::*;

#[derive(Clone)]
pub struct NativeReplyTicket {
    key: String,
    input_digest: String,
    source: Option<Arc<ReplySource>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplySource {
    actor_id: ActorId,
    content: NativeContent,
    processing_binding: serde_json::Value,
}

/// Durable model output waiting for publication, independently of input ACK.
pub struct PendingNativeReply {
    pub ticket: NativeReplyTicket,
    pub recipient: NativeContentRecipient,
    pub content: NativeContent,
    pub processing_binding: serde_json::Value,
    pub text: String,
}

#[cfg(test)]
mod tests;

pub struct NativeReplyClaim {
    ticket: NativeReplyTicket,
    owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeReplyPreparation {
    Ready,
    InFlight,
    UnknownSettled,
    OutputRetained(String),
    Published(arkret::EventId),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyRecord {
    input_digest: String,
    source: Option<ReplySource>,
    phase: ReplyPhase,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ReplyPhase {
    Ready,
    Started {
        owner: String,
        expires_at: Timestamp,
        request_digest: String,
    },
    UnknownSettled,
    Output {
        owner: String,
        text: String,
    },
    Published {
        event_id: arkret::EventId,
    },
}

impl ManagedDeviceRuntime {
    /// The receiving identity and original Event fix the slot. Changing model
    /// settings or plaintext cannot silently turn the same input into new work.
    pub async fn prepare_native_reply<E: Serialize>(
        &self,
        recipient: &NativeContentRecipient,
        content: &NativeContent,
        processing_binding: &E,
    ) -> Result<(NativeReplyTicket, NativeReplyPreparation)> {
        recipient.check_content(content)?;
        if recipient.scope() != &content.original().event.scope_ref {
            return Err(invalid("native reply source has another scope"));
        }
        let original = self
            .authoring
            .managed_creation(recipient.actor_id())
            .await?;
        let creation = crate::managed_authoring::creation_payload(&original.event)?;
        if creation.actor_role != arkret::RealmActorCreatePayloadActorRole::Bot {
            return Err(invalid("native model replies require a managed Bot"));
        }
        let ticket = NativeReplyTicket {
            key: format!(
                "managed-native-reply/v1/{}",
                canonical_sha256(&(recipient.actor_id(), &content.original().event.event_id))?
            ),
            input_digest: canonical_sha256(&(
                recipient.actor_id(),
                content.original(),
                content.message(),
                processing_binding,
            ))?,
            source: Some(Arc::new(ReplySource {
                actor_id: recipient.actor_id().clone(),
                content: content.without_attachment_bytes(),
                processing_binding: serde_json::to_value(processing_binding)?,
            })),
        };
        for _ in 0..8 {
            if let Some((raw, record)) = self.reply_record(&ticket).await? {
                let state = match record.phase {
                    ReplyPhase::Ready => NativeReplyPreparation::Ready,
                    ReplyPhase::Started { expires_at, .. }
                        if expires_at > arkret_canonical::Timestamp::now() =>
                    {
                        NativeReplyPreparation::InFlight
                    }
                    ReplyPhase::Started { .. } => {
                        if !self
                            .save_reply(&ticket, Some(raw), ReplyPhase::UnknownSettled)
                            .await?
                        {
                            continue;
                        }
                        NativeReplyPreparation::UnknownSettled
                    }
                    ReplyPhase::UnknownSettled => NativeReplyPreparation::UnknownSettled,
                    ReplyPhase::Output { text, .. } => NativeReplyPreparation::OutputRetained(text),
                    ReplyPhase::Published { event_id } => {
                        NativeReplyPreparation::Published(event_id)
                    }
                };
                return Ok((ticket, state));
            }
            if self.save_reply(&ticket, None, ReplyPhase::Ready).await? {
                return Ok((ticket, NativeReplyPreparation::Ready));
            }
        }
        Err(invalid("native reply preparation contended"))
    }

    /// Rebuild only source-reading capabilities; publishing still performs all
    /// current Device, membership, grant and MLS gates. No provider claim is made.
    pub async fn pending_native_reply_outputs(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<Vec<PendingNativeReply>> {
        reader.check_device(device)?;
        let records = self.retained_reply_records().await?;
        let mut pending = Vec::new();
        for (key, record) in records {
            let ReplyPhase::Output { text, .. } = record.phase else {
                continue;
            };
            let source = record
                .source
                .ok_or_else(|| invalid("native output source missing"))?;
            if source.actor_id != device.actor_id
                || source.content.original().event.scope_ref != device.effective_scope
            {
                continue;
            }
            let expected_key = format!(
                "managed-native-reply/v1/{}",
                canonical_sha256(&(&source.actor_id, &source.content.original().event.event_id,))?
            );
            if key != expected_key
                || record.input_digest
                    != canonical_sha256(&(
                        &source.actor_id,
                        source.content.original(),
                        source.content.message(),
                        &source.processing_binding,
                    ))?
            {
                return Err(invalid("native output differs from its frozen source"));
            }
            let recipient = NativeContentRecipient::new(device, reader, &source.content)?;
            pending.push(PendingNativeReply {
                ticket: NativeReplyTicket {
                    key,
                    input_digest: record.input_digest,
                    source: Some(Arc::new(source.clone())),
                },
                recipient,
                content: source.content,
                processing_binding: source.processing_binding,
                text,
            });
        }
        reader.check_device(device)?;
        Ok(pending)
    }

    /// Called by the actual provider transport immediately before IO. The fixed
    /// deadline bounds the owner; expiry settles Unknown without another call.
    pub async fn claim_native_reply<E: Serialize>(
        &self,
        ticket: &NativeReplyTicket,
        provider_request: &E,
    ) -> Result<Option<NativeReplyClaim>> {
        for _ in 0..8 {
            let (raw, record) = self
                .reply_record(ticket)
                .await?
                .ok_or_else(|| invalid("native reply intent missing"))?;
            if !matches!(record.phase, ReplyPhase::Ready) {
                return Ok(None);
            }
            let owner = crate::realm_governance::nonce()?.to_string();
            let phase = ReplyPhase::Started {
                owner: owner.clone(),
                expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
                request_digest: canonical_sha256(provider_request)?,
            };
            if self.save_reply(ticket, Some(raw), phase).await? {
                return Ok(Some(NativeReplyClaim {
                    ticket: ticket.clone(),
                    owner,
                }));
            }
        }
        Err(invalid("native reply provider claim contended"))
    }

    pub async fn retain_native_reply_output(
        &self,
        claim: &NativeReplyClaim,
        text: &str,
    ) -> Result<()> {
        if text.trim().is_empty() || text.len() > 65_536 {
            return Err(invalid("native reply output is empty or too large"));
        }
        for _ in 0..8 {
            let (raw, record) = self
                .reply_record(&claim.ticket)
                .await?
                .ok_or_else(|| invalid("native reply claim missing"))?;
            match record.phase {
                ReplyPhase::Started {
                    owner, expires_at, ..
                } if owner == claim.owner && expires_at > arkret_canonical::Timestamp::now() => {}
                ReplyPhase::Output {
                    owner,
                    text: original,
                } if owner == claim.owner && original == text => return Ok(()),
                _ => return Err(invalid("native reply provider claim is no longer active")),
            }
            if self
                .save_reply(
                    &claim.ticket,
                    Some(raw),
                    ReplyPhase::Output {
                        owner: claim.owner.clone(),
                        text: text.into(),
                    },
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(invalid("native reply output persistence contended"))
    }

    pub async fn finish_native_reply(
        &self,
        ticket: &NativeReplyTicket,
        event_id: &arkret::EventId,
    ) -> Result<()> {
        for _ in 0..8 {
            let (raw, record) = self
                .reply_record(ticket)
                .await?
                .ok_or_else(|| invalid("native reply output missing"))?;
            match record.phase {
                ReplyPhase::Output { .. } => {}
                ReplyPhase::Published { event_id: original } if &original == event_id => {
                    return Ok(());
                }
                _ => {
                    return Err(invalid(
                        "native reply has no retained output for this publication",
                    ));
                }
            }
            if self
                .save_reply(
                    ticket,
                    Some(raw),
                    ReplyPhase::Published {
                        event_id: event_id.clone(),
                    },
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(invalid("native reply completion contended"))
    }
}

mod checkpoint;

impl crate::managed_actor_authoring::DeviceValue for ReplyRecord {
    const PREFIX: &'static str = "managed-native-reply/v1/";
}
