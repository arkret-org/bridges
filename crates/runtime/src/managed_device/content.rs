//! Private content delivery retains the signed original separately from plaintext.
use arkret::EventPayloadExt as _;
use arkret::mls::ArkretMlsGroup;
use arkret_models_collaboration::events_payloads::{
    MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE, MESSAGE_METADATA_MLS_CONTENT_TYPE, MessageCreatePayload,
};

use super::*;
mod reactions;
pub(super) use reactions::ActiveReaction;

/// A local decrypted view, never a rewritten or newly signed protocol Event.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeContent {
    original: arkret::CommittedEventFullView,
    #[serde(deserialize_with = "restore_decrypted_message")]
    message: Option<MessageCreatePayload>,
    #[serde(deserialize_with = "restore_decrypted_revision")]
    revised_content: Option<arkret::ContentBlock>,
    reaction: Option<reactions::Projection>,
    // Retain only the authenticated message and its descriptors in the
    // receive checkpoint. Each attempt opens authorized Blob bytes anew.
    #[serde(skip)]
    attachments: std::collections::BTreeMap<String, VerifiedMedia>,
}

fn validate_opened_block(block: &arkret::ContentBlock) -> Result<()> {
    block.validate_media_carrier(true)?;
    arkret_models_collaboration::events_payloads::validate_content_block(&block.to_value()?)
        .map_err(invalid)
}

fn restore_decrypted_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<arkret::ContentBlock>, D::Error> {
    use serde::de::Error as _;
    let block = Option::<arkret::ContentBlock>::deserialize(deserializer)?;
    if let Some(content) = &block {
        validate_opened_block(content).map_err(D::Error::custom)?;
        if content.kind != arkret::ContentBlockKind::Text {
            return Err(D::Error::custom(
                "adapter cannot replace media in a text edit",
            ));
        }
    }
    Ok(block)
}

// A checkpoint stores the opened MLS block, not a plaintext wire Message.
// Decode the registered protected block separately from its routing fields.
fn restore_decrypted_message<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<MessageCreatePayload>, D::Error> {
    use serde::de::Error as _;
    let Some(mut fields) =
        Option::<serde_json::Map<String, serde_json::Value>>::deserialize(deserializer)?
    else {
        return Ok(None);
    };
    let content = fields
        .remove("content")
        .ok_or_else(|| D::Error::missing_field("content"))?;
    let block = arkret::ContentBlock::from_value(content).map_err(D::Error::custom)?;
    validate_opened_block(&block).map_err(D::Error::custom)?;
    let mut message: MessageCreatePayload =
        serde_json::from_value(serde_json::Value::Object(fields)).map_err(D::Error::custom)?;
    if message.encrypted_content.is_some() || message.encrypted_metadata.is_some() {
        return Err(D::Error::custom(
            "checkpoint mixes opened and sealed payloads",
        ));
    }
    message.content = Some(block);
    Ok(Some(message))
}

impl NativeContent {
    pub fn ghost_mentions(&self) -> Result<Vec<arkret_wire::GhostActorId>> {
        use arkret_models_collaboration::events_payloads::{
            MentionNode, RealmMentionSubject, parse_mention_node,
        };
        let Some(content) = self.message().and_then(|m| m.content.as_ref()) else {
            return Ok(Vec::new());
        };
        let mut result = Vec::new();
        // Do not recursively interpret arbitrary extension objects as pings.
        // Only a Content Block's canonical direct mention array is actionable.
        let mut blocks = vec![content];
        while let Some(block) = blocks.pop() {
            blocks.extend(block.parts.iter().rev());
            let Some(entries) = block.extra.get("mentions") else {
                continue;
            };
            for entry in entries
                .as_array()
                .ok_or_else(|| invalid("invalid mention list"))?
            {
                if let MentionNode::RealmMention(node) =
                    parse_mention_node(entry).map_err(|e| invalid(e.to_string()))?
                    && let RealmMentionSubject::Ghost { realm_ghost_id } = node.subject_actor_id
                {
                    let actor = arkret_wire::GhostActorId::new(realm_ghost_id);
                    if !result.contains(&actor) {
                        result.push(actor);
                    }
                }
            }
        }
        Ok(result)
    }

    pub fn with_ghost_mentions(
        block: arkret::ContentBlock,
        actors: Vec<arkret_wire::GhostActorId>,
    ) -> Result<arkret::ContentBlock> {
        use arkret_models_collaboration::events_payloads::{MentionNode, RealmMention};
        if actors.is_empty() {
            return Ok(block);
        }
        Ok(block.with_direct_mention_nodes(
            actors
                .into_iter()
                .map(|actor| {
                    MentionNode::RealmMention(RealmMention::ghost(actor.realm_ghost_id().clone()))
                })
                .collect(),
        )?)
    }

    pub fn original(&self) -> &arkret::CommittedEventFullView {
        &self.original
    }

    pub fn message(&self) -> Option<&MessageCreatePayload> {
        self.message.as_ref()
    }

    pub fn revised_content(&self) -> Option<&arkret::ContentBlock> {
        self.revised_content.as_ref()
    }

    pub fn attachment_data(&self, reference: &str) -> Option<VerifiedMedia> {
        self.attachments.get(reference).cloned()
    }

    pub(super) fn without_attachment_bytes(&self) -> Self {
        let mut view = self.clone();
        view.attachments.clear();
        view
    }

    pub(super) async fn open_attachments(
        &mut self,
        runtime: &ManagedDeviceRuntime,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        accepted: &arkret::CommittedEventFullView,
        group: &ArkretMlsGroup,
    ) -> Result<()> {
        let Some(content) = self
            .message
            .as_ref()
            .and_then(|message| message.content.as_ref())
        else {
            return Ok(());
        };
        content.validate_media_carrier(true)?;
        let descriptors = content.encrypted_attachments()?;
        let mut total = 0u64;
        for descriptor in &descriptors {
            total = total
                .checked_add(descriptor.size_bytes())
                .ok_or_else(|| invalid("attachment size overflow"))?;
            if total > super::attachment::MAX_ATTACHMENT_BYTES as u64 {
                return Err(invalid("message attachments exceed local delivery budget"));
            }
        }
        if descriptors.is_empty() {
            return Ok(());
        }
        let budget = super::media::MediaBudget::reserve(total as usize).await?;
        for descriptor in descriptors {
            let plaintext = runtime
                .decrypt_attachment(device, reader, &descriptor, accepted, group, budget.clone())
                .await?;
            self.attachments
                .insert(descriptor.blob_ref().to_string(), plaintext);
        }
        Ok(())
    }

    pub(super) fn decrypt(
        original: &arkret::CommittedEventFullView,
        accepted: &arkret::CommittedEventFullView,
        group: &mut ArkretMlsGroup,
        root_context: &arkret_models_crypto::ContentRootContext,
        reactions: &mut Vec<ActiveReaction>,
    ) -> Result<Option<Self>> {
        use arkret::EventKind;
        let event = &original.event;
        let mut message = None;
        let mut revised_content = None;
        let mut reaction = None;
        let is_reaction = matches!(
            event.kind,
            EventKind::ReactionAdd | EventKind::ReactionRemove
        );
        let window = if is_reaction {
            Some(u64::try_from(event.created_at.as_millisecond()).map_err(invalid)? / 3_600_000)
        } else {
            None
        };
        let mut open = |envelope: &arkret::EncryptedEnvelope,
                        content_type: &str|
         -> Result<Vec<u8>> {
            let producer = group.original_content_endpoint(event).map_err(invalid)?;
            let sender = String::from_utf8(arkret::mls_basic_credential_identity(
                event.actual_signer(),
            )?)
            .map_err(|e| invalid(e.to_string()))?;
            if envelope.content_type != content_type
                || envelope.encryption_context.epoch() != group.epoch()
                || envelope.encryption_context.group_state_ref() != &accepted.event.event_id
            {
                return Err(invalid("message differs from its exact accepted MLS base"));
            }
            let header = envelope.reconstruct_pre_encryption_header(
                arkret::EncryptedPayloadScheme::EpochContentAead,
                event.scope_ref.clone(),
                event.kind.as_str(),
                &sender,
                window,
                arkret_models_crypto::EventContentMaterial::from_original(
                    event,
                    envelope,
                    root_context.clone(),
                    producer,
                )?,
            )?;
            let payload =
                arkret::mls::encrypted_envelope_to_payload_with_verified_header(envelope, header)
                    .map_err(|e| invalid(e.to_string()))?;
            group
                .decrypt_payload(&payload)
                .map_err(|e| invalid(e.to_string()))
        };

        if is_reaction {
            let envelope = match event.kind {
                EventKind::ReactionAdd => event.as_reaction_add()?.encrypted_payload,
                _ => event.as_reaction_remove()?.encrypted_payload,
            };
            let bytes = envelope
                .as_ref()
                .map(|v| open(v, "application/json"))
                .transpose()?;
            let Ok(projection) = reactions::project(event, bytes.as_deref(), group, reactions)
            else {
                // An accepted replacement supersedes the prior source even
                // when its plaintext is unsuitable for external delivery.
                if event.kind == EventKind::ReactionAdd {
                    let add = event.as_reaction_add()?;
                    reactions.retain(|entry| {
                        !entry.replaced_by(&event.actor_id, &add.target_ref, &add.key)
                    });
                }
                return Ok(None);
            };
            reaction = Some(projection);
        } else if matches!(
            event.kind,
            EventKind::MessageCreate | EventKind::MessageRevise
        ) {
            let (plaintext, encrypted, metadata) = if event.kind == EventKind::MessageCreate {
                let mut payload = event.as_message_create()?;
                let data = (
                    payload.content.is_some() || payload.metadata.is_some(),
                    payload.encrypted_content.take(),
                    payload.encrypted_metadata.take(),
                );
                message = Some(payload);
                data
            } else {
                let payload = event.as_message_revise()?;
                (
                    payload.content.is_some() || payload.metadata.is_some(),
                    payload.encrypted_content,
                    payload.encrypted_metadata,
                )
            };
            if plaintext {
                return Err(invalid(
                    "activated MLS stream contains plaintext message data",
                ));
            }
            let content_bytes = encrypted
                .as_ref()
                .map(|v| open(v, MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE))
                .transpose()?;
            let metadata_bytes = metadata
                .as_ref()
                .map(|v| open(v, MESSAGE_METADATA_MLS_CONTENT_TYPE))
                .transpose()?;
            // Consume every authenticated envelope before classifying the decoded view.
            let decoded = (|| -> Result<()> {
                let metadata = metadata_bytes
                    .as_deref()
                    .map(serde_json::from_slice)
                    .transpose()?;
                if let Some(message) = &mut message {
                    message.metadata = metadata;
                }
                let Some(bytes) = content_bytes else {
                    return if message.is_none() {
                        Ok(())
                    } else {
                        Err(invalid("message content absent"))
                    };
                };
                let block: arkret::ContentBlock = serde_json::from_slice(&bytes)?;
                validate_opened_block(&block)?;
                let value = block.to_value()?;
                arkret_models_collaboration::events_payloads::validate_mentions_in_realm(
                    &value,
                    &event.require_realm_id()?,
                )
                .map_err(invalid)?;
                if let Some(message) = &mut message {
                    message.content = Some(block);
                } else if block.kind == arkret::ContentBlockKind::Text {
                    revised_content = Some(block);
                } else {
                    return Err(invalid("adapter cannot replace media in a text edit"));
                }
                Ok(())
            })();
            if decoded.is_err() {
                return Ok(None);
            }
        } else if event.kind == EventKind::MessageRedact {
            let target = event.as_message_redact()?.message_id;
            reactions.retain(|entry| entry.target != target.as_str());
        } else {
            return Err(invalid("native message delivery has another Event kind"));
        }
        Ok(Some(Self {
            original: original.clone(),
            message,
            revised_content,
            reaction,
            attachments: Default::default(),
        }))
    }
}

/// The exact receiving Device incarnation. A consumer can retain this lease to
/// recheck source access before handing content to an external processor.
/// It does not authorize publishing a reply or executing on the sender's behalf.
#[derive(Clone)]
pub struct NativeContentRecipient {
    actor_id: ActorId,
    device_id: DeviceId,
    scope: ScopeRef,
    client: arkret::http_client::own_station_device_results::OwnStationDeviceClient,
    original: arkret::CommittedEventFullView,
}

impl NativeContentRecipient {
    pub(super) fn new(
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        content: &NativeContent,
    ) -> Result<Self> {
        reader.check_device(device)?;
        if device.effective_scope != content.original.event.scope_ref {
            return Err(invalid(
                "native content differs from the receiving Device scope",
            ));
        }
        Ok(Self {
            actor_id: device.actor_id.clone(),
            device_id: device.device_id.clone(),
            scope: device.effective_scope.clone(),
            client: reader.client().clone(),
            original: content.original.clone(),
        })
    }

    pub fn actor_id(&self) -> &ActorId {
        &self.actor_id
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }
    pub(super) fn check_content(&self, content: &NativeContent) -> Result<()> {
        self.check_incarnation()?;
        if content.original() != &self.original {
            return Err(invalid(
                "native processing requires the original delivered Event",
            ));
        }
        Ok(())
    }

    /// Local cancellation is synchronous, including cloned leases and late IO.
    pub fn check_incarnation(&self) -> Result<()> {
        self.client.check_context().map_err(Into::into)
    }

    /// Only the selected adapter delta can request disclosure of a cached
    /// add. An exact removal does not grant historical read permission.
    pub async fn reaction_change(
        &self,
        content: &NativeContent,
        single: bool,
    ) -> Result<Option<ReactionChange>> {
        self.check_content(content)?;
        let Some(projection) = content.reaction.as_ref() else {
            return Ok(None);
        };
        let Some(change) = projection.change(single) else {
            return Ok(None);
        };
        if let Some(id) = projection.source(change) {
            let unavailable = || BridgeError::App("reaction source is no longer disclosed".into());
            let response = match self.client.committed_event_get(id).await {
                Err(arkret::http_client::Error::Api {
                    status: 403 | 404 | 410,
                    ..
                }) => return Err(unavailable()),
                result => result?,
            };
            let source = garth::own_station_results::consume_own_station_device_event(
                &self.client,
                id,
                response,
            )
            .await
            .map_err(invalid)?;
            let arkret_wire::CommittedEventView::Full(full) = source.view().map_err(invalid)?
            else {
                return Err(unavailable());
            };
            if &full.event.event_id != id
                || full.event.kind != arkret::EventKind::ReactionAdd
                || full.event.scope_ref != self.scope
                || full.event.as_reaction_add()?.target_ref
                    != self.original.event.as_reaction_remove()?.target_ref
            {
                return Err(invalid(
                    "reaction delivery source differs from its original",
                ));
            }
        }
        self.check_incarnation()?;
        Ok(Some(change))
    }

    /// Re-open the mapped create with the receiving Device. A local message
    /// mapping alone cannot authorize disclosing an edit to a different portal.
    pub async fn check_discussion_target(
        &self,
        target: &arkret::MessageId,
        strand: &str,
    ) -> Result<()> {
        self.check_incarnation()?;
        let event_id = target.event_id();
        let response = garth::own_station_results::consume_own_station_device_event(
            &self.client,
            &event_id,
            self.client.committed_event_get(&event_id).await?,
        )
        .await
        .map_err(|e| invalid(e.to_string()))?;
        let original = &response.full().map_err(|e| invalid(e.to_string()))?.event;
        if original.scope_ref != self.scope || original.kind != arkret::EventKind::MessageCreate {
            return Err(invalid(
                "mutation target is not a visible Message in this Realm",
            ));
        }
        let create = original.as_message_create()?;
        if create.strand_id.as_str() != strand || create.track_name != "discussion" {
            return Err(invalid("mutation target differs from bound discussion"));
        }
        self.check_incarnation()
    }

    /// Only the receiving Device may disclose its active terminal delegations.
    /// A missing row is not evidence of authority, even for a locally authored grant.
    pub(super) async fn current_grants(
        &self,
    ) -> Result<Vec<arkret_models_kernel::governance::grant_constraint::CapabilityGrant>> {
        use arkret_models_kernel::governance::grant_constraint::{
            CapabilityGrant, CapabilitySubject,
        };
        self.check_incarnation()?;
        let response = self
            .client
            .snapshot_head(&arkret::StreamRef::from_scope(&self.scope, None)?)
            .await?;
        let snapshot = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(invalid)?;
        let mut grants = Vec::new();
        for entry in &snapshot.current_state_entries {
            let arkret::CurrentState::Value {
                selector: arkret::CurrentSelector::CapabilityGrant { grant_id },
                value,
                ..
            } = entry
            else {
                continue;
            };
            let grant: CapabilityGrant = serde_json::from_value(value.clone())?;
            if &grant.id != grant_id {
                return Err(invalid("native grant differs from its current selector"));
            }
            if matches!(&grant.subject, CapabilitySubject::Actor(actor) if actor == self.actor_id())
                && crate::installation_grant::active_at(&grant, Timestamp::now())
            {
                grants.push(grant);
            }
        }
        self.check_incarnation()?;
        Ok(grants)
    }

    pub async fn validate_current(&self) -> Result<()> {
        self.check_incarnation()?;
        let current = self
            .client
            .snapshot_head(&arkret::StreamRef::from_scope(&self.scope, None)?)
            .await?;
        current.value()?;
        let original = garth::own_station_results::consume_own_station_device_event(
            &self.client,
            &self.original.event.event_id,
            self.client
                .committed_event_get(&self.original.event.event_id)
                .await?,
        )
        .await
        .map_err(|error| invalid(error.to_string()))?;
        if original
            .full()
            .map_err(|error| invalid(error.to_string()))?
            != &self.original
        {
            return Err(invalid(
                "native consumer source changed during current validation",
            ));
        }
        current.value()?;
        self.check_incarnation()
    }
}

/// Return success only once the external adapter has durably recorded delivery.
/// Failure retains the exact decrypted item for restart and retry.
#[async_trait::async_trait]
pub trait NativeContentSink: Send + Sync + 'static {
    /// Retry already durable adapter output without blocking receive progress.
    async fn flush(&self, _device: &ManagedDevice, _reader: &ManagedDeviceReader) -> Result<()> {
        Ok(())
    }
    /// Local adapter demand, never a protocol permission or an implicit grant.
    fn requires_attachments(&self) -> bool {
        false
    }
    async fn deliver(
        &self,
        recipient: &NativeContentRecipient,
        content: &NativeContent,
    ) -> Result<()>;
}

#[cfg(test)]
mod checkpoint_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn decrypted_checkpoint_restores_only_protected_media_and_text_revisions() {
        // The first authorized file from content-history-fixture.json.
        let file = json!({
            "kind": "ak.content.file",
            "body": "attachment",
            "filename": "part-0.txt",
            "attachment": {
                "encrypted": true,
                "encryption_profile": "ak.blob.whole_file_aead.v1",
                "encryption_algorithm": "mls_exporter_aead_aes_256_gcm",
                "key_ref": {
                    "algorithm": "MLS",
                    "group_state_ref": "ak:event:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
                },
                "content_key_salt": "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo",
                "size_bytes": 21,
                "media_type": "text/plain",
                "producer": {
                    "actor_id": {
                        "kind": "account",
                        "account_id": {
                            "principal_id": "ak:did_core:webvh:z6mkfixture",
                            "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
                        }
                    },
                    "endpoint": {
                        "kind": "device",
                        "device_id": "ak:device:019a0000-0000-7000-8000-000000000001"
                    },
                    "authorization_event_id": "ak:event:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
                    "signature_key_base64url": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
                },
                "key_commitment": "sha256:86d8d60a4221e0eac8bfdfcaef2260dcf926b064ed63b4239b8c6336dd3dc342",
                "blob_ref": "ak:blob:AU6r0EqbLjm1AuDj-RU7RvYa7_QRI5eOOhpWPKLXkMeP"
            }
        });
        let mut payload = json!({
            "strand_id":"ak:strand:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH",
            "track_name":"discussion","content":file
        });
        assert!(serde_json::from_value::<MessageCreatePayload>(payload.clone()).is_err());
        let opened = restore_decrypted_message(payload.clone()).unwrap().unwrap();
        assert_eq!(opened.content.unwrap().to_value().unwrap(), file);
        assert!(restore_decrypted_revision(file.clone()).is_err());
        assert!(
            restore_decrypted_revision(json!({"kind":"ak.content.text","body":"edited"}))
                .unwrap()
                .is_some()
        );
        assert!(
            restore_decrypted_revision(
                json!({"kind":"ak.content.text","body":"edited","format":"unknown"})
            )
            .is_err()
        );
        payload["content"]["blob_ref"] = file["attachment"]["blob_ref"].clone();
        assert!(restore_decrypted_message(payload.clone()).is_err());
        payload["content"]["media_type"] = json!("text/plain");
        payload["content"]
            .as_object_mut()
            .unwrap()
            .remove("attachment");
        assert!(restore_decrypted_message(payload.clone()).is_err());
        payload["content"] = file;
        payload["content"]["attachment"]["content_key_salt"] = json!("AA");
        assert!(restore_decrypted_message(payload).is_err());
        assert!(restore_decrypted_message(json!(null)).unwrap().is_none());
        assert!(restore_decrypted_revision(json!(null)).unwrap().is_none());
    }
}
