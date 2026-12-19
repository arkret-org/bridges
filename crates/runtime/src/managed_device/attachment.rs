//! Exact-epoch attachment custody. Only ciphertext reaches Blob storage.
use arkret::crypto::blob_aead;
use arkret::mls::ArkretMlsGroup;
use arkret::{
    AttachmentContentKeyContext, EncryptedAttachment, EncryptedAttachmentGroupStateRef,
    EncryptedAttachmentKeyAlgorithm, EncryptedAttachmentKeyRef,
};
use arkret_models_collaboration::objects::blob::{
    BlobStorageEncryption, BlobStorageEncryptionScheme, BlobUploadMetadata,
};

use super::*;

pub(super) const MAX_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenAttachment {
    input_digest: String,
    device_operation_id: String,
    key_ref: EncryptedAttachmentKeyRef,
    context: AttachmentContentKeyContext,
    segment_bytes: u32,
}

const SEGMENT_BYTES: u32 = 64 * 1024;
const TAG_BYTES: usize = 16;

/// Bounded in-memory staging for media whose total length and digest must
/// be known before freezing the upload identity. No plaintext spool files.
#[derive(Default)]
pub struct AttachmentSegments {
    blocks: Vec<Vec<u8>>,
    len: usize,
}

impl AttachmentSegments {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn segments(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.blocks.iter().map(Vec::as_slice)
    }

    pub fn extend_from_slice(&mut self, mut incoming: &[u8]) -> Result<()> {
        if incoming.len() > MAX_ATTACHMENT_BYTES - self.len {
            return Err(invalid("attachment exceeds local budget"));
        }
        let width = SEGMENT_BYTES as usize;
        self.len += incoming.len();
        if let Some(last) = self.blocks.last_mut() {
            let take = incoming.len().min(width - last.len());
            last.extend_from_slice(&incoming[..take]);
            incoming = &incoming[take..];
        }
        for chunk in incoming.chunks(width) {
            let mut block = Vec::with_capacity(width);
            block.extend_from_slice(chunk);
            self.blocks.push(block);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentCheckpoint {
    accepted: arkret::CommittedEventFullView,
    state: arkret::MlsGroupStateRecord,
}

impl ManagedDeviceRuntime {
    pub(super) async fn attachment_checkpoints_for_device(
        &self,
        actor: &ActorId,
        device_id: &DeviceId,
    ) -> Result<Vec<(String, String)>> {
        let store = self.store.clone();
        let entries =
            run_blocking(move || store.entries_with_prefix("managed-attachment-checkpoint/v1/"))
                .await?;
        let mut selected = Vec::new();
        for (key, raw) in entries {
            let checkpoint: AttachmentCheckpoint =
                self.authoring.decrypt_key_material(&key, &raw)?;
            if &checkpoint.state.actor_id == actor
                && checkpoint.state.endpoint
                    == arkret::MlsEndpointIdentity::human_device(
                        actor.require_signing_principal_id()?.clone(),
                        device_id.clone(),
                    )
            {
                selected.push((key, raw));
            }
        }
        Ok(selected)
    }

    fn attachment_checkpoint_key(
        device: &ManagedDevice,
        reference: &arkret::EventId,
    ) -> Result<String> {
        Ok(format!(
            "managed-attachment-checkpoint/v1/{}",
            canonical_sha256(&(
                &device.actor_id,
                &device.authorization_event_id,
                &device.effective_scope,
                reference
            ))?
        ))
    }

    /// Preserve the verified exporter epoch before advancing its receive state.
    /// This private checkpoint never grants history access on its own.
    pub(super) async fn retain_attachment_checkpoint(
        &self,
        device: &ManagedDevice,
        accepted: &arkret::CommittedEventFullView,
        group: &ArkretMlsGroup,
    ) -> Result<()> {
        group
            .verify_installed_historical_base(accepted, &accepted.event.event_id)
            .map_err(|e| invalid(e.to_string()))?;
        let key = Self::attachment_checkpoint_key(device, &accepted.event.event_id)?;
        if self.read(&key).await?.is_none() {
            let checkpoint = AttachmentCheckpoint {
                accepted: accepted.clone(),
                state: group
                    .export_state_record()
                    .map_err(|e| invalid(e.to_string()))?,
            };
            let encrypted = self.authoring.encrypt_key_material(&key, &checkpoint)?;
            let tombstone =
                super::revocation::retirement_key(&device.actor_id, &device.operation_id)?;
            let store = self.store.clone();
            let inserted = run_blocking(move || {
                store.compare_exchange_batch(
                    &[(key.clone(), None), (tombstone, None)],
                    &[(key, Some(encrypted))],
                )
            })
            .await?;
            if !inserted
                && self
                    .is_retired_device(&device.actor_id, &device.operation_id)
                    .await?
            {
                return Err(invalid(
                    "retired Device cannot retain new private checkpoints",
                ));
            }
        }
        Ok(())
    }

    pub async fn upload_attachment(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
        bytes: &[u8],
        mime: &str,
    ) -> Result<EncryptedAttachment> {
        self.upload_attachment_parts(actor, scope, operation, &[bytes], mime)
            .await
    }

    pub async fn upload_attachment_segments(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
        bytes: &AttachmentSegments,
        mime: &str,
    ) -> Result<EncryptedAttachment> {
        let parts: Vec<_> = bytes.segments().collect();
        self.upload_attachment_parts(actor, scope, operation, &parts, mime)
            .await
    }

    async fn upload_attachment_parts(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
        parts: &[&[u8]],
        mime: &str,
    ) -> Result<EncryptedAttachment> {
        let size = parts.iter().map(|part| part.len()).sum::<usize>();
        if size > MAX_ATTACHMENT_BYTES || mime.trim().is_empty() || operation.is_empty() {
            return Err(invalid(
                "attachment exceeds local budget or lacks its stable identity/MIME",
            ));
        }
        let device = self.device_for_actor(actor).await?;
        if &device.effective_scope != scope {
            return Err(invalid("attachment scope differs from its Device"));
        }
        let reader = self.open_reader(&device).await?;
        self.ensure_realm_membership(&device).await?;
        let key = format!(
            "managed-attachment/v1/{}",
            canonical_sha256(&(actor, scope, operation))?
        );
        let digest = canonical_sha256(&(mime, arkret_canonical::sha256_digest_from_slices(parts)))?;
        let saved = if let Some(raw) = self.read(&key).await? {
            self.authoring
                .decrypt_key_material::<FrozenAttachment>(&key, &raw)?
        } else {
            let target = self
                .edge
                .config()
                .arkret
                .managed_actor_authoring
                .device
                .as_ref()
                .map_or(8, |config| config.key_package_inventory_target);
            self.maintain_mls_key_packages(&device, target).await?;
            self.poll_welcome_queue(&device, &reader).await?;
            let progress = self.poll_content_stream(&device, &reader).await?;
            if progress.pending_events != 0 {
                return Err(invalid("attachment waits for preceding verified content"));
            }
            let (_, _, record) = self.accepted_device_record(&device).await?;
            let mut group = super::inbox::restore_group(&record, &device)?
                .ok_or_else(|| invalid("attachment awaits accepted MLS Welcome"))?;
            let accepted = super::inbox::accepted_group_original(&record, &device)?
                .ok_or_else(|| invalid("attachment has no accepted MLS base"))?;
            let genesis = self
                .install_received_roster(&device, &reader, &accepted, &mut group)
                .await?;
            self.retain_attachment_checkpoint(&device, &accepted, &group)
                .await?;
            let context = AttachmentContentKeyContext {
                effective_scope: scope.clone(),
                genesis_event_ref: genesis,
                epoch: group.epoch(),
                scheme: blob_aead::SCHEME_STREAM.into(),
                encryption_algorithm: blob_aead::ALG_STREAM_XCHACHA.into(),
                content_key_salt: blob_aead::fresh_content_key_salt()
                    .map_err(|e| invalid(e.to_string()))?,
                producer: group.local_content_endpoint().map_err(invalid)?,
            };
            // Freeze the small key derivation context before the first network
            // write. The SDK reproduces the exact ciphertext for this input,
            // segment size and accepted epoch without persisting a content key.
            let frozen = FrozenAttachment {
                input_digest: digest.clone(),
                device_operation_id: device.operation_id.clone(),
                key_ref: EncryptedAttachmentKeyRef {
                    algorithm: EncryptedAttachmentKeyAlgorithm::Mls,
                    group_state_ref: EncryptedAttachmentGroupStateRef::Event(
                        accepted.event.event_id.clone(),
                    ),
                },
                context,
                segment_bytes: SEGMENT_BYTES,
            };
            let encrypted = self.authoring.encrypt_key_material(&key, &frozen)?;
            reader.check_device(&device)?;
            self.cas(&key, None, encrypted).await?;
            let raw = self
                .read(&key)
                .await?
                .ok_or_else(|| invalid("attachment custody disappeared"))?;
            self.authoring
                .decrypt_key_material::<FrozenAttachment>(&key, &raw)?
        };
        if saved.input_digest != digest || saved.device_operation_id != device.operation_id {
            return Err(invalid(
                "attachment delivery identity already binds different bytes or Device",
            ));
        }
        let reference = saved.key_ref.group_state_ref.event_id()?;
        let (original, mut group) = self.load_attachment_epoch(&device, &reference).await?;
        let read = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            &reference,
            reader.client().committed_event_get(&reference).await?,
        )
        .await
        .map_err(invalid)?;
        if read.full().map_err(invalid)? != &original
            || saved.context.producer != group.local_content_endpoint().map_err(invalid)?
        {
            return Err(invalid("upload context differs from the authorized epoch"));
        }
        let genesis = self
            .install_received_roster(&device, &reader, &original, &mut group)
            .await?;
        let root = self
            .content_root_context(&device, &reader, &original, &group, &genesis)
            .await?;
        let secret = arkret::mls::derive_attachment_content_key(&group, &root, &saved.context)
            .map_err(invalid)?;
        let parameters = blob_aead::StreamEncryptParams {
            key_ref: saved.key_ref,
            content_context: saved.context,
            digest_suite: crate::PRODUCER_DIGEST_SUITE,
            media_type: mime.into(),
            segment_bytes: saved.segment_bytes,
        };
        let resolver = |r: &EncryptedAttachmentGroupStateRef| {
            r.event_id().ok().filter(|id| id == &reference).map(|_| {
                blob_aead::ResolvedAttachmentGroupState {
                    effective_scope: scope.clone(),
                    genesis_event_ref: genesis.clone(),
                    epoch: group.epoch(),
                }
            })
        };
        let mut encoder =
            blob_aead::StreamEncryptor::new(size as u64, &secret, &parameters, &resolver)
                .map_err(invalid)?;
        drop(secret);
        let count =
            blob_aead::stream_segment_count(size as u64, saved.segment_bytes).map_err(invalid)?;
        let metadata = BlobUploadMetadata {
            scope_ref: Some(scope.clone()),
            content_digest: None,
            size_bytes: size as u64 + u64::from(count) * TAG_BYTES as u64,
            media_type: Some("application/octet-stream".into()),
            filename: None,
            encryption: Some(BlobStorageEncryption {
                scheme: BlobStorageEncryptionScheme::StreamV1,
            }),
        };
        // The borrowed input never escapes this method. Backpressure from the
        // HTTP body bounds the queue independently of the attachment length.
        use futures::SinkExt as _;
        let (mut tx, rx) = futures::channel::mpsc::channel(1);
        let producer = async {
            let mut chunks = parts.iter().copied();
            let mut tail: &[u8] = &[];
            let mut scratch = Vec::new();
            for index in 0..count {
                reader.check_device(&device)?;
                let start = index as usize * saved.segment_bytes as usize;
                let wanted = (size - start).min(saved.segment_bytes as usize);
                if tail.is_empty() {
                    tail = chunks.next().unwrap_or_default();
                }
                // Both contiguous input and aligned blocks are borrowed directly.
                // A frozen upload may bind a different segment width.
                let plaintext = if tail.len() >= wanted {
                    let (segment, rest) = tail.split_at(wanted);
                    tail = rest;
                    segment
                } else {
                    scratch.clear();
                    while scratch.len() < wanted {
                        if tail.is_empty() {
                            tail = chunks
                                .next()
                                .ok_or_else(|| invalid("attachment ended early"))?;
                        }
                        let take = tail.len().min(wanted - scratch.len());
                        scratch.extend_from_slice(&tail[..take]);
                        tail = &tail[take..];
                    }
                    scratch.as_slice()
                };
                let part = encoder.push_segment(plaintext).map_err(invalid)?;
                tx.send(Ok(part))
                    .await
                    .map_err(|_| BridgeError::Runtime("Blob upload stopped reading".into()))?;
            }
            drop(tx);
            encoder.finish().map_err(invalid)
        };
        let upload = async {
            device
                .client()
                .blob_upload_stream(&metadata, rx)
                .await
                .map_err(BridgeError::from)
        };
        let (uploaded, descriptor) = futures::try_join!(upload, producer)?;
        reader.check_device(&device)?;
        read.full().map_err(invalid)?;
        if &uploaded.blob_ref != descriptor.blob_ref() || uploaded.size_bytes != metadata.size_bytes
        {
            return Err(invalid("Blob upload result differs from frozen ciphertext"));
        }
        Ok(descriptor)
    }

    async fn load_attachment_epoch(
        &self,
        device: &ManagedDevice,
        reference: &arkret::EventId,
    ) -> Result<(arkret::CommittedEventFullView, ArkretMlsGroup)> {
        let key = Self::attachment_checkpoint_key(device, reference)?;
        let raw = self
            .read(&key)
            .await?
            .ok_or_else(|| invalid("authorized attachment epoch is unavailable"))?;
        let saved: AttachmentCheckpoint = self.authoring.decrypt_key_material(&key, &raw)?;
        let group = ArkretMlsGroup::restore_from_state_record(&saved.state).map_err(invalid)?;
        if group.scope() != &device.effective_scope || group.local_actor_id() != &device.actor_id {
            return Err(invalid(
                "attachment checkpoint belongs to another scope or actor",
            ));
        }
        group
            .verify_installed_historical_base(&saved.accepted, reference)
            .map_err(invalid)?;
        Ok((saved.accepted, group))
    }

    pub(super) async fn decrypt_attachment(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        descriptor: &EncryptedAttachment,
        accepted: &arkret::CommittedEventFullView,
        current_group: &ArkretMlsGroup,
    ) -> Result<Vec<u8>> {
        if descriptor.size_bytes() > MAX_ATTACHMENT_BYTES as u64 {
            return Err(invalid("attachment exceeds local plaintext budget"));
        }
        let reference = descriptor.key_ref().group_state_ref.event_id()?;
        let (original, mut group) = if reference == accepted.event.event_id {
            (
                accepted.clone(),
                ArkretMlsGroup::restore_from_state_record(
                    &current_group
                        .export_state_record()
                        .map_err(|e| invalid(e.to_string()))?,
                )
                .map_err(|e| invalid(e.to_string()))?,
            )
        } else {
            self.load_attachment_epoch(device, &reference).await?
        };
        if group.scope() != &device.effective_scope || group.local_actor_id() != &device.actor_id {
            return Err(invalid(
                "attachment checkpoint belongs to another scope or actor",
            ));
        }
        group
            .verify_installed_historical_base(&original, &reference)
            .map_err(|e| invalid(e.to_string()))?;
        let read = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            &reference,
            reader.client().committed_event_get(&reference).await?,
        )
        .await
        .map_err(|e| invalid(e.to_string()))?;
        if read.full().map_err(|e| invalid(e.to_string()))? != &original {
            return Err(invalid(
                "attachment checkpoint differs from authorized original",
            ));
        }
        let genesis = self
            .install_received_roster(device, reader, &original, &mut group)
            .await?;
        let context = descriptor.content_key_context(
            device.effective_scope.clone(),
            genesis.clone(),
            group.epoch(),
        );
        let root_context = self
            .content_root_context(device, reader, &original, &group, &genesis)
            .await?;
        let secret = arkret::mls::derive_attachment_content_key(&group, &root_context, &context)
            .map_err(|e| invalid(e.to_string()))?;
        let resolver = |r: &EncryptedAttachmentGroupStateRef| {
            r.event_id().ok().filter(|id| id == &reference).map(|_| {
                blob_aead::ResolvedAttachmentGroupState {
                    effective_scope: device.effective_scope.clone(),
                    genesis_event_ref: genesis.clone(),
                    epoch: group.epoch(),
                }
            })
        };
        let mut decoder =
            blob_aead::StreamDecryptor::new(descriptor, &secret, &resolver).map_err(invalid)?;
        drop(secret);
        let EncryptedAttachment::Stream(stream) = descriptor else {
            return Err(invalid("stream attachment required"));
        };
        let segment = u32::try_from(stream.segment_bytes).map_err(invalid)?;
        let count = blob_aead::stream_segment_count(stream.size_bytes, segment).map_err(invalid)?;
        let size = stream.size_bytes as usize;
        let total = size + count as usize * TAG_BYTES;
        reader.check_device(device)?;
        let mut response = device
            .client()
            .blob_download_response_with_options(
                descriptor.blob_ref(),
                &arkret::http_client::BlobDownloadOptions::new().max_bytes(total),
                &arkret::ClientRequestOptions::new(),
            )
            .await?;
        if response.status().as_u16() != 200
            || response.content_length().is_some_and(|n| n != total as u64)
        {
            return Err(invalid("unexpected encrypted Blob response size or status"));
        }
        let mut plaintext = Vec::with_capacity(size);
        let mut pending = Vec::with_capacity(total.min(segment as usize + TAG_BYTES));
        let mut index = 0;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| BridgeError::Runtime("Blob download interrupted".into()))?
        {
            reader.check_device(device)?;
            let mut remaining = &chunk[..];
            while !remaining.is_empty() {
                if index >= count {
                    return Err(invalid("extra encrypted attachment data"));
                }
                let needed = (size - plaintext.len()).min(segment as usize) + TAG_BYTES;
                let take = remaining.len().min(needed - pending.len());
                pending.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                if pending.len() == needed {
                    let piece = decoder.push_segment(index, &pending).map_err(invalid)?;
                    plaintext.extend_from_slice(&piece);
                    pending.clear();
                    index += 1;
                }
            }
        }
        decoder.finish().map_err(invalid)?;
        read.full().map_err(invalid)?;
        reader.check_device(device)?;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_identity_is_independent_of_download_boundaries() -> Result<()> {
        let width = SEGMENT_BYTES as usize;
        let input: Vec<_> = (0..(2 * width + 1)).map(|n| n as u8).collect();
        let mut bytes = AttachmentSegments::default();
        for chunk in input.chunks(width - 1) {
            bytes.extend_from_slice(chunk)?;
        }
        let parts: Vec<_> = bytes.segments().collect();
        assert_eq!(bytes.len(), input.len());
        assert!(parts.iter().copied().eq(input.chunks(width)));
        assert_eq!(
            arkret_canonical::sha256_digest_from_slices(&parts),
            arkret_canonical::sha256_digest(&input)
        );
        Ok(())
    }
}
