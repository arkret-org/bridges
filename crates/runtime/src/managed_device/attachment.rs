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

impl crate::managed_actor_authoring::DeviceValue for FrozenAttachment {
    const PREFIX: &'static str = "managed-attachment/v1/";
}

const SEGMENT_BYTES: u32 = 64 * 1024;
const TAG_BYTES: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentCheckpoint {
    accepted: arkret::CommittedEventFullView,
    state: arkret::MlsGroupStateRecord,
}

impl crate::managed_actor_authoring::DeviceValue for AttachmentCheckpoint {
    const PREFIX: &'static str = "managed-attachment-checkpoint/v1/";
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
            let checkpoint: AttachmentCheckpoint = self.store.open(&key, &raw)?;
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
            let encrypted = self.store.seal(&key, &checkpoint)?;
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
        device_step(|| {
            self.upload_from_reader(
                actor,
                scope,
                operation,
                bytes,
                bytes.len(),
                arkret_canonical::sha256_digest(bytes),
                mime,
            )
        })
        .await
    }

    pub async fn upload_verified_attachment(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
        bytes: &VerifiedMedia,
        mime: &str,
    ) -> Result<EncryptedAttachment> {
        device_step(|| {
            self.upload_from_reader(
                actor,
                scope,
                operation,
                bytes.reader(),
                bytes.len(),
                bytes.digest().to_owned(),
                mime,
            )
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_from_reader(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
        mut source: impl tokio::io::AsyncRead + Send + Unpin,
        size: usize,
        source_digest: String,
        mime: &str,
    ) -> Result<EncryptedAttachment> {
        use tokio::io::AsyncReadExt;
        if size > MAX_ATTACHMENT_BYTES || mime.trim().is_empty() || operation.is_empty() {
            return Err(invalid(
                "attachment exceeds local budget or lacks its stable identity/MIME",
            ));
        }
        let device = device_step(|| self.device_for_actor(actor)).await?;
        if &device.effective_scope != scope {
            return Err(invalid("attachment scope differs from its Device"));
        }
        let reader = device_step(|| self.open_reader(&device)).await?;
        device_step(|| self.ensure_realm_membership(&device)).await?;
        let key = format!(
            "managed-attachment/v1/{}",
            canonical_sha256(&(actor, scope, operation))?
        );
        let digest = canonical_sha256(&(mime, source_digest))?;
        let saved = if let Some(raw) = self.read(&key).await? {
            self.store.open::<FrozenAttachment>(&key, &raw)?
        } else {
            let target = self
                .edge
                .device_config()
                .map_or(8, |config| config.key_package_inventory_target);
            device_step(|| self.maintain_mls_key_packages(&device, target)).await?;
            device_step(|| self.poll_welcome_queue(&device, &reader)).await?;
            let progress = device_step(|| self.poll_content_stream(&device, &reader)).await?;
            if progress.pending_events != 0 {
                return Err(invalid("attachment waits for preceding verified content"));
            }
            let (_, _, record) = self.accepted_device_record(&device).await?;
            let mut group = super::inbox::restore_group(&record, &device)?
                .ok_or_else(|| invalid("attachment awaits accepted MLS Welcome"))?;
            let accepted = super::inbox::accepted_group_original(&record, &device)?
                .ok_or_else(|| invalid("attachment has no accepted MLS base"))?;
            let genesis = device_step(|| {
                self.install_received_roster(&device, &reader, &accepted, &mut group)
            })
            .await?;
            device_step(|| self.retain_attachment_checkpoint(&device, &accepted, &group)).await?;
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
            let encrypted = self.store.seal(&key, &frozen)?;
            reader.check_device(&device)?;
            self.cas(&key, None, encrypted).await?;
            let raw = self
                .read(&key)
                .await?
                .ok_or_else(|| invalid("attachment custody disappeared"))?;
            self.store.open::<FrozenAttachment>(&key, &raw)?
        };
        if saved.input_digest != digest || saved.device_operation_id != device.operation_id {
            return Err(invalid(
                "attachment delivery identity already binds different bytes or Device",
            ));
        }
        let reference = saved.key_ref.group_state_ref.event_id()?;
        let (original, mut group) =
            device_step(|| self.load_attachment_epoch(&device, &reference)).await?;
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
        let genesis =
            device_step(|| self.install_received_roster(&device, &reader, &original, &mut group))
                .await?;
        let root = device_step(|| {
            self.content_root_context(&device, &reader, &original, &group, &genesis)
        })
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
        // Device HTTP signatures cover the complete multipart body, including
        // its boundary. Read plaintext one segment at a time and retain only
        // the bounded ciphertext (MAX_ATTACHMENT_BYTES plus one tag per segment).
        let mut ciphertext = Vec::with_capacity(metadata.size_bytes as usize);
        let mut scratch = Vec::new();
        for index in 0..count {
            reader.check_device(&device)?;
            let start = index as usize * saved.segment_bytes as usize;
            scratch.resize((size - start).min(saved.segment_bytes as usize), 0);
            source.read_exact(&mut scratch).await.map_err(invalid)?;
            ciphertext.extend_from_slice(&encoder.push_segment(&scratch).map_err(invalid)?);
        }
        let descriptor = encoder.finish().map_err(invalid)?;
        reader.check_device(&device)?;
        // Retries of this frozen operation share a key across Device restarts.
        let upload_id = arkret_canonical::sha256_digest(key.as_bytes());
        let options = arkret::http_client::ClientRequestOptions::new().idempotency_key(format!(
            "bridge-attachment-{}",
            upload_id.trim_start_matches("sha256:")
        ));
        let uploaded = device
            .client()
            .blob_upload_bytes_with_options(&metadata, ciphertext, &options)
            .await?;
        reader.check_device(&device)?;
        read.full().map_err(invalid)?;
        if &uploaded.blob_ref != descriptor.blob_ref() || uploaded.size_bytes != metadata.size_bytes
        {
            return Err(invalid("Blob upload result differs from frozen ciphertext"));
        }
        Ok(descriptor)
    }

    // Upload and send can span an MLS epoch change. Authenticate every original
    // before committing its root, backup and blob dependencies to the envelope.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn bind_attachment_roots(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        operation: &str,
        at: arkret_canonical::Timestamp,
        block: &arkret::ContentBlock,
        current: &arkret_models_crypto::ContentRootContext,
        producer: &arkret_models_crypto::ContentEndpoint,
        protection: &mut arkret_models_crypto::ContentProtection,
    ) -> Result<()> {
        block.validate_media_carrier(true)?;
        let mut epochs = std::collections::BTreeMap::new();
        for attachment in block.encrypted_attachments()? {
            protection.blob_refs.push(attachment.blob_ref().clone());
            let reference = attachment.key_ref().group_state_ref.event_id()?;
            if reference == current.group_state_ref {
                if attachment.producer() != producer {
                    return Err(invalid("attachment producer differs from local epoch"));
                }
                continue;
            }
            if let Some(previous) = epochs.insert(reference.clone(), attachment.producer().clone())
            {
                if previous != *attachment.producer() {
                    return Err(invalid("conflicting attachment producers"));
                }
                continue;
            }
            let (original, mut group) = self.load_attachment_epoch(device, &reference).await?;
            let read = garth::own_station_results::consume_own_station_device_event(
                reader.client(),
                &reference,
                reader.client().committed_event_get(&reference).await?,
            )
            .await
            .map_err(invalid)?;
            if read.full().map_err(invalid)? != &original {
                return Err(invalid("attachment epoch differs from authorized original"));
            }
            let genesis = self
                .install_received_roster(device, reader, &original, &mut group)
                .await?;
            if genesis != current.genesis_event_ref
                || group.epoch() >= current.epoch
                || group.local_content_endpoint().map_err(invalid)? != *attachment.producer()
            {
                return Err(invalid("attachment is not from a preceding local epoch"));
            }
            let root_context = self
                .content_root_context(device, reader, &original, &group, &genesis)
                .await?;
            let root = group.export_content_root(&root_context).map_err(invalid)?;
            let root_ref = arkret::crypto::content_history::content_root_ref(&root, &root_context)
                .map_err(invalid)?;
            let publication = self
                .publish_content_root(
                    device,
                    reader,
                    operation,
                    &arkret_models_crypto::ContentRootBackupEntry {
                        item_kind: arkret_models_crypto::ContentRootItemKind::ContentEpochRoot,
                        secret_id: format!(
                            "root_{}",
                            root_ref.as_str().trim_start_matches("sha256:")
                        ),
                        root_context,
                        root_ref: root_ref.clone(),
                        root_base64url: root,
                    },
                    at,
                )
                .await?;
            protection.root_refs.push(root_ref);
            protection
                .backup_refs
                .extend(publication.backup_refs().map_err(invalid)?);
        }
        protection.root_refs.sort();
        protection.root_refs.dedup();
        protection.blob_refs.sort();
        protection.blob_refs.dedup();
        protection.backup_refs.sort();
        protection.backup_refs.dedup();
        Ok(())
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
        let saved: AttachmentCheckpoint = self.store.open(&key, &raw)?;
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
    ) -> Result<VerifiedMedia> {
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
        let size = descriptor.size_bytes() as usize;
        let (count, segment) = match descriptor {
            EncryptedAttachment::Stream(stream) => {
                let segment = u32::try_from(stream.segment_bytes).map_err(invalid)?;
                (
                    blob_aead::stream_segment_count(stream.size_bytes, segment).map_err(invalid)?,
                    segment,
                )
            }
            EncryptedAttachment::WholeFile(_) => (1, 0),
        };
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
        let mut plaintext = AttachmentWriter::new().await?;
        if matches!(descriptor, EncryptedAttachment::WholeFile(_)) {
            let mut bytes = Vec::with_capacity(total);
            while let Some(chunk) = response.chunk().await.map_err(invalid)? {
                reader.check_device(device)?;
                if bytes.len().saturating_add(chunk.len()) > total {
                    return Err(invalid("extra encrypted attachment data"));
                }
                bytes.extend_from_slice(&chunk);
            }
            let (mut clear, _) =
                blob_aead::open_whole_file_attachment(&bytes, descriptor, &secret, &root_context)
                    .map_err(invalid)?;
            let result = plaintext.push(&clear).await;
            clear.fill(0);
            result?;
        } else {
            let mut decoder =
                blob_aead::StreamDecryptor::new(descriptor, &secret, &resolver).map_err(invalid)?;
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
                        plaintext.push(&piece).await?;
                        pending.clear();
                        index += 1;
                    }
                }
            }
            decoder.finish().map_err(invalid)?;
        }
        drop(secret);
        let store = self.content_root_store(device)?;
        let endpoint = arkret::EndpointId::Device {
            device_id: device.device_id.clone(),
        };
        garth::mls::content_roots::ContentRootVault::new(&store, &device.actor_id, &endpoint)
            .bind_authenticated_attachment(&context, descriptor.blob_ref())
            .await
            .map_err(invalid)?;
        read.full().map_err(invalid)?;
        reader.check_device(device)?;
        plaintext.finish().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attachment_identity_is_independent_of_download_boundaries() -> Result<()> {
        let width = SEGMENT_BYTES as usize;
        let input: Vec<_> = (0..(2 * width + 1)).map(|n| n as u8).collect();
        let mut writer = AttachmentWriter::new().await?;
        for chunk in input.chunks(width - 1) {
            writer.push(chunk).await?;
        }
        let media = writer.finish().await?;
        assert_eq!(media.digest(), arkret_canonical::sha256_digest(&input));
        assert_eq!(media.clone().into_bytes().await?, input);
        assert_eq!(media.into_bytes().await?, input);
        Ok(())
    }
}
