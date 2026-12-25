//! The host's encrypted atomic journal backs history roots and crypto intents.

use arkret::EventPayloadExt as _;
use arkret::mls::ArkretMlsGroup;
use arkret_event_draft::EventContentEnvelopesExt as _;
use arkret_models_crypto::{ContentRootBackupEntry, ContentRootContext, ContentRootItemKind};
use arkret_wire::{CommittedEventFullView, EndpointId, EventId};
use garth::{SecureKeyStore, SecureKeyStoreBackendInfo, SecureKeyStoreError, SecureKeyStoreResult};

use super::*;

pub(super) struct RootStore {
    store: Arc<DeviceStore>,
    retired: String,
}

fn storage_error(error: impl std::fmt::Display) -> SecureKeyStoreError {
    SecureKeyStoreError::Backend(error.to_string())
}

impl RootStore {
    fn read(&self, key: &str) -> SecureKeyStoreResult<Option<arkret::KeyBytes>> {
        self.store
            .load(key)
            .map_err(storage_error)?
            .map(|raw| {
                let bytes: Vec<u8> = self.store.open(key, &raw).map_err(storage_error)?;
                Ok(arkret::KeyBytes::new(bytes))
            })
            .transpose()
    }
}

impl SecureKeyStore for RootStore {
    fn store_secret_bytes(&self, _key: &str, _value: &[u8]) -> SecureKeyStoreResult<()> {
        Err(SecureKeyStoreError::Unsupported(
            "root writes require atomic durable CAS",
        ))
    }
    fn get_secret_bytes(&self, key: &str) -> SecureKeyStoreResult<Option<arkret::KeyBytes>> {
        self.read(key)
    }
    fn delete_secret(&self, _key: &str) -> SecureKeyStoreResult<()> {
        Err(SecureKeyStoreError::Unsupported(
            "root deletion requires explicit retirement",
        ))
    }
    fn list_secret_keys(&self, prefix: Option<&str>) -> SecureKeyStoreResult<Vec<String>> {
        self.store
            .entries_with_prefix(prefix.unwrap_or("content-"))
            .map_err(storage_error)
            .map(|rows| rows.into_iter().map(|(key, _)| key).collect())
    }
    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            name: "managed-encrypted-journal",
            hardware_backed: false,
            exportable: true,
        }
    }
    fn read_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = SecureKeyStoreResult<Option<arkret::KeyBytes>>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.read(key) })
    }
    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SecureKeyStoreResult<bool>> + Send + 'a>>
    {
        Box::pin(async move {
            let current = self.store.load(key).map_err(storage_error)?;
            let plain = current
                .as_ref()
                .map(|raw| {
                    self.store
                        .open::<Vec<u8>>(key, raw)
                        .map(arkret::KeyBytes::new)
                        .map_err(storage_error)
                })
                .transpose()?;
            if plain.as_ref().map(|value| value.as_slice()) != expected {
                return Ok(false);
            }
            let encrypted = self.store.seal(key, &replacement).map_err(storage_error)?;
            self.store
                .compare_exchange_batch(
                    &[(key.to_owned(), current), (self.retired.clone(), None)],
                    &[(key.to_owned(), Some(encrypted))],
                )
                .map_err(storage_error)
        })
    }
}

impl ManagedDeviceRuntime {
    pub(crate) async fn retain_history_root(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        root: &ContentRootBackupEntry,
    ) -> Result<()> {
        reader.check_device(device)?;
        if root.root_context.effective_scope != device.effective_scope {
            return Err(invalid(
                "history root belongs to another exact Device scope",
            ));
        }
        let store = self.content_root_store(device)?;
        let endpoint = EndpointId::Device {
            device_id: device.device_id.clone(),
        };
        let vault =
            garth::mls::content_roots::ContentRootVault::new(&store, &device.actor_id, &endpoint);
        vault.retain_root(root).await.map_err(invalid)?;
        reader.check_device(device)
    }

    pub(super) fn content_root_store(&self, device: &ManagedDevice) -> Result<RootStore> {
        Ok(RootStore {
            store: self.store.clone(),
            retired: super::revocation::retirement_key(&device.actor_id, &device.operation_id)?,
        })
    }

    pub(super) async fn content_root_context(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        accepted: &CommittedEventFullView,
        group: &ArkretMlsGroup,
        genesis: &EventId,
    ) -> Result<ContentRootContext> {
        group
            .verify_installed_historical_base(accepted, &accepted.event.event_id)
            .map_err(invalid)?;
        let realm = device.effective_scope.require_realm_id()?;
        let create_id = EventId::from_digest(
            realm.digest_suite_code().digest_suite(),
            realm.digest_bytes(),
        );
        reader.check_device(device)?;
        let response = reader.client().committed_event_get(&create_id).await?;
        let response = garth::own_station_results::consume_own_station_device_realm_genesis(
            reader.client(),
            realm,
            response,
        )
        .await
        .map_err(invalid)?;
        let arkret_wire::CommittedEventView::Full(original) = response.value()? else {
            return Err(invalid("Realm Genesis original was not disclosed"));
        };
        let original = &original.event;
        if original.kind != arkret::EventKind::RealmCreate
            || original.require_realm_id()? != *realm
            || original.event_id != create_id
            || original.scope_ref != ScopeRef::RealmGenesis
        {
            return Err(invalid(
                "content strategy is not the Realm's accepted original",
            ));
        }
        let strategy = original
            .as_realm_create()?
            .object
            .initial_encryption_backup_strategy;
        let context = ContentRootContext {
            effective_scope: device.effective_scope.clone(),
            genesis_event_ref: genesis.clone(),
            epoch: group.epoch(),
            group_state_ref: accepted.event.event_id.clone(),
            cipher_suite: group
                .group_ciphersuite_canonical_id()
                .map_err(invalid)?
                .to_owned(),
            encryption_backup_strategy: strategy,
            backup_strategy_ref: original.event_id.clone(),
        };
        context.validate()?;
        reader.check_device(device)?;
        Ok(context)
    }

    pub(super) async fn retain_original_content_roots(
        &self,
        device: &ManagedDevice,
        original: &CommittedEventFullView,
        context: &ContentRootContext,
        group: &ArkretMlsGroup,
    ) -> Result<()> {
        let root = group.export_content_root(context).map_err(invalid)?;
        let reference =
            arkret::crypto::content_history::content_root_ref(&root, context).map_err(invalid)?;
        for carrier in original.event.event_content_envelopes().map_err(invalid)? {
            let arkret_models_crypto::EncryptedEnvelopeEncryptionContext::EpochContent {
                root_ref,
                epoch,
                group_state_ref,
                ..
            } = carrier.envelope.encryption_context;
            if epoch != context.epoch
                || group_state_ref != context.group_state_ref
                || root_ref != reference
            {
                return Err(invalid(
                    "received content root differs from its exact accepted epoch",
                ));
            }
        }
        let store = self.content_root_store(device)?;
        let endpoint = EndpointId::Device {
            device_id: device.device_id.clone(),
        };
        let vault =
            garth::mls::content_roots::ContentRootVault::new(&store, &device.actor_id, &endpoint);
        vault
            .retain_root(&ContentRootBackupEntry {
                item_kind: ContentRootItemKind::ContentEpochRoot,
                secret_key: format!("root_{}", reference.as_str().trim_start_matches("sha256:")),
                root_context: context.clone(),
                root_ref: reference.clone(),
                root_base64url: root,
            })
            .await
            .map_err(invalid)?;
        Ok(())
    }
}
