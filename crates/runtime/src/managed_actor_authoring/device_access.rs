//! Only these record families participate in Device reads and atomic updates.
//! Identity control, Applet configuration and manager records are never accepted.
use std::sync::Arc;

use arkret::{
    ActorId, AppletId, AppletManagedDeviceMetadata, AuthoredEvent, DidCoreId, EventIntent, RealmId,
    ScopeRef,
};
use arkret_models_applet::AppletAuthoringTransactionRequestBody;
use arkret_models_kernel::governance::grant_constraint::CapabilityGrant;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::ManagedActorAuthoringService;
use crate::realm_governance::RealmRoute;
use crate::{ArkretEdge, AuthoringStore, BridgeError, Result};

pub(crate) trait DeviceValue {
    const PREFIX: &'static str;
}

impl DeviceValue for Vec<u8> {
    const PREFIX: &'static str = "content-";
}
impl DeviceValue for &[u8] {
    const PREFIX: &'static str = "content-";
}

const ROOT_PREFIXES: &[&str] = &[
    "content-root/v1/",
    "content-root-state/v1/",
    "content-root-backup/v1/",
    "content-root-download/v1/",
    "content-history-original/v1/",
    "content-history-blob/v1/",
    "content-history-checkpoint/v1/",
    "content-history-pcr-prefix/v1/",
    "content-salt/v1/",
];

const RECORD_PREFIXES: &[&str] = &[
    "managed-attachment-checkpoint/v1/",
    "managed-attachment/v1/",
    "managed-device-revocation/v1/",
    "managed-device/v1/",
    "managed-installation-source/v1/",
    "managed-native-reply/v1/",
    "managed-owner-status/v1/",
    "managed-publication/v1/",
    "managed-reaction-selection/v1/",
    "managed-edit-watermark/v1/",
    "managed-retired-device/v1/",
];

fn denied() -> BridgeError {
    BridgeError::Database("record outside the managed Device capability".into())
}

fn require_record(key: &str) -> Result<()> {
    if key.starts_with("managed-publication-event/v1/")
        || RECORD_PREFIXES
            .iter()
            .chain(ROOT_PREFIXES)
            .any(|prefix| key.starts_with(prefix))
    {
        Ok(())
    } else {
        Err(denied())
    }
}

fn require_value<T: DeviceValue>(key: &str) -> Result<()> {
    let permitted = if T::PREFIX == "content-" {
        ROOT_PREFIXES.iter().any(|prefix| key.starts_with(prefix))
    } else {
        RECORD_PREFIXES.contains(&T::PREFIX) && key.starts_with(T::PREFIX)
    };
    if !permitted || key.len() == T::PREFIX.len() {
        return Err(denied());
    }
    Ok(())
}

/// The underlying CAS interface never crosses the Device boundary. Even keys
/// recovered from an event index must pass the same checks as local keys.
pub(crate) struct DeviceStore {
    journal: Arc<dyn AuthoringStore>,
    custody: Arc<ManagedActorAuthoringService>,
}

impl DeviceStore {
    pub(crate) fn new(custody: Arc<ManagedActorAuthoringService>) -> Self {
        Self {
            journal: custody.edge.authoring_store(),
            custody,
        }
    }
    pub(crate) fn load(&self, key: &str) -> Result<Option<String>> {
        require_record(key)?;
        self.journal.load(key)
    }
    pub(crate) fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool> {
        for (key, _) in expected.iter().chain(writes) {
            require_record(key)?;
        }
        self.journal.compare_exchange_batch(expected, writes)
    }
    pub(crate) fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        if prefix == "content-" {
            let mut records = Vec::new();
            for namespace in ROOT_PREFIXES {
                records.extend(self.entries_with_prefix(namespace)?);
            }
            return Ok(records);
        }
        require_record(prefix)?;
        let records = self.journal.entries_with_prefix(prefix)?;
        if records.iter().any(|(key, _)| !key.starts_with(prefix)) {
            return Err(denied());
        }
        Ok(records)
    }
    /// Service-side readers have no Device lease. Use the same sealed
    /// record partition and associated data without opening a Device.
    pub(crate) async fn read_sealed<T: DeviceValue + DeserializeOwned>(
        edge: &ArkretEdge,
        key: String,
    ) -> Result<Option<T>> {
        require_value::<T>(&key)?;
        let journal = edge.authoring_store();
        let read_key = key.clone();
        let Some(raw) = crate::run_blocking(move || journal.load(&read_key)).await? else {
            return Ok(None);
        };
        let kek = edge
            .config()
            .arkret
            .managed_actor_authoring
            .key_encryption_key()?;
        ManagedActorAuthoringService::decrypt_record(kek, &key, &raw).map(Some)
    }
    pub(crate) fn open<T: DeviceValue + DeserializeOwned>(
        &self,
        key: &str,
        raw: &str,
    ) -> Result<T> {
        require_value::<T>(key)?;
        self.custody.decrypt_key_material(key, raw)
    }
    pub(crate) fn seal<T: DeviceValue + Serialize>(&self, key: &str, value: &T) -> Result<String> {
        require_value::<T>(key)?;
        self.custody.encrypt_key_material(key, value)
    }
}

/// No dereference to ArkretEdge: that would also expose Config secrets and
/// the unpartitioned journal to every daily Device task.
pub(crate) struct DeviceEdge(Arc<ArkretEdge>);

impl DeviceEdge {
    pub(crate) fn new(edge: Arc<ArkretEdge>) -> Self {
        Self(edge)
    }
    pub(crate) fn device_config(&self) -> Option<&crate::config::ManagedDeviceBootstrapConfig> {
        self.0
            .config()
            .arkret
            .managed_actor_authoring
            .device
            .as_ref()
    }
    pub(crate) fn gateways(&self) -> &[arkret_wire::RealmActorId] {
        &self
            .0
            .config()
            .arkret
            .managed_actor_authoring
            .gateway_actors
    }
    pub(crate) fn applet_id(&self) -> &str {
        self.0.applet_id()
    }
    pub(crate) fn applet_identifier(&self) -> &AppletId {
        self.0.applet_identifier()
    }
    pub(crate) fn service_actor_id(&self) -> &DidCoreId {
        self.0.service_actor_id()
    }
    pub(crate) fn validate_transport(
        &self,
        metadata: &AppletManagedDeviceMetadata,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<()> {
        crate::managed_device::validate_transport_identity(&self.0, metadata, key)
    }
    pub(crate) fn retained_managed_actor(
        &self,
        actor: &ActorId,
    ) -> Result<AppletAuthoringTransactionRequestBody> {
        self.0.retained_managed_actor(actor)
    }
    pub(crate) async fn realm_route(&self, realm: &RealmId) -> Result<RealmRoute> {
        self.0.realm_route(realm).await
    }
    pub(crate) async fn retained_publication(
        &self,
        realm: &RealmId,
        actor: &ActorId,
        operation: &str,
    ) -> Result<Option<AuthoredEvent>> {
        self.0.retained_publication(realm, actor, operation).await
    }
    pub(crate) async fn submit_event(&self, event: &AuthoredEvent) -> Result<String> {
        self.0.submit_event(event).await
    }
    pub(crate) async fn author_and_sign(
        &self,
        realm: &RealmId,
        operation: &str,
        intent: EventIntent,
    ) -> Result<AuthoredEvent> {
        self.0.author_and_sign(realm, operation, intent).await
    }
    pub(crate) async fn installation_grants(
        &self,
        scope: &ScopeRef,
    ) -> Result<Vec<CapabilityGrant>> {
        crate::managed_device::installation_grants(&self.0, scope).await
    }

    pub(crate) async fn verify_installation_outcome(
        &self,
        scope: &ScopeRef,
        outcome: &arkret_models_applet::AppletInstallResponseBody,
    ) -> Result<Vec<CapabilityGrant>> {
        crate::installation_grant::verify_installation_outcome(&self.0, scope, outcome).await
    }

    pub(crate) async fn source_grant(
        &self,
        route: &RealmRoute,
        scope: &ScopeRef,
        id: &arkret::GrantId,
        registration: Option<(&arkret::EventId, &arkret::Hash)>,
    ) -> Result<CapabilityGrant> {
        crate::installation_grant::verified_source_grant(&self.0, route, scope, id, registration)
            .await
    }
}
