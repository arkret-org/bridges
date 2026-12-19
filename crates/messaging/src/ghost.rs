//! Ghost actor provisioning, external_ref provenance, and portal strand
//! acquisition helpers (applet-integration §9.1 / §10.1 / §16).

use std::sync::{Arc, OnceLock};

use arkret::{AppletId, DidCoreId, RealmId};
use arkret_bridge_runtime::{BridgeError, PreparedGhost, Result};
use arkret_models_applet::{AppletBridgeErrorClass, GhostExternalTuple};
use arkret_wire::{GhostActorId, RealmGhostId};
use serde::Serialize;
use serde_json::{Value, json};

use crate::store::MessageStore;
use crate::types::{InboundAppDelete, InboundAppMessage};
use crate::{EXTERNAL_REF_SCHEMA, runtime};

static GHOST_PROVISION_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

pub(crate) fn normalized_external_id(value: &str) -> String {
    value.trim().to_owned()
}

pub(crate) fn external_id_object_ref_digest(value: &str) -> String {
    use sha2::{Digest, Sha256};

    let normalized = normalized_external_id(value);
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(normalized.as_bytes()))
    )
}

pub(crate) fn bridge_protocol(config: &runtime::Config) -> String {
    normalized_external_id(&config.bridge.bridge_id)
}

pub(crate) fn bridge_tenant(config: &runtime::Config) -> String {
    config
        .bridge
        .tenant_id
        .as_deref()
        .map(normalized_external_id)
        .filter(|tenant| !tenant.is_empty())
        .unwrap_or_else(|| normalized_external_id(config.arkret.service_did.as_str()))
}

/// The Realm and Applet are both part of the durable external identity key.
fn ghost_provision_idempotency_key(
    applet_id: &str,
    realm_id: &str,
    protocol: &str,
    tenant: &str,
    external_user_id: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let material = serde_json::to_vec(&[applet_id, realm_id, protocol, tenant, external_user_id])
        .expect("a string array is serializable");
    format!("ghost-provision-{}", hex::encode(Sha256::digest(material)))
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct MessageChannel {
    pub protocol: String,
    pub instance_id: String,
    pub location_id: String,
}

impl MessageChannel {
    pub fn configured(config: &runtime::Config, channel: &str) -> Result<Self> {
        Self::new(bridge_protocol(config), bridge_tenant(config), channel)
    }

    pub fn queue_key(&self, operation: &str) -> Result<String> {
        Ok(serde_json::to_string(&(operation, self))?)
    }

    pub fn new(protocol: String, instance_id: String, channel: &str) -> Result<Self> {
        if protocol.len() > 64
            || !protocol
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
            || !protocol
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(&c))
        {
            return Err(BridgeError::App("invalid bridge protocol".into()));
        }
        for id in [instance_id.as_str(), channel] {
            arkret_wire::validate_bounded_non_typed_identifier(id, 256)
                .map_err(|reason| BridgeError::App(reason.into()))?;
            if id.trim() != id {
                return Err(BridgeError::App("channel identifiers must be exact".into()));
            }
        }
        Ok(Self {
            protocol,
            instance_id,
            location_id: channel.to_owned(),
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ChannelOrigin {
    #[serde(flatten)]
    channel: MessageChannel,
    event_id: String,
}

impl ChannelOrigin {
    fn new(protocol: String, instance_id: String, channel: &str, event: &str) -> Result<Self> {
        if event.is_empty() || event.starts_with("ak:") {
            return Err(BridgeError::App("invalid external event identity".into()));
        }
        Ok(Self {
            channel: MessageChannel::new(protocol, instance_id, channel)?,
            event_id: event.into(),
        })
    }
}

/// A Ghost cannot be converted into a signing Realm actor. The managed
/// publication API currently binds author and signer to one Device. Until
/// both the wire envelope and Device custody can retain separate identities,
/// leave the webhook unacknowledged instead of signing as the gateway.
pub(crate) fn require_ghost_delivery(ghost: &GhostActorId, realm: &RealmId) -> Result<()> {
    if &ghost.realm_ghost_id().realm_id != realm {
        return Err(BridgeError::App(
            "Ghost mapping belongs to another Realm".into(),
        ));
    }
    Err(BridgeError::Runtime(
        "unsupported Ghost delivery: cannot retain Ghost actor_id and gateway executed_by separately".into()
    ))
}

#[test]
fn two_keyless_authors_cannot_fall_back_to_gateway_signatures() {
    let id = |seed| arkret::EventId::from_digest(arkret::DigestSuite::Sha256, [seed; 32]);
    let realm = RealmId::from_event_id(&id(1));
    for seed in [2, 3] {
        let author = GhostActorId::new(RealmGhostId::from_creation(realm.clone(), &id(seed)));
        let decoded: arkret::ActorId =
            serde_json::from_value(serde_json::to_value(&author).unwrap()).unwrap();
        assert_eq!(decoded.as_realm_ghost_id(), Some(author.realm_ghost_id()));
        assert!(decoded.require_signing_principal_id().is_err());
        let error = require_ghost_delivery(&author, &realm).unwrap_err();
        assert!(error.is_retriable());
        assert!(error.to_string().contains("unsupported Ghost delivery"));
    }
}

/// Immutable accepted keyless Ghost identity; business delivery uses a
/// Realm-scoped managed gateway Device.
pub(crate) struct ProvisionedGhostActor {
    pub(crate) actor_id: GhostActorId,
    pub(crate) realm_ghost_id: RealmGhostId,
    pub(crate) creation_ref: arkret::CommittedEventRef,
}

/// Local authoring input. The Ghost identity belongs to its Realm and holds no keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostProvisionAuthoringRequest {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub realm_id: RealmId,
    pub external_ref: GhostExternalTuple,
    pub display_name: Option<String>,
}

/// The provider owns preparation of the standing-grant `ak.realm.ghost.create` Event.
#[async_trait::async_trait]
pub trait GhostProvisionRequestProvider: Send + Sync {
    async fn author_request(
        &self,
        request: &GhostProvisionAuthoringRequest,
    ) -> Result<PreparedGhost>;
}

pub(crate) fn require_ghost_provision_provider(
    provider: Option<&Arc<dyn GhostProvisionRequestProvider>>,
) -> Result<&dyn GhostProvisionRequestProvider> {
    provider.map(AsRef::as_ref).ok_or_else(|| {
        BridgeError::Config(
            "Ghost provisioning requires an Applet-managed authoring provider".to_owned(),
        )
    })
}

// Ghost provisioning threads one distinct external-identity field per
// parameter; bundling them into a struct would let two of them be swapped
// at a call site without a type error.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn provision_ghost_actor(
    edge: &Arc<runtime::ArkretEdge>,
    store: std::sync::Arc<MessageStore>,
    provider: &dyn GhostProvisionRequestProvider,
    config: &runtime::Config,
    protocol: &str,
    tenant: &str,
    external_user_id: &str,
    display_name: Option<&str>,
    realm_id: &str,
) -> Result<ProvisionedGhostActor> {
    // Provisioning a first-seen external user is a multi-step unit: prepare the
    // request in the durable ledger, author it, then submit. Serialize it so two
    // concurrent deliveries for the same user cannot each start their own unit
    // before either has reached the ledger.
    let _provision_guard = GHOST_PROVISION_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let external_ref = GhostExternalTuple {
        protocol: normalized_external_id(protocol),
        instance_id: normalized_external_id(tenant),
        external_id: normalized_external_id(external_user_id),
    };
    if external_ref.protocol.is_empty()
        || external_ref.instance_id.is_empty()
        || external_ref.external_id.is_empty()
    {
        return Err(BridgeError::App(
            "Ghost provision external identity tuple must be complete".to_owned(),
        ));
    }
    let authoring_request = GhostProvisionAuthoringRequest {
        applet_id: AppletId::new(config.arkret.applet_id.clone())?,
        service_id: edge.service_actor_id().clone(),
        realm_id: RealmId::new(realm_id.to_owned())?,
        external_ref,
        display_name: display_name.map(ToOwned::to_owned),
    };
    let idempotency_key = ghost_provision_idempotency_key(
        &config.arkret.applet_id,
        realm_id,
        &authoring_request.external_ref.protocol,
        &authoring_request.external_ref.instance_id,
        &authoring_request.external_ref.external_id,
    );
    let request_json = match store
        .clone()
        .prepared_ghost_provision_async(idempotency_key.clone())
        .await?
    {
        Some(request_json) => request_json,
        None => {
            let request = provider.author_request(&authoring_request).await?;
            let _ = validate_authored_ghost_request(&authoring_request, &request)?;
            let request_json = serde_json::to_string(&request).map_err(|error| {
                BridgeError::App(format!("Ghost provision encode failed: {error}"))
            })?;
            store
                .prepare_ghost_provision_async(idempotency_key.clone(), request_json)
                .await?
        }
    };
    let prepared: PreparedGhost = serde_json::from_str(&request_json).map_err(|error| {
        BridgeError::Database(format!("stored Ghost creation invalid: {error}"))
    })?;
    let realm_ghost_id = validate_authored_ghost_request(&authoring_request, &prepared)?;
    let creation_ref = edge.submit_event_committed(&prepared.create_event).await?;
    let actor_id = GhostActorId::new(realm_ghost_id.clone());
    Ok(ProvisionedGhostActor {
        actor_id,
        realm_ghost_id,
        creation_ref,
    })
}

fn validate_authored_ghost_request(
    expected: &GhostProvisionAuthoringRequest,
    prepared: &PreparedGhost,
) -> Result<RealmGhostId> {
    use arkret_event_draft::EventPayloadExt as _;

    if prepared.realm_id != expected.realm_id {
        return Err(BridgeError::Arkret(
            "Ghost creation Realm differs from expected coordinates".into(),
        ));
    }
    prepared.create_event.verify_identity()?;
    let service_actor = arkret::ActorId::service(expected.service_id.clone());
    let expected_scope = arkret::ScopeRef::RealmControl {
        realm_id: expected.realm_id.clone(),
    };
    if prepared.create_event.kind != arkret::EventKind::RealmGhostCreate
        || prepared.create_event.actor_id != service_actor
        || prepared.create_event.scope_ref != expected_scope
        || prepared.create_event.executed_by.is_some()
        || prepared.create_event.applet_id.as_ref() != Some(&expected.applet_id)
    {
        return Err(BridgeError::Arkret(
            "Ghost creation envelope does not match ak.realm.ghost.create".into(),
        ));
    }
    let payload = prepared.create_event.event().as_realm_ghost_create()?;
    payload.validate()?;
    if payload.applet_id != expected.applet_id
        || prepared
            .create_event
            .authorization_ref
            .as_ref()
            .map(|r| r.as_str())
            != Some(payload.authorization_ref.as_str())
        || GhostExternalTuple::from(&payload.external_ref) != expected.external_ref
    {
        return Err(BridgeError::Arkret(
            "Ghost creation payload is bound to different Applet, grant, or external identity"
                .into(),
        ));
    }
    Ok(RealmGhostId::from_creation(
        expected.realm_id.clone(),
        prepared.create_event.event_id(),
    ))
}

/// Map a `BridgeError` variant to a stable, plaintext-free `error_code` for the
/// `ak.applet.bridge_error` payload (§16: the code is a coarse class, not the
/// underlying message text, so it never leaks external content).
pub(crate) fn bridge_error_code(error: &BridgeError) -> &'static str {
    match error {
        BridgeError::Arkret(_) => "arkret_unavailable",
        BridgeError::Database(_) => "bridge_storage_error",
        BridgeError::Runtime(_) => "bridge_runtime_error",
        BridgeError::App(_) => "app_adapter_error",
        BridgeError::Config(_) => "bridge_misconfigured",
        BridgeError::Other(_) => "bridge_internal_error",
    }
}

pub(crate) fn bridge_error_class(error: &BridgeError) -> AppletBridgeErrorClass {
    match error {
        BridgeError::Config(_) => AppletBridgeErrorClass::Policy,
        BridgeError::App(_) => AppletBridgeErrorClass::Schema,
        BridgeError::Arkret(_)
        | BridgeError::Database(_)
        | BridgeError::Runtime(_)
        | BridgeError::Other(_) => AppletBridgeErrorClass::ExternalNetwork,
    }
}

pub(crate) fn external_ref_for_message(
    config: &runtime::Config,
    msg: &InboundAppMessage,
) -> Result<ChannelOrigin> {
    ChannelOrigin::new(
        bridge_protocol(config),
        bridge_tenant(config),
        &msg.app_channel,
        &msg.app_message_id,
    )
}

pub(crate) fn external_ref_for_delete(
    config: &runtime::Config,
    delete: &InboundAppDelete,
) -> Result<ChannelOrigin> {
    ChannelOrigin::new(
        bridge_protocol(config),
        bridge_tenant(config),
        &delete.app_channel,
        delete
            .source_event_id
            .as_deref()
            .unwrap_or(&delete.app_message_id),
    )
}

#[test]
fn business_origin_is_closed_and_channel_scoped() {
    let origin = |instance: &str, channel: &str| {
        ChannelOrigin::new("slack".into(), instance.into(), channel, "42")
    };
    let value = serde_json::to_value(origin("a", "channel").unwrap()).unwrap();
    assert_eq!(
        value,
        json!({"protocol":"slack","instance_id":"a","location_id":"channel","event_id":"42"})
    );
    assert_ne!(
        value,
        serde_json::to_value(origin("b", "channel").unwrap()).unwrap()
    );
    assert!(origin("a", "ak:channel").is_err());
    assert!(origin("a", " channel ").is_err());
    assert!(origin("a", &"x".repeat(257)).is_err());
}

/// The external location reference identifying one app channel, in the §10.1
/// match vocabulary (`protocol` / `network_id` / `location_id`).
pub(crate) fn portal_location_ref(config: &runtime::Config, app_channel: &str) -> Value {
    json!({
        "schema": EXTERNAL_REF_SCHEMA,
        "protocol": bridge_protocol(config),
        "network_id": bridge_tenant(config),
        "location_id": normalized_external_id(app_channel),
    })
}

#[async_trait::async_trait]
impl GhostProvisionRequestProvider
    for runtime::managed_actor_authoring::ManagedActorManagerService
{
    async fn author_request(
        &self,
        request: &GhostProvisionAuthoringRequest,
    ) -> Result<PreparedGhost> {
        self.prepare_ghost(
            &request.applet_id,
            &request.realm_id,
            &request.external_ref,
            request.display_name.clone(),
        )
        .await
    }
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    #[test]
    fn provision_key_separates_realms_applets_and_delimiters() {
        let key = ghost_provision_idempotency_key("applet", "realm", "p", "t", "u");
        for args in [
            ["other", "realm", "p", "t", "u"],
            ["applet", "other", "p", "t", "u"],
            ["applet", "realm", "p\u{1f}t", "", "u"],
        ] {
            assert_ne!(
                key,
                ghost_provision_idempotency_key(args[0], args[1], args[2], args[3], args[4])
            );
        }
        assert_ne!(
            ghost_provision_idempotency_key("a", "r", "p\u{1f}t", "x", "u"),
            ghost_provision_idempotency_key("a", "r", "p", "t\u{1f}x", "u")
        );
    }

    struct RejectingProvider;

    #[async_trait::async_trait]
    impl GhostProvisionRequestProvider for RejectingProvider {
        async fn author_request(
            &self,
            _request: &GhostProvisionAuthoringRequest,
        ) -> Result<PreparedGhost> {
            Err(BridgeError::Config("fixture provider invoked".to_owned()))
        }
    }

    #[test]
    fn missing_authoring_provider_fails_closed() {
        assert!(require_ghost_provision_provider(None).is_err());
    }

    #[tokio::test]
    async fn installed_authoring_provider_is_the_only_request_source() {
        let provider: Arc<dyn GhostProvisionRequestProvider> = Arc::new(RejectingProvider);
        let selected = require_ghost_provision_provider(Some(&provider)).unwrap();
        let request = GhostProvisionAuthoringRequest {
            applet_id: AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001".to_owned())
                .unwrap(),
            service_id: DidCoreId::new("ak:did_core:webvh:z6mkservice").unwrap(),
            realm_id: RealmId::new(
                "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
            )
            .unwrap(),
            external_ref: GhostExternalTuple {
                protocol: "fixture".to_owned(),
                instance_id: "tenant-1".to_owned(),
                external_id: "user-1".to_owned(),
            },
            display_name: None,
        };

        let error = selected.author_request(&request).await.unwrap_err();
        assert!(error.to_string().contains("fixture provider invoked"));
    }
}
