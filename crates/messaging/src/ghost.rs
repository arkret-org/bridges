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
use crate::types::{InboundAppChange, InboundAppMessage};
use crate::{EXTERNAL_REF_SCHEMA, runtime};

static GHOST_PROVISION_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

pub(crate) fn external_id_object_ref_digest(value: &str) -> String {
    use sha2::{Digest, Sha256};

    format!("sha256:{}", hex::encode(Sha256::digest(value.as_bytes())))
}

pub(crate) fn bridge_protocol(config: &runtime::Config) -> String {
    config.bridge.bridge_id.clone()
}

pub(crate) fn bridge_tenant(config: &runtime::Config) -> String {
    config
        .bridge
        .tenant_id
        .clone()
        .unwrap_or_else(|| config.arkret.service_did.to_string())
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
    #[serde(skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
}

impl ChannelOrigin {
    fn new(
        protocol: String,
        instance_id: String,
        channel: &str,
        event: Option<&str>,
    ) -> Result<Self> {
        if event.is_some_and(|id| id.is_empty() || id.starts_with("ak:")) {
            return Err(BridgeError::App("invalid external event identity".into()));
        }
        Ok(Self {
            channel: MessageChannel::new(protocol, instance_id, channel)?,
            event_id: event.map(str::to_owned),
        })
    }
}

/// Immutable accepted keyless Ghost identity; business delivery uses a
/// Realm-scoped managed gateway Device.
pub(crate) struct ProvisionedGhostActor {
    pub(crate) actor_id: GhostActorId,
    pub(crate) display_name: String,
    pub(crate) creation_ref: arkret::CommittedEventRef,
}

/// Local authoring input. The Ghost identity belongs to its Realm and holds no keys.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GhostProvisionAuthoringRequest {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub realm_id: RealmId,
    pub external_ref: GhostExternalTuple,
    pub display_name: Option<String>,
}

pub(crate) async fn provision_ghost_actor(
    edge: &Arc<runtime::ArkretEdge>,
    store: Arc<MessageStore>,
    manager: &runtime::managed_actor_authoring::ManagedActorManagerService,
    applet_id: AppletId,
    realm_id: RealmId,
    external_ref: GhostExternalTuple,
) -> Result<ProvisionedGhostActor> {
    // Provisioning a first-seen external user is a multi-step unit: prepare the
    // request in the durable ledger, author it, then submit. Serialize it so two
    // concurrent deliveries for the same user cannot each start their own unit
    // before either has reached the ledger.
    let _provision_guard = GHOST_PROVISION_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    if external_ref.protocol.is_empty()
        || external_ref.instance_id.is_empty()
        || external_ref.external_id.is_empty()
    {
        return Err(BridgeError::App(
            "Ghost provision external identity tuple must be complete".to_owned(),
        ));
    }
    let authoring_request = GhostProvisionAuthoringRequest {
        applet_id,
        service_id: edge.service_actor_id().clone(),
        realm_id,
        display_name: Some(external_ref.external_id.clone()),
        external_ref,
    };
    let idempotency_key = ghost_provision_idempotency_key(
        authoring_request.applet_id.as_str(),
        authoring_request.realm_id.as_str(),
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
            let request = manager
                .prepare_ghost(
                    &authoring_request.applet_id,
                    &authoring_request.realm_id,
                    &authoring_request.external_ref,
                    authoring_request.display_name.clone(),
                )
                .await?;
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
    let (realm_ghost_id, display_name) =
        validate_authored_ghost_request(&authoring_request, &prepared)?;
    let creation_ref = edge.submit_event_committed(&prepared.create_event).await?;
    let actor_id = GhostActorId::new(realm_ghost_id);
    Ok(ProvisionedGhostActor {
        actor_id,
        display_name,
        creation_ref,
    })
}

fn validate_authored_ghost_request(
    expected: &GhostProvisionAuthoringRequest,
    prepared: &PreparedGhost,
) -> Result<(RealmGhostId, String)> {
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
    Ok((
        RealmGhostId::from_creation(expected.realm_id.clone(), prepared.create_event.event_id()),
        payload.display_name,
    ))
}

/// Map a `BridgeError` variant to a stable, plaintext-free `error_code` for the
/// `ak.applet.bridge_error` payload (§16: the code is a coarse class, not the
/// underlying message text, so it never leaks external content).
pub(crate) fn bridge_error_code(error: &BridgeError) -> &'static str {
    match error {
        BridgeError::Schema(_) => "external_invalid_response",
        BridgeError::AuditUnauthorized => "audit_unauthorized",
        BridgeError::RateLimited => "external_rate_limited",
        BridgeError::Authentication => "external_authentication_failed",
        BridgeError::Arkret(_) => "arkret_unavailable",
        BridgeError::Database(_) => "bridge_storage_error",
        BridgeError::Runtime(_) => "bridge_runtime_error",
        BridgeError::Rejected(_) => "external_rejected",
        BridgeError::DeliveryUnknown => "external_delivery_unknown",
        BridgeError::NotSent(_) => "external_not_sent",
        BridgeError::App(_) => "app_adapter_error",
        BridgeError::Config(_) => "bridge_misconfigured",
        BridgeError::Other(_) => "bridge_internal_error",
    }
}

pub(crate) fn bridge_error_class(error: &BridgeError) -> AppletBridgeErrorClass {
    match error {
        BridgeError::Config(_) | BridgeError::AuditUnauthorized | BridgeError::Rejected(_) => {
            AppletBridgeErrorClass::Policy
        }
        BridgeError::Authentication => AppletBridgeErrorClass::Authentication,
        BridgeError::RateLimited => AppletBridgeErrorClass::RateLimit,
        BridgeError::App(_) => AppletBridgeErrorClass::Policy,
        BridgeError::Schema(_) => AppletBridgeErrorClass::Schema,
        BridgeError::DeliveryUnknown
        | BridgeError::NotSent(_)
        | BridgeError::Arkret(_)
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
        Some(&msg.app_message_id),
    )
}

pub(crate) fn external_ref_for_change(
    config: &runtime::Config,
    change: &InboundAppChange,
) -> Result<ChannelOrigin> {
    ChannelOrigin::new(
        bridge_protocol(config),
        bridge_tenant(config),
        &change.app_channel,
        change.source_event_id.as_deref(),
    )
}

#[test]
fn business_origin_is_closed_and_channel_scoped() {
    let origin = |instance: &str, channel: &str| {
        ChannelOrigin::new("slack".into(), instance.into(), channel, Some("42"))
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
    let location_only =
        ChannelOrigin::new("slack".into(), " a ".into(), " channel ", None).unwrap();
    assert_eq!(
        serde_json::to_value(location_only).unwrap(),
        json!({
            "protocol":"slack", "instance_id":" a ", "location_id":" channel "
        })
    );
    assert!(origin("a", &"x".repeat(257)).is_err());
}

/// The external location reference identifying one app channel, in the §10.1
/// match vocabulary (`protocol` / `network_id` / `location_id`).
pub(crate) fn portal_location_ref(config: &runtime::Config, app_channel: &str) -> Value {
    json!({
        "schema": EXTERNAL_REF_SCHEMA,
        "protocol": bridge_protocol(config),
        "network_id": bridge_tenant(config),
        "location_id": app_channel,
    })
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
}
