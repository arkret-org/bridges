//! Durable native managed Device authoring over the host's existing private store.

use std::sync::Arc;

use arkret::canonical::{canonical_json_bytes, canonical_sha256};
use arkret::http_client::Client;
use arkret::signatures::{
    Ed25519PayloadSigner, EventSigner as _, PublicKeyMaterial, SignEventOptions, sign_event,
};
use arkret::{
    ActorId, AppletManagedDeviceMetadata, AuthoredEvent, DeviceId, Did, EventAdmissionSubmission,
    ScopeRef, StreamCommit,
};
use arkret_canonical::Timestamp;
use arkret_event_draft::TypedEventDraft;
use arkret_models_kernel::authority_commit::{
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_models_kernel::events_payloads::device_identity::AppletManagedDeviceScopes;
use arkret_wire::{AuthoritySubmitResponseBody, DetachedSignatureContext, event_spec};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};

use crate::managed_actor_authoring::{DeviceEdge, DeviceStore, ManagedActorAuthoringService};
use crate::{ArkretEdge, BridgeError, Result, run_blocking};

// Build nested device futures off the parent poll frame. The caller
// awaits each step immediately, preserving device custody and cancellation.
#[inline(never)]
fn device_step<F: std::future::Future>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}

mod attachment;
mod media;
pub use media::{AttachmentWriter, VerifiedMedia};
mod business;
pub use business::{ReactionChange, ReactionEmoji};
mod content;
mod content_roots;
mod inbox;
mod installation_source;
mod mls;
mod portal;
pub use portal::PortalAccess;
mod processing;
mod read_source;
mod revocation;
mod stream;
mod worker;
pub use content::{NativeContent, NativeContentRecipient, NativeContentSink};
pub use inbox::ManagedQueueProgress;
pub use processing::{
    NativeReplyClaim, NativeReplyPreparation, NativeReplyTicket, PendingNativeReply,
};
pub use read_source::ManagedDeviceReader;
pub use stream::ManagedStreamProgress;
pub use worker::ManagedDeviceWorkers;

/// A local durable operation plan, not another protocol authorization carrier.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialManagedDevicePlan {
    pub operation_id: String,
    pub actor_id: ActorId,
    pub scopes: AppletManagedDeviceScopes,
    pub not_before: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRecord {
    plan: InitialManagedDevicePlan,
    endpoint_did: Did,
    device_seed: String,
    hpke_private_key: String,
    creation: arkret::Event,
    creation_commit: StreamCommit,
    #[serde(default)]
    mls: mls::ManagedMlsState,
}

impl crate::managed_actor_authoring::DeviceValue for DeviceRecord {
    const PREFIX: &'static str = "managed-device/v1/";
}

/// A real accepted Device. Current business permission remains Station-owned.
pub struct ManagedDevice {
    pub actor_id: ActorId,
    pub device_id: DeviceId,
    pub authorization_event_id: arkret::EventId,
    pub authorization_commit: StreamCommit,
    pub governance_generation: u64,
    pub governance_station: arkret::DidCoreId,
    consume_route: inbox::ConsumeRoute,
    client: Client,
    signer: Ed25519PayloadSigner,
    operation_id: String,
    effective_scope: ScopeRef,
}

impl ManagedDevice {
    pub fn effective_scope(&self) -> &ScopeRef {
        &self.effective_scope
    }

    pub fn client(&self) -> &Client {
        &self.client
    }
    pub fn signer(&self) -> &Ed25519PayloadSigner {
        &self.signer
    }
}

pub struct ManagedDeviceRuntime {
    edge: DeviceEdge,
    authoring: Arc<ManagedActorAuthoringService>,
    store: Arc<DeviceStore>,
}

pub(crate) fn validate_transport_identity(
    edge: &ArkretEdge,
    metadata: &AppletManagedDeviceMetadata,
    device_key: &SigningKey,
) -> Result<()> {
    metadata.validate()?;
    if metadata.applet_id.as_str() != edge.applet_id()
        || device_key.verifying_key() == edge.signer().verifying_key()
    {
        return Err(BridgeError::App(
            "managed Device transport identity or key is misbound".into(),
        ));
    }
    Ok(())
}

fn invalid(detail: impl std::fmt::Display) -> BridgeError {
    BridgeError::Database(detail.to_string())
}
fn key(plan: &InitialManagedDevicePlan) -> Result<String> {
    Ok(format!(
        "managed-device/v1/{}",
        canonical_sha256(&(&plan.actor_id, &plan.operation_id))?
    ))
}
fn seed(raw: &str) -> Result<[u8; 32]> {
    arkret::base64url_decode(raw)?
        .try_into()
        .map_err(|_| invalid("managed Device signing seed is not 32 bytes"))
}
fn payload(record: &DeviceRecord) -> Result<arkret_models_applet::RealmActorEndpointKey> {
    let payload = crate::managed_authoring::creation_payload(&record.creation)?;
    if payload.active_endpoint_keys.len() != 1 {
        return Err(invalid("ambiguous local endpoint"));
    }
    Ok(payload.active_endpoint_keys[0].clone())
}
impl ManagedDeviceRuntime {
    async fn control_state(
        &self,
        actor: &ActorId,
    ) -> Result<arkret_models_applet::RealmActorStateValue> {
        let id = actor
            .as_realm_actor_id()
            .ok_or_else(|| invalid("Realm actor required"))?;
        let route = self.edge.realm_route(&id.realm_id).await?;
        let control_selector = arkret::CurrentSelector::RealmActorState {
            actor_id: actor.clone(),
        };
        let request = arkret::RealmActorMaterialRequestBody::Current {
            actor_id: actor.clone(),
            request_nonce: crate::realm_governance::nonce()?,
            selectors: vec![control_selector.clone()],
        };
        let verified = route
            .material(
                &request,
                &ActorId::service(self.edge.service_actor_id().clone()),
            )
            .await?;
        let arkret::RealmActorMaterial::Current { entries, .. } = &verified.material().material
        else {
            return Err(invalid("current control query returned another purpose"));
        };
        let row = |target: &arkret::CurrentSelector| -> Result<(
            &arkret::CurrentRevision,
            &serde_json::Value,
            &arkret::CommittedEventRef,
        )> {
            entries
                .iter()
                .find_map(|entry| match entry {
                    arkret::RealmActorMaterialCurrentEntry::Present {
                        current_state:
                            arkret::CurrentState::Value {
                                selector,
                                revision,
                                value,
                                ..
                            },
                        source_ref,
                    } if selector == target => Some((revision, value, source_ref)),
                    _ => None,
                })
                .ok_or_else(|| invalid("required current Realm control row missing"))
        };
        let (_, control, _) = row(&control_selector)?;
        let state: arkret_models_applet::RealmActorStateValue =
            serde_json::from_value(control.clone())?;
        if state.applet_id != *self.edge.applet_identifier()
            || state.service_id != *self.edge.service_actor_id()
        {
            return Err(invalid("Bot no longer belongs to this installed Service"));
        }
        Ok(state)
    }
    pub fn new(edge: Arc<ArkretEdge>) -> Result<Self> {
        let authoring = Arc::new(ManagedActorAuthoringService::new(edge.clone())?);
        Ok(Self {
            store: Arc::new(DeviceStore::new(authoring.clone())),
            authoring,
            edge: DeviceEdge::new(edge),
        })
    }

    /// Bootstrap only explicitly configured actions in each creation's exact
    /// scope. Existing operations recover their stored plan without widening.
    pub async fn bootstrap_configured_devices(&self) -> Result<Vec<ManagedDevice>> {
        let Some(config) = self.edge.device_config() else {
            return Ok(Vec::new());
        };
        config.validate()?;
        let seconds: i64 = config.lifetime_seconds.try_into().map_err(|_| {
            BridgeError::Config("managed Device lifetime exceeds the clock range".into())
        })?;
        let lifetime = Some(jiff::SignedDuration::from_secs(seconds)).ok_or_else(|| {
            BridgeError::Config("managed Device lifetime exceeds the clock range".into())
        })?;
        let mut actions = config.actions.clone();
        actions.sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
        actions.dedup();
        let actors = self.authoring.managed_actor_ids().await?;
        use futures::StreamExt as _;
        let mut devices = futures::stream::iter(actors)
            .map(|actor| {
                let actions = &actions;
                async move {
                    let device = match self.bootstrap_actor(&actor, actions, lifetime).await {
                        Ok(device) => device,
                        Err(error) => {
                            tracing::warn!(account = %actor, %error, "managed Device bootstrap remains unavailable for this Account");
                            return None;
                        }
                    };
                    if config.mls && let Err(error) = self.maintain_mls_key_packages(&device, config.key_package_inventory_target).await {
                        tracing::warn!(account = %actor, %error, "native MLS publication remains pending");
                    }
                    Some(device)
                }
            })
            .buffer_unordered(8)
            .filter_map(|device| async move { device })
            .collect::<Vec<_>>()
            .await;
        devices.sort_by(|left, right| {
            (&left.actor_id, &left.device_id).cmp(&(&right.actor_id, &right.device_id))
        });
        Ok(devices)
    }

    async fn bootstrap_actor(
        &self,
        actor: &ActorId,
        actions: &[arkret_wire::CapabilityActionId],
        lifetime: jiff::SignedDuration,
    ) -> Result<ManagedDevice> {
        if actor.as_realm_actor_id().is_none() {
            return Err(invalid("managed creation requires a Realm actor"));
        }
        let actor_id = actor.clone();
        let original = self.authoring.managed_creation(actor).await?;
        let creation = &original.event;
        let scope = crate::managed_authoring::creation_payload(creation)?.creation_scope;
        let current = device_step(|| self.control_state(actor)).await?;
        let operation_id = format!(
            "initial-device/{}/{}",
            creation.event_id, current.control_generation
        );
        if let Some(device) =
            device_step(|| self.recover_initial_device(&actor_id, &operation_id, &scope)).await?
        {
            return Ok(device);
        }
        let now =
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let expires_at = now.checked_add(lifetime).ok_or_else(|| {
            BridgeError::Config("managed Device expiry exceeds the clock range".into())
        })?;
        let scopes = AppletManagedDeviceScopes::new(vec![
            arkret_models_kernel::events_payloads::device_identity::AppletManagedDeviceScope {
                effective_scope: scope.clone(),
                actions: actions.to_vec(),
            },
        ])?;
        device_step(|| {
            self.authorize_initial_device(
                InitialManagedDevicePlan {
                    operation_id,
                    actor_id,
                    scopes,
                    not_before: now,
                    expires_at,
                },
                &scope,
            )
        })
        .await
    }

    /// Recover the stored plan and its exact signed authorization. A host must
    /// not recompute a new expiry or scope while recovering the same operation.
    pub async fn recover_initial_device(
        &self,
        actor_id: &ActorId,
        operation_id: &str,
        effective_scope: &ScopeRef,
    ) -> Result<Option<ManagedDevice>> {
        if self.is_retired_device(actor_id, operation_id).await? {
            return Err(invalid("this Device operation was permanently retired"));
        }
        let operation_key = format!(
            "managed-device/v1/{}",
            canonical_sha256(&(actor_id, operation_id))?
        );
        let Some(raw) = self.read(&operation_key).await? else {
            return Ok(None);
        };
        let record: DeviceRecord = self.decrypt_device_record(&operation_key, &raw).await?;
        if record.plan.actor_id != *actor_id || record.plan.operation_id != operation_id {
            return Err(invalid(
                "recovered Device operation belongs to another Account or operation",
            ));
        }
        self.validate(&record)?;
        self.authorize_initial_device(record.plan, effective_scope)
            .await
            .map(Some)
    }

    async fn read(&self, operation_key: &str) -> Result<Option<String>> {
        let store = self.store.clone();
        let operation_key = operation_key.to_owned();
        run_blocking(move || store.load(&operation_key)).await
    }

    async fn cas(
        &self,
        operation_key: &str,
        previous: Option<String>,
        next: String,
    ) -> Result<bool> {
        let store = self.store.clone();
        let operation_key = operation_key.to_owned();
        run_blocking(move || {
            store.compare_exchange_batch(
                &[(operation_key.clone(), previous)],
                &[(operation_key, Some(next))],
            )
        })
        .await
    }

    async fn decrypt_device_record(&self, key: &str, raw: &str) -> Result<DeviceRecord> {
        // Deep private MLS/stream records must not consume the caller's poll
        // stack or block its executor during authenticated decryption/decoding.
        let store = self.store.clone();
        let key = key.to_owned();
        let raw = raw.to_owned();
        run_blocking(move || store.open(&key, &raw)).await
    }

    async fn decode(
        &self,
        operation_key: &str,
        raw: &str,
        plan: &InitialManagedDevicePlan,
    ) -> Result<DeviceRecord> {
        let record: DeviceRecord = self.decrypt_device_record(operation_key, raw).await?;
        if canonical_json_bytes(&record.plan)? != canonical_json_bytes(plan)? {
            return Err(invalid(
                "managed Device operation was already bound to another plan",
            ));
        }
        self.validate(&record)?;
        Ok(record)
    }

    fn validate(&self, record: &DeviceRecord) -> Result<()> {
        let endpoint = payload(record)?;
        let signer = SigningKey::from_bytes(&seed(&record.device_seed)?);
        let public = arkret::crypto::hpke::x25519_public_key(&seed(&record.hpke_private_key)?)
            .map_err(invalid)?;
        if crate::managed_authoring::creation_actor(&record.creation)? != record.plan.actor_id
            || record.creation_commit.event_ref != record.creation.event_id
            || endpoint.device_public_key_did.as_str() != record.endpoint_did.as_str()
            || endpoint.device_public_key_did.as_str()
                != format!(
                    "did:key:{}",
                    arkret::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes())
                )
            || endpoint.hpke_key != arkret::identity_root::x25519_public_multikey(&public)
        {
            return Err(invalid("stored endpoint differs from Service endorsement"));
        }
        Ok(())
    }
    pub async fn authorize_initial_device(
        &self,
        plan: InitialManagedDevicePlan,
        effective_scope: &ScopeRef,
    ) -> Result<ManagedDevice> {
        let now = Timestamp::now();
        if now < plan.not_before
            || now >= plan.expires_at
            || plan.scopes.entries().len() != 1
            || &plan.scopes.entries()[0].effective_scope != effective_scope
        {
            return Err(invalid("endpoint outside local scope or lifetime"));
        }
        let original = self.authoring.managed_creation(&plan.actor_id).await?;
        let candidate = crate::managed_authoring::creation_payload(&original.event)?;
        if &candidate.creation_scope != effective_scope {
            return Err(invalid("endpoint outside endorsed Realm scope"));
        }
        let current = self.control_state(&plan.actor_id).await?;
        use arkret_models_applet::RealmActorStatusSetPayloadState::Active;
        if current.owner_status != Active
            || current.governance_status != Active
            || candidate.registration_ref != current.registration_ref
        {
            return Err(invalid("initial Bot endpoint no longer active"));
        }
        let local = self.authoring.endpoint_for(&plan.actor_id).await?;
        let operation = key(&plan)?;
        let endpoint = current
            .active_endpoint_keys
            .iter()
            .find(|p| p.device_id == local.device_id)
            .ok_or_else(|| invalid("unendorsed Bot endpoint"))?;
        let raw = match self.read(&operation).await? {
            Some(raw) => raw,
            None => {
                let record = DeviceRecord {
                    plan: plan.clone(),
                    creation: original.event.clone(),
                    creation_commit: original.commit.clone(),
                    endpoint_did: Did::new(endpoint.device_public_key_did.as_str())?,
                    device_seed: arkret::base64url_encode(local.seed),
                    hpke_private_key: arkret::base64url_encode(local.hpke),
                    mls: Default::default(),
                };
                self.validate(&record)?;
                let raw = self.store.seal(&operation, &record)?;
                if self.cas(&operation, None, raw.clone()).await? {
                    raw
                } else {
                    self.read(&operation)
                        .await?
                        .ok_or_else(|| invalid("missing endpoint after concurrent creation"))?
                }
            }
        };
        let record = self.decode(&operation, &raw, &plan).await?;
        let p = payload(&record)?;
        if &p != endpoint
            || record.creation_commit != original.commit
            || record.creation != original.event
        {
            return Err(invalid("current endpoint differs from accepted creation"));
        }
        let commit = record.creation_commit.clone();
        let device_key = SigningKey::from_bytes(&seed(&record.device_seed)?);
        let metadata = AppletManagedDeviceMetadata {
            actor_id: plan.actor_id.clone(),
            device_id: p.device_id.clone(),
            authorization_event_id: record.creation.event_id.clone(),
            applet_id: candidate.applet_id,
            effective_scope: effective_scope.clone(),
        };
        let realm = plan
            .actor_id
            .as_realm_actor_id()
            .ok_or_else(|| invalid("Realm actor required"))?
            .realm_id
            .clone();
        let route = self.edge.realm_route(&realm).await?;
        let key_method = format!(
            "did:key:{}",
            arkret::ed25519_pubkey_to_did_key_multibase(device_key.verifying_key().as_bytes())
        );
        let fragment = key_method
            .strip_prefix("did:key:")
            .ok_or_else(|| invalid("Device key fingerprint missing"))?;
        self.edge.validate_transport(&metadata, &device_key)?;
        let client = route.client.clone().with_managed_device_http_signer(
            metadata,
            route.authority.current_service_id().clone(),
            arkret::http_client::HttpMessageSigner::new(
                format!("{key_method}#{fragment}"),
                device_key.clone(),
            ),
        )?;
        let method = endpoint_method(&record)?;
        Ok(ManagedDevice {
            operation_id: plan.operation_id.clone(),
            effective_scope: effective_scope.clone(),
            actor_id: plan.actor_id,
            device_id: p.device_id,
            authorization_event_id: record.creation.event_id.clone(),
            authorization_commit: commit,
            governance_generation: route.authority.current_generation(),
            governance_station: route.authority.current_service_id().clone(),
            consume_route: route.into(),
            signer: Ed25519PayloadSigner::new(device_key, record.endpoint_did, method),
            client,
        })
    }
}

fn endpoint_method(record: &DeviceRecord) -> Result<arkret::DidUrl> {
    // HTTP key IDs use the fingerprint. The event and MLS proof binds the endorsed device ID.
    arkret::DidUrl::new(format!(
        "{}#{}",
        record.endpoint_did,
        payload(record)?.device_id
    ))
    .map_err(invalid)
}
