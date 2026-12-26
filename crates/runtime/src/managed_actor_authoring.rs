//! Applet Service authoring for keyless Ghosts and independently keyed Bot endpoints.
use std::sync::Arc;

use arkret::canonical::{canonical_json_bytes, canonical_sha256};
use arkret::{AppletId, AppletManagedActorAuthoringRequest, AppletManagedActorPurpose, Event};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate as runtime;
use crate::managed_actor_store::{
    ManagedActorAuthoringClaim, ManagedActorIdentityRecord, ManagedActorStore,
};
use crate::{BridgeError, PreparedGhost, PreparedManagedActor, Result};

mod device_access;
pub(crate) use device_access::{DeviceEdge, DeviceStore, DeviceValue};
pub struct ManagedActorManagerService {
    pub(crate) authoring: Arc<ManagedActorAuthoringService>,
}
impl ManagedActorManagerService {
    pub fn new(edge: Arc<runtime::ArkretEdge>) -> Result<Self> {
        Ok(Self {
            authoring: Arc::new(ManagedActorAuthoringService::new(edge)?),
        })
    }
    pub fn open_deployment(edge: Arc<runtime::ArkretEdge>) -> Result<Self> {
        Self::new(edge)
    }
    pub(crate) fn require_edge(&self, edge: &Arc<runtime::ArkretEdge>) -> Result<()> {
        if !Arc::ptr_eq(edge, &self.authoring.edge) {
            return Err(BridgeError::Config(
                "manager belongs to a different edge".into(),
            ));
        }
        Ok(())
    }
    pub async fn author(&self, request: &AppletManagedActorAuthoringRequest) -> Result<Event> {
        Ok(self.authoring.author_candidate(request).await?.create_event)
    }
}
const AUTHORING_LEASE_SECS: i64 = 30;
const AUTHORING_WAIT_ATTEMPTS: usize = 300;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedActorIdentity {
    pub(crate) device_id: arkret::DeviceId,
    pub(crate) seed: [u8; 32],
    pub(crate) hpke: Vec<u8>,
}
/// Durable authoring authority shared by bridge and agent hosts.
pub struct ManagedActorAuthoringService {
    edge: Arc<runtime::ArkretEdge>,
    store: Arc<ManagedActorStore>,
    config: Arc<runtime::Config>,
    key_encryption_key: [u8; 32],
}

/// Only configuration execution and its recovery task own this record capability.
pub(crate) struct ConfigurationRecords(ManagedActorAuthoringService);

impl ConfigurationRecords {
    pub(crate) fn new(edge: Arc<runtime::ArkretEdge>) -> Result<Self> {
        Ok(Self(ManagedActorAuthoringService::new(edge)?))
    }

    pub(crate) fn open_configuration(
        &self,
        key: &str,
        raw: &str,
    ) -> Result<crate::applet_configuration::Execution> {
        if !key.starts_with("applet-configuration/v1/") {
            return Err(BridgeError::Database(
                "invalid configuration record key".into(),
            ));
        }
        self.0.decrypt_key_material(key, raw)
    }

    pub(crate) fn seal_configuration(
        &self,
        key: &str,
        record: &crate::applet_configuration::Execution,
    ) -> Result<String> {
        if !key.starts_with("applet-configuration/v1/") {
            return Err(BridgeError::Database(
                "invalid configuration record key".into(),
            ));
        }
        self.0.encrypt_key_material(key, record)
    }
}

impl ManagedActorAuthoringService {
    pub fn new(edge: Arc<runtime::ArkretEdge>) -> Result<Self> {
        let config = edge.config().clone();
        let store = Arc::new(ManagedActorStore::new(edge.authoring_store()));
        let key_encryption_key = config.arkret.managed_actor_authoring.key_encryption_key()?;
        Ok(Self {
            edge,
            store,
            config,
            key_encryption_key,
        })
    }

    pub(crate) async fn managed_actor_ids(&self) -> Result<Vec<arkret::ActorId>> {
        let edge = self.edge.clone();
        crate::run_blocking(move || edge.managed_actor_ids()).await
    }
    pub(crate) async fn endpoint_for(
        &self,
        actor: &arkret::ActorId,
    ) -> Result<ManagedActorIdentity> {
        let original = self.edge.retained_managed_actor(actor)?;
        let prepared = self.edge.prepared_managed_actor(&original)?;
        let subject = managed_actor_subject_key(&prepared.authoring_request)?;
        let record = self
            .store
            .clone()
            .managed_actor_identity_async(subject.clone())
            .await?
            .ok_or_else(|| BridgeError::Database("missing accepted endpoint".into()))?;
        let endpoint = self.decode_identity(&subject, record)?;
        self.freeze_creation(
            &prepared.authoring_request,
            &prepared.create_event,
            &endpoint,
        )?;
        Ok(endpoint)
    }
    pub(crate) async fn managed_creation(
        &self,
        actor: &arkret::ActorId,
    ) -> Result<arkret::CommittedEventFullView> {
        let edge = self.edge.clone();
        let actor = actor.clone();
        crate::run_blocking(move || edge.retained_actor_creation(&actor)).await
    }
    async fn author_candidate(
        &self,
        request: &AppletManagedActorAuthoringRequest,
    ) -> Result<PreparedManagedActor> {
        self.validate_request(request, false).await?;
        let subject_key = managed_actor_subject_key(request)?;
        let request_digest = request.canonical_digest()?.to_string();
        let request_json = String::from_utf8(canonical_json_bytes(request)?).map_err(|error| {
            BridgeError::App(format!("canonical author request is not UTF-8: {error}"))
        })?;
        if let Some(frozen) = self
            .store
            .clone()
            .frozen_candidate(subject_key.clone())
            .await?
        {
            self.validate_request(&frozen.authoring_request, false)
                .await?;
            // Governance can change between a frozen response and recovery.
            // Every other signed business coordinate must still match.
            let immutable_basis = |r: &AppletManagedActorAuthoringRequest| -> Result<Value> {
                let mut value = serde_json::to_value(&r.basis)?;
                value
                    .as_object_mut()
                    .ok_or_else(|| BridgeError::Database("malformed authoring basis".into()))?
                    .remove("target_station_id");
                Ok(value)
            };
            if immutable_basis(request)? != immutable_basis(&frozen.authoring_request)? {
                return Err(BridgeError::App(
                    "duplicate_conflict: provisioning identity is bound to another candidate"
                        .into(),
                ));
            }
            let record = self
                .store
                .clone()
                .managed_actor_identity_async(subject_key.clone())
                .await?
                .ok_or_else(|| {
                    BridgeError::Database("frozen candidate lacks its native identity".into())
                })?;
            let identity = self.decode_identity(&subject_key, record)?;
            self.freeze_creation(&frozen.authoring_request, &frozen.create_event, &identity)?;
            return Ok(frozen);
        }
        self.validate_request(request, true).await?;
        let identity = self.identity_for(&subject_key).await?;
        let owner_token = random_token(24)?;

        for _ in 0..AUTHORING_WAIT_ATTEMPTS {
            match self
                .store
                .clone()
                .claim_managed_actor_authoring_async(
                    subject_key.clone(),
                    request_digest.clone(),
                    request_json.clone(),
                    owner_token.clone(),
                    AUTHORING_LEASE_SECS,
                )
                .await?
            {
                ManagedActorAuthoringClaim::Completed(bundle_json) => {
                    let bundle = serde_json::from_str(&bundle_json).map_err(|error| {
                        BridgeError::Database(format!(
                            "stored managed actor creation Event is invalid: {error}"
                        ))
                    })?;
                    self.freeze_creation(request, &bundle, &identity)?;
                    return Ok(PreparedManagedActor {
                        authoring_request: request.clone(),
                        create_event: bundle,
                    });
                }
                ManagedActorAuthoringClaim::Busy => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                ManagedActorAuthoringClaim::Acquired => {
                    let built = self.build_creation_event(request, &identity).await;
                    match built {
                        Ok(bundle) => {
                            self.validate_request(request, true).await?;
                            let bundle_json = String::from_utf8(canonical_json_bytes(&bundle)?)
                                .map_err(|error| {
                                    BridgeError::App(format!(
                                        "canonical creation Event is not UTF-8: {error}"
                                    ))
                                })?;
                            self.store
                                .clone()
                                .complete_managed_actor_authoring_async(
                                    subject_key,
                                    request_digest,
                                    owner_token,
                                    bundle_json,
                                )
                                .await?;
                            self.freeze_creation(request, &bundle, &identity)?;
                            return Ok(PreparedManagedActor {
                                authoring_request: request.clone(),
                                create_event: bundle,
                            });
                        }
                        Err(error) => {
                            if let Err(abandon_error) = self
                                .store
                                .clone()
                                .abandon_managed_actor_authoring_async(
                                    subject_key,
                                    request_digest,
                                    owner_token,
                                )
                                .await
                            {
                                tracing::warn!(%abandon_error, "failed to release managed actor authoring claim");
                            }
                            return Err(error);
                        }
                    }
                }
            }
        }
        Err(BridgeError::Runtime(
            "timed out waiting for the durable managed actor authoring lease".to_owned(),
        ))
    }

    fn freeze_creation(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        event: &Event,
        identity: &ManagedActorIdentity,
    ) -> Result<()> {
        let candidate = crate::managed_authoring::creation_payload(event)?;
        let endpoint = candidate
            .active_endpoint_keys
            .first()
            .ok_or_else(|| BridgeError::Database("missing endpoint".into()))?;
        let key = SigningKey::from_bytes(&identity.seed);
        let hpke = arkret::crypto::hpke::x25519_public_key(&identity.hpke)
            .map_err(|e| BridgeError::Database(e.to_string()))?;
        if candidate.active_endpoint_keys.len() != 1
            || endpoint.device_id != identity.device_id
            || endpoint.device_public_key_did.as_str()
                != format!(
                    "did:key:{}",
                    arkret::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
                )
            || endpoint.hpke_key != arkret::identity_root::x25519_public_multikey(&hpke)
        {
            return Err(BridgeError::Database(
                "prepared Bot differs from encrypted endpoint keys".into(),
            ));
        }
        self.edge.prepare_managed_authoring(&PreparedManagedActor {
            authoring_request: request.clone(),
            create_event: event.clone(),
        })?;
        Ok(())
    }
    async fn validate_request(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        require_fresh: bool,
    ) -> Result<()> {
        request.validate_bindings().map_err(|error| {
            BridgeError::App(format!(
                "managed actor authoring request is invalid: {error}"
            ))
        })?;
        if require_fresh && request.expires_at <= arkret_canonical::Timestamp::now() {
            return Err(BridgeError::App(
                "managed actor authoring request has expired".to_owned(),
            ));
        }
        if request.proof.created_at
            > arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30)
        {
            return Err(BridgeError::App(
                "managed actor authoring proof is in the future".to_owned(),
            ));
        }
        let (applet_id, service_id, target_station_id, epoch, purpose) = match &request.basis {
            arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) => (
                &basis.applet_id,
                &basis.service_id,
                &basis.target_station_id,
                &basis.registration_epoch_evidence,
                AppletManagedActorPurpose::ProvisionBot,
            ),
        };
        let configured_applet_id = AppletId::new(self.config.arkret.applet_id.clone())?;
        if *applet_id != configured_applet_id
            || service_id != self.edge.service_actor_id()
            || request.purpose != purpose
        {
            return Err(BridgeError::App(
                "managed actor authoring request coordinates do not match this Applet service"
                    .into(),
            ));
        }
        if purpose != AppletManagedActorPurpose::ProvisionBot {
            return Err(BridgeError::App(
                "only a managed Bot can enter independent identity custody".into(),
            ));
        }
        let realm = crate::managed_authoring::authoring_scope(request)
            .realm_id()
            .ok_or_else(|| BridgeError::App("authoring requires an owning Realm".into()))?;
        let route = self.edge.realm_route(realm).await?;
        // A fresh authoring request must come from the current governor.
        // An already frozen response may replay a historical signed request.
        let public_key = if require_fresh {
            if target_station_id != route.authority.current_service_id() {
                return Err(BridgeError::App(
                    "authoring request is from a previous governor".into(),
                ));
            }
            route.station_key(&request.proof.verification_method, request.proof.created_at)?
        } else {
            route
                .historical_station_key(
                    target_station_id,
                    &request.proof.verification_method,
                    request.proof.created_at,
                )
                .await?
        };
        arkret::signatures::proof::verify_ed25519_raw_transcript_signature(
            &request.proof_binding_bytes()?,
            &request.proof.signature,
            &public_key,
        )
        .map_err(|error| {
            BridgeError::App(format!(
                "managed actor authoring request proof is invalid: {error}"
            ))
        })?;
        let service_method = self.edge.service_verification_method()?;
        if require_fresh && !epoch.contains_signing_key(service_method.as_str()) {
            return Err(BridgeError::App(
                "Applet service signing key is outside the request registration epoch".to_owned(),
            ));
        }
        Ok(())
    }

    async fn build_creation_event(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        identity: &ManagedActorIdentity,
    ) -> Result<Event> {
        let arkret::AppletManagedActorAuthoringBasis::ProvisionBot(b) = &request.basis;
        let key = SigningKey::from_bytes(&identity.seed);
        let hpke = arkret::crypto::hpke::x25519_public_key(&identity.hpke)
            .map_err(|e| BridgeError::Database(e.to_string()))?;
        let mut payload = arkret::RealmActorCreatePayload {
            schema: arkret::RealmActorCreatePayload::SCHEMA.into(),
            applet_id: b.applet_id.clone(),
            service_id: b.service_id.clone(),
            actor_role: arkret::RealmActorCreatePayloadActorRole::Bot,
            request_id: b.request_id.clone(),
            creation_scope: b.effective_scope.clone(),
            registration_ref: b.registration_event_ref.clone(),
            creation_authorization_ref: b.authorization_ref.clone(),
            expires_at: request.expires_at,
            expected_commit_id: None,
            profile: arkret_models_applet::RealmActorProfile {
                display_name: b.display_name.clone().unwrap_or_else(|| "Bot".into()),
                avatar_blob_ref: None,
                applet_interaction: None,
            },
            active_endpoint_keys: vec![arkret_models_applet::RealmActorEndpointKey {
                device_id: identity.device_id.clone(),
                device_public_key_did: arkret_wire::DidKey::new(format!(
                    "did:key:{}",
                    arkret::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
                ))
                .map_err(|error| BridgeError::Arkret(error.into()))?,
                hpke_key: arkret::identity_root::x25519_public_multikey(&hpke),
                possession_signature: String::new(),
            }],
        };
        let scope = arkret::ScopeRef::RealmControl {
            realm_id: b
                .effective_scope
                .realm_id()
                .ok_or_else(|| BridgeError::App("missing Bot Realm".into()))?
                .clone(),
        };
        let input = arkret::identity::realm_actor_endpoint_possession_input(
            &scope,
            arkret::identity::RealmActorEndpointOperation::Create(&payload),
            &identity.device_id,
        )
        .map_err(|e| BridgeError::App(e.to_string()))?;
        payload.active_endpoint_keys[0].possession_signature =
            arkret::base64url_encode(key.sign(&input).to_bytes());
        arkret::author_realm_actor_create(
            payload,
            runtime::PRODUCER_DIGEST_SUITE,
            request.issued_at,
            self.edge.signer(),
        )
        .map_err(|e| BridgeError::App(e.to_string()))
    }
}

mod identity;

/// Prepare one keyless Realm-scoped Ghost using `ak.realm.ghost.create`
/// under the standing Bridge installation Grant.
impl ManagedActorManagerService {
    pub async fn prepare_ghost(
        &self,
        applet_id: &AppletId,
        realm_id: &arkret::RealmId,
        external_ref: &arkret::GhostExternalTuple,
        display_name: Option<String>,
    ) -> Result<PreparedGhost> {
        self.prepare_ghost_in_scope(
            applet_id,
            &arkret::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            external_ref,
            display_name,
        )
        .await
    }

    pub async fn prepare_ghost_in_scope(
        &self,
        applet_id: &AppletId,
        scope: &arkret::ScopeRef,
        external_ref: &arkret::GhostExternalTuple,
        display_name: Option<String>,
    ) -> Result<PreparedGhost> {
        use arkret_models_kernel::events_payloads::realm::{
            GhostExternalRef, RealmGhostCreatePayload,
        };
        use arkret_models_kernel::governance::grant_constraint::{
            CapabilitySubject, GrantConstraintEffect, GrantConstraintSubkind,
        };

        let arkret::ScopeRef::Realm { realm_id } = scope else {
            return Err(BridgeError::App(
                "Ghost creation requires a Realm scope".into(),
            ));
        };
        let configured_applet = AppletId::new(self.authoring.config.arkret.applet_id.clone())?;
        if *applet_id != configured_applet {
            return Err(BridgeError::App(
                "Ghost creation targets another Applet".into(),
            ));
        }
        let service = arkret::ActorId::service(self.authoring.edge.service_actor_id().clone());
        let operation_id = format!(
            "ghost-create/{}",
            canonical_sha256(&(applet_id, realm_id, external_ref))?
        );
        if let Some(create_event) = self
            .authoring
            .edge
            .retained_publication(realm_id, &service, &operation_id)
            .await?
        {
            return Ok(PreparedGhost {
                realm_id: realm_id.clone(),
                create_event,
            });
        }
        let grant = crate::managed_device::installation_grants(&self.authoring.edge, scope)
            .await?
            .into_iter()
            .find(|grant| {
                matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == &service)
                    && grant.realm_id.as_ref() == Some(realm_id)
                    && grant.resources.as_slice()
                        == [arkret::WireResourceSelector::realm(realm_id.clone())]
                    && grant
                        .actions
                        .iter()
                        .any(|action| action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE)
                    && grant.constraints.iter().any(|constraint| {
                        constraint.constraint_subkind
                            == Some(GrantConstraintSubkind::AppletAuthority)
                            && constraint.effect == GrantConstraintEffect::Allow
                            && (constraint.applies_to_actions.is_empty()
                                || constraint.applies_to_actions.iter().any(|action| {
                                    action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE
                                }))
                            && constraint.applet_id.as_ref() == Some(applet_id)
                            && constraint.executed_by.as_ref() == Some(&service)
                            && constraint
                                .ghost_external_namespace
                                .as_ref()
                                .is_some_and(|ns| {
                                    ns.protocol == external_ref.protocol
                                        && ns.external_instance_id
                                            == external_ref.external_instance_id
                                })
                    })
            })
            .ok_or_else(|| {
                BridgeError::App(
                    "no active standing ak.realm.ghost.create Grant covers this namespace".into(),
                )
            })?;
        // An opaque identifier may contain characters forbidden in display text.
        // Only the presentation field can fall back to a neutral label.
        let resolved_display_name = display_name
            .as_deref()
            .into_iter()
            .chain(std::iter::once(external_ref.external_id.as_str()))
            .find(|name| arkret_wire::validate_single_line_display_text(name, 256).is_ok())
            .unwrap_or("External user")
            .to_owned();
        let payload = RealmGhostCreatePayload {
            applet_id: applet_id.clone(),
            authorization_ref: grant.id.clone(),
            external_ref: GhostExternalRef {
                protocol: external_ref.protocol.clone(),
                external_instance_id: external_ref.external_instance_id.clone(),
                external_user_id: external_ref.external_id.clone(),
            },
            display_name: resolved_display_name,
            avatar_blob_ref: None,
        };
        payload
            .validate()
            .map_err(|error| BridgeError::Arkret(error.to_string()))?;
        let intent = self
            .authoring
            .edge
            .service_intent::<arkret_wire::event_spec::RealmGhostCreate>(realm_id, payload)?
            .with_authorization_ref(grant.id.into());
        let create_event = self
            .authoring
            .edge
            .author_and_sign(realm_id, &operation_id, intent)
            .await?;
        Ok(PreparedGhost {
            realm_id: realm_id.clone(),
            create_event,
        })
    }
}

fn managed_actor_subject_key(request: &AppletManagedActorAuthoringRequest) -> Result<String> {
    let material = match &request.basis {
        arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) => json!({
            "purpose": request.purpose, "applet_id": basis.applet_id,
            "realm_id": basis.effective_scope.realm_id(), "request_id": basis.request_id,
        }),
    };
    Ok(canonical_sha256(&material)?)
}

fn random_token(bytes: usize) -> Result<String> {
    let mut value = vec![0_u8; bytes];
    getrandom::fill(&mut value)
        .map_err(|error| BridgeError::Runtime(format!("authoring token RNG failed: {error}")))?;
    Ok(arkret::base64url_encode(value))
}

#[cfg(test)]
mod ghost_bundle_tests;
