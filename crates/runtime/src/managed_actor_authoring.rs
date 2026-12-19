//! Shared production Bot/Ghost Principal custody and authoring.
//!
//! One implementation backs both the canonical Applet author operation and
//! the messaging bridge's first-seen-user provisioning path. Identity keys are
//! random, encrypted at rest, and independent from the Applet service key.

use std::sync::Arc;

use arkret::canonical::{canonical_json_bytes, canonical_sha256};
use arkret::signatures::PublicKeyMaterial;
use arkret::{
    AppletId, AppletManagedActorAuthoringRequest, AppletManagedActorPurpose, Did,
    DidBindingEvidenceKind, DidBindingEvidenceReceipt, DidBindingMethodProof, DidCoreId, Event,
    Hash, ResolutionCommitment, ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
    project_did_to_core_id,
};
use arkret_wire::DidUrl;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
#[cfg(feature = "web")]
use salvo::http::StatusCode;
#[cfg(feature = "web")]
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate as runtime;
use crate::managed_actor_store::{
    ManagedActorAuthoringClaim, ManagedActorIdentityRecord, ManagedActorStore,
};
use crate::{BridgeError, PreparedGhost, PreparedManagedActor, Result};

pub(crate) mod control;
mod device_access;
pub use control::manager::{ManagementTransferOffer, ManagementTransferPlan};
pub(crate) use device_access::{DeviceEdge, DeviceStore, DeviceValue};
pub(crate) mod manager_custody;
pub use manager_custody::{ManagedActorManagerService, ManagerArchiveMaintenance};

const AUTHORING_LEASE_SECS: i64 = 30;
const AUTHORING_WAIT_ATTEMPTS: usize = 300;

use arkret_bridge_identity_control::{
    IdentityError, ManagedActorKeyMaterial, decode_managed_actor_seed, verify_managed_actor_root,
};

impl From<IdentityError> for BridgeError {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::Database(message) => Self::Database(message),
            IdentityError::Runtime(message) => Self::Runtime(message),
            IdentityError::App(message) => Self::App(message),
        }
    }
}

#[derive(Clone)]
struct ManagedActorIdentity {
    actor_id: DidCoreId,
    initial_resolution: ResolutionCommitment,
    method_history_evidence: ResolutionMethodHistoryEvidence,
    root_verification_method: DidUrl,
    root_public_key: PublicKeyMaterial,
    content_backup_recipient: arkret_models_crypto::RealmActorContentBackupRecipient,
}

/// Durable authoring authority shared by bridge and agent hosts.
pub struct ManagedActorAuthoringService {
    edge: Arc<runtime::ArkretEdge>,
    store: Arc<ManagedActorStore>,
    config: Arc<runtime::Config>,
    principal_endpoint: url::Url,
    key_encryption_key: [u8; 32],
}

pub(crate) struct ManagedController {
    pub(crate) actor_id: arkret::ActorId,
    pub(crate) signer: arkret::Ed25519PayloadSigner,
    pub(crate) signing_key: SigningKey,
    pub(crate) original: Box<arkret::CommittedEventFullView>,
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
        let principal_endpoint = config.arkret.managed_actor_authoring.principal_endpoint()?;
        let key_encryption_key = config.arkret.managed_actor_authoring.key_encryption_key()?;
        Ok(Self {
            edge,
            store,
            config,
            principal_endpoint,
            key_encryption_key,
        })
    }

    /// Load only this host's accepted identity and encrypted controller. The
    /// historical closure proves ownership; Station admission must still
    /// check the current controller, generation and every installation scope.
    async fn original_managed_controller(
        &self,
        actor: &arkret::ActorId,
    ) -> Result<ManagedController> {
        let realm_actor = actor.as_realm_actor_id().ok_or_else(|| {
            BridgeError::App("managed custody requires a full Realm actor".into())
        })?;
        let edge = self.edge.clone();
        let actor_owned = actor.clone();
        let original =
            crate::run_blocking(move || edge.retained_managed_actor(&actor_owned)).await?;
        let prepared = self.edge.prepared_managed_actor(&original)?;
        let subject_key = managed_actor_subject_key(&prepared.authoring_request)?;
        let record = self
            .store
            .clone()
            .managed_actor_identity_async(subject_key.clone())
            .await?
            .ok_or_else(|| {
                BridgeError::Database("accepted Realm actor lost its native custody".into())
            })?;
        let identity = self.decode_identity(&subject_key, record.clone())?;
        let payload = crate::managed_authoring::creation_payload(&prepared.create_event)?;
        if identity.actor_id != realm_actor.principal_id
            || payload.actor_id != *actor
            || canonical_json_bytes(&identity.initial_resolution)?
                != canonical_json_bytes(&payload.initial_resolution)?
        {
            return Err(BridgeError::Database(
                "accepted Realm actor differs from native custody".into(),
            ));
        }
        let controller = self.decode_original_controller(&subject_key, &record, &identity)?;
        let did = Did::new(record.actor_did)?;
        let method = DidUrl::new(format!("{did}#managed-controller"))
            .map_err(|e| BridgeError::Database(e.into()))?;
        Ok(ManagedController {
            actor_id: actor.clone(),
            signing_key: controller.clone(),
            signer: arkret::Ed25519PayloadSigner::new(controller, did, method),
            original: Box::new(self.edge.retained_actor_creation(actor)?),
        })
    }

    #[cfg(feature = "web")]
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .push(
                Router::with_path("webvh/{local_id}/did.json")
                    .hoop(affix_state::inject(AuthoringWebState {
                        service: self.clone(),
                    }))
                    .get(published_document),
            )
            .push(
                Router::with_path("webvh/{local_id}/did.jsonl")
                    .hoop(affix_state::inject(AuthoringWebState {
                        service: self.clone(),
                    }))
                    .get(published_history),
            )
    }

    /// Read the exact public native resources retained with this host's own identity.
    /// The URL index and verified encrypted custody prevent publishing another
    /// host's document or substituting unverified storage bytes.
    pub async fn published_principal(
        &self,
        local_id: &str,
    ) -> Result<Option<(arkret::W3cDidDocument, Vec<Value>)>> {
        if local_id.is_empty()
            || local_id.len() > 64
            || !local_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Ok(None);
        }
        let url = self
            .principal_endpoint
            .join(&format!("/webvh/{local_id}/did.json"))
            .map_err(|error| BridgeError::Config(format!("managed publication URL: {error}")))?;
        // Native WebVH resources always use HTTPS, including loopback DID hosts.
        let mut url = url;
        url.set_scheme("https").map_err(|_| {
            BridgeError::Config("managed publication requires an HTTPS authority".into())
        })?;
        let Some((subject, record)) = self
            .store
            .clone()
            .published_identity_async(url.to_string())
            .await?
        else {
            let indexed = self.published_control_principal(url.as_str()).await?;
            return match self.published_transferred_principal(url.as_str()).await? {
                Some(transferred) => Ok(Some(control::manager::continuous_publication(
                    indexed,
                    transferred,
                )?)),
                None => Ok(indexed),
            };
        };
        let identity = self.decode_identity(&subject, record)?;
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            identity.method_history_evidence
        else {
            return Err(BridgeError::Database(
                "managed publication lacks native WebVH history".into(),
            ));
        };
        let log_entries = self
            .published_control_history(&subject, log_entries)
            .await?;
        let entry = log_entries
            .last()
            .ok_or_else(|| BridgeError::Database("managed publication history is empty".into()))?;
        let document = serde_json::from_value(entry["state"].clone()).map_err(|error| {
            BridgeError::Database(format!("managed publication document: {error}"))
        })?;
        let original = (document, log_entries);
        let publication = match self.published_transferred_principal(url.as_str()).await? {
            Some(transferred) => {
                control::manager::continuous_publication(Some(original), transferred)?
            }
            None => original,
        };
        Ok(Some(publication))
    }

    /// Author or recover the exact Station-signed request using durable private custody.
    async fn author_with_archive_key(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        content_backup_public_key: &[u8; 32],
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
            self.validate_archive_public(
                &frozen.authoring_request,
                &identity,
                content_backup_public_key,
            )?;
            self.freeze_creation(&frozen.authoring_request, &frozen.create_event, &identity)?;
            return Ok(frozen);
        }
        self.validate_request(request, true).await?;
        let identity = self
            .identity_for(&subject_key, request, content_backup_public_key)
            .await?;
        self.validate_archive_public(request, &identity, content_backup_public_key)?;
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
                    let built = self
                        .build_creation_event(request, &identity, content_backup_public_key)
                        .await;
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

    fn archive_descriptor(
        &self,
        identity: &ManagedActorIdentity,
        public: &[u8; 32],
    ) -> Result<arkret_models_crypto::RealmActorContentBackupRecipient> {
        if identity.content_backup_recipient.public_key_base64url
            != arkret::base64url_encode(public)
        {
            return Err(BridgeError::Database(
                "manager archive custody differs from the original native recipient".into(),
            ));
        }
        Ok(identity.content_backup_recipient.clone())
    }

    fn validate_archive_public(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        identity: &ManagedActorIdentity,
        public: &[u8; 32],
    ) -> Result<()> {
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &identity.method_history_evidence
        else {
            return Err(BridgeError::Database(
                "managed inception requires WebVH original".into(),
            ));
        };
        let document: arkret::W3cDidDocument = serde_json::from_value(
            log_entries
                .last()
                .ok_or_else(|| BridgeError::Database("missing inception".into()))?["state"]
                .clone(),
        )?;
        let realm = crate::managed_authoring::authoring_scope(request)
            .realm_id()
            .ok_or_else(|| BridgeError::App("creation requires a Realm".into()))?;
        let actor = arkret::ActorId::realm(
            arkret::RealmActorId::new(realm.clone(), identity.actor_id.clone())
                .map_err(|e| BridgeError::App(e.to_string()))?,
        );
        arkret::identity::validate_realm_actor_content_backup_recipient_for_actor(
            &actor,
            &self.archive_descriptor(identity, public)?,
            &document,
        )
        .map_err(|error| BridgeError::App(error.to_string()))
    }

    fn freeze_creation(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        event: &Event,
        identity: &ManagedActorIdentity,
    ) -> Result<()> {
        self.edge.prepare_managed_authoring(
            &PreparedManagedActor {
                authoring_request: request.clone(),
                create_event: event.clone(),
            },
            &identity.root_verification_method,
            &identity.root_public_key,
        )?;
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

    /// Author one creation Event with independent native controller proof.
    async fn build_creation_event(
        &self,
        request: &AppletManagedActorAuthoringRequest,
        identity: &ManagedActorIdentity,
        content_backup_public_key: &[u8; 32],
    ) -> Result<Event> {
        let subject = managed_actor_subject_key(request)?;
        let record = self
            .store
            .clone()
            .managed_actor_identity_async(subject.clone())
            .await?
            .ok_or_else(|| BridgeError::Database("authoring identity disappeared".into()))?;
        let controller = self.decode_original_controller(&subject, &record, identity)?;
        let (applet, role, registration, grant, request_id) = match &request.basis {
            arkret::AppletManagedActorAuthoringBasis::ProvisionBot(b) => (
                b.applet_id.clone(),
                arkret::RealmActorCreationTranscriptActorRole::Bot,
                b.registration_event_ref.clone(),
                b.authorization_ref.clone(),
                b.request_id.clone(),
            ),
        };
        let realm = crate::managed_authoring::authoring_scope(request)
            .realm_id()
            .ok_or_else(|| BridgeError::App("creation requires a Realm".into()))?;
        let method = DidUrl::new(format!(
            "{}#managed-controller",
            identity.initial_resolution.did
        ))
        .map_err(|e| BridgeError::App(e.into()))?;
        let transcript = arkret::RealmActorCreationTranscript {
            schema: arkret::RealmActorCreatePayload::SCHEMA.to_owned(),
            actor_id: arkret::ActorId::realm(
                arkret::RealmActorId::new(realm.clone(), identity.actor_id.clone())
                    .map_err(|e| BridgeError::App(e.to_string()))?,
            ),
            applet_id: applet,
            service_id: request.basis.service_id().clone(),
            actor_role: role,
            request_id,
            creation_scope: crate::managed_authoring::authoring_scope(request).clone(),
            registration_ref: registration,
            creation_authorization_ref: grant,
            initial_resolution: identity.initial_resolution.clone(),
            method_history_evidence: identity.method_history_evidence.clone().try_into()?,
            control_method_kid: method.clone(),
            expires_at: request.expires_at,
            recovery: arkret::RealmActorCreationTranscriptRecovery {
                kind: arkret::RealmActorCreationTranscriptRecoveryKind::ManagerNative,
                enabled: true,
                content_backup_recipient: self
                    .archive_descriptor(identity, content_backup_public_key)?,
            },
        };
        let control_signature = arkret::signatures::detached_object::sign_detached_object(
            &transcript,
            arkret::DetachedSignatureContext::RealmActorCreation,
            method,
            request.issued_at,
            &controller,
        )
        .map_err(|e| BridgeError::App(e.to_string()))?;
        let payload = arkret::RealmActorCreatePayload {
            schema: transcript.schema,
            actor_id: transcript.actor_id,
            applet_id: transcript.applet_id,
            service_id: transcript.service_id,
            actor_role: match transcript.actor_role {
                arkret::RealmActorCreationTranscriptActorRole::Bot => {
                    arkret::RealmActorCreatePayloadActorRole::Bot
                }
            },
            request_id: transcript.request_id,
            creation_scope: transcript.creation_scope,
            registration_ref: transcript.registration_ref,
            creation_authorization_ref: transcript.creation_authorization_ref,
            initial_resolution: transcript.initial_resolution,
            method_history_evidence: transcript.method_history_evidence,
            control_method_kid: transcript.control_method_kid,
            expires_at: transcript.expires_at,
            control_signature,
            recovery: arkret::RealmActorCreatePayloadRecovery {
                kind: arkret::RealmActorCreatePayloadRecoveryKind::ManagerNative,
                enabled: transcript.recovery.enabled,
                content_backup_recipient: transcript.recovery.content_backup_recipient,
            },
        };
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
            CapabilitySubject, GrantConstraintSubkind,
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
        let route = self.authoring.edge.realm_route(realm_id).await?;
        let list = route.client.effective_grants(realm_id, &service).await?;
        let mut grants: Vec<_> = list
            .grants
            .into_iter()
            .map(|row| row.grant)
            .filter(|grant| {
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
                            && constraint.applet_id.as_ref() == Some(applet_id)
                            && constraint.executed_by.as_ref() == Some(&service)
                            && constraint
                                .ghost_external_namespace
                                .as_ref()
                                .is_some_and(|ns| {
                                    ns.protocol == external_ref.protocol
                                        && ns.instance_id == external_ref.instance_id
                                })
                    })
            })
            .collect();
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        let grant = grants.into_iter().next().ok_or_else(|| {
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
                instance_id: external_ref.instance_id.clone(),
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

fn retained_key_agreement_methods(state: &Value) -> Result<Vec<Value>> {
    let methods = state["verificationMethod"]
        .as_array()
        .ok_or_else(|| BridgeError::Database("native verification methods are missing".into()))?;
    let mut retained = Vec::new();
    for relationship in state["keyAgreement"].as_array().into_iter().flatten() {
        let id = relationship
            .as_str()
            .or_else(|| relationship.get("id").and_then(Value::as_str))
            .ok_or_else(|| {
                BridgeError::Database("native keyAgreement reference is invalid".into())
            })?;
        let matches = methods
            .iter()
            .filter(|method| method["id"].as_str() == Some(id))
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(BridgeError::Database(
                "native keyAgreement must resolve to one original method".into(),
            ));
        }
        if !retained.contains(matches[0]) {
            retained.push(matches[0].clone());
        }
    }
    Ok(retained)
}

fn random_token(bytes: usize) -> Result<String> {
    let mut value = vec![0_u8; bytes];
    getrandom::fill(&mut value)
        .map_err(|error| BridgeError::Runtime(format!("authoring token RNG failed: {error}")))?;
    Ok(arkret::base64url_encode(value))
}

#[cfg(feature = "web")]
#[derive(Clone)]
struct AuthoringWebState {
    service: Arc<ManagedActorAuthoringService>,
}

#[cfg(feature = "web")]
async fn publish_native_resource(req: &Request, depot: &Depot, res: &mut Response, history: bool) {
    let Ok(state) = depot.get_typed::<AuthoringWebState>() else {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        return;
    };
    let local_id = req.param::<String>("local_id").unwrap_or_default();
    match state.service.published_principal(&local_id).await {
        Ok(Some((document, entries))) => {
            res.headers_mut().insert(
                "cache-control",
                "no-store".parse().expect("static cache policy"),
            );
            if history {
                let mut body = Vec::new();
                for entry in entries {
                    match canonical_json_bytes(&entry) {
                        Ok(bytes) => {
                            body.extend(bytes);
                            body.push(b'\n');
                        }
                        Err(_) => {
                            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                            return;
                        }
                    }
                }
                res.headers_mut().insert(
                    "content-type",
                    "application/jsonl".parse().expect("static content type"),
                );
                if let Err(error) = res.write_body(body) {
                    tracing::error!(%error,"managed history response write failed");
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                }
            } else {
                res.render(Json(document));
            }
        }
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
        }
        Err(error) => {
            tracing::error!(%error,"managed native identity publication failed");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
}
#[cfg(feature = "web")]
#[handler]
async fn published_document(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    publish_native_resource(req, depot, res, false).await;
}
#[cfg(feature = "web")]
#[handler]
async fn published_history(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    publish_native_resource(req, depot, res, true).await;
}

#[cfg(test)]
mod ghost_bundle_tests;
