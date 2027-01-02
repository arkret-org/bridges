//! The Arkret protocol-side edge.
//!
//! - **Outbound (app -> arkret)**: [`ArkretEdge::service_intent`] builds complete Service producer
//!   `EventIntent`s; Realm Actor content uses its accepted Device. [`ArkretEdge::author_and_sign`]
//!   derives the one content-bound identity and signs it, then [`ArkretEdge::submit_event`] hands
//!   it to the current governance Station as an `EventAdmissionSubmission` and retains the
//!   authority-signed commit reference.
//! - **Inbound (arkret → app)**: group content requires an accepted native managed Device. The
//!   Applet management transaction endpoint accepts authoring completion only.
//! - **Media**: native Realm Device encryption and authenticated Blob operations.
//!
//! A host injects a durable [`crate::AuthoringJournal`] so retries retain the
//! exact signed Event bytes and the exact committed reference without requiring
//! diesel. The producer side holds no predecessor, position, or basis: the
//! Station's `StreamCommit` is the only ordering fact.

use std::sync::Arc;

#[cfg(feature = "web")]
use arkret::WireError;
use arkret::http_client::Client;
#[cfg(feature = "web")]
use arkret::identity::public_key_material_from_binding;
#[cfg(feature = "web")]
use arkret::signatures::VerificationMethodDocument;
use arkret::signatures::{PublicKeyMaterial, SignEventOptions, sign_event};
use arkret::{
    ActorId, AppletId, AuthoredEvent, ClientRequestOptions, Did, DidCoreId, DigestSuite,
    Ed25519PayloadSigner, EventIntent, RealmId, ScopeRef, project_did_to_core_id,
};
use arkret_event_draft::{EventSpec, TypedEventDraft};
#[cfg(feature = "web")]
use arkret_models_applet::{
    AppletActorView, AppletPingResponseBody, AppletProtocolMetadata, AppletRealmView,
    AppletTransactionResponseBody,
};
use arkret_models_applet::{AppletAuthoringTransactionRequestBody, AppletTransactionRequestBody};
#[cfg(feature = "web")]
use arkret_models_discovery::{ServiceDescribe, TransportBinding};
use arkret_models_kernel::authority_commit::{
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_wire::{
    AuthorityRejectionStatus, AuthoritySubmitResponseBody, DidUrl, EventAdmissionSubmission,
};
#[cfg(test)]
use serde_json::json;

use crate::PreparedManagedActor;
#[cfg(feature = "web")]
use crate::app::AppletResolver;
use crate::authoring::{
    AuthoringJournal, AuthoringStore, PendingPublication, PublicationRecord, publication_outcome,
    scope_key,
};
use crate::config::Config;
#[cfg(feature = "web")]
use crate::did_binding::DidAuthority;
use crate::error::{BridgeError, Result};
use crate::managed_authoring::{
    ManagedAuthoringIdentity, ManagedAuthoringRoots, creation_payload,
    validate_managed_authoring_completion,
};

/// Digest suite used for producer Event identities authored by this bridge.
///
/// Public so that every producer path in this workspace -- including the
/// managed-actor authoring unit, which is signed outside this module -- uses
/// one suite instead of each caller picking its own.
pub const PRODUCER_DIGEST_SUITE: DigestSuite = DigestSuite::Sha256;

#[cfg(test)]
pub(crate) trait TestStation: Send + Sync {
    fn station(&self, realm: &RealmId) -> DidCoreId;
    fn submit<'a>(
        &'a self,
        event: &'a AuthoredEvent,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<arkret::AppletTransactionResponseBody>>
                + Send
                + 'a,
        >,
    >;
}

/// The arkret edge client.
pub struct ArkretEdge {
    #[cfg(test)]
    pub(crate) test_station: std::sync::OnceLock<Arc<dyn TestStation>>,
    replay_slots: tokio::sync::Semaphore,
    config: Arc<Config>,
    client: Client,
    signer: Ed25519PayloadSigner,
    /// Resolvable DID used for key lookup and proof `verification_method`.
    service_did: Did,
    /// Stable service actor core written into Event envelopes.
    service_actor_id: DidCoreId,
    applet_id: AppletId,
    /// Immutable frozen publications and their exact committed references.
    pub(crate) journal: AuthoringJournal,
    /// Identity of the governance Station this edge submits to. Recorded with
    /// every observed answer so a Station replacement is visible in the journal.
    #[cfg(any(test, feature = "managed-authoring", feature = "web"))]
    station_id: DidCoreId,
}

impl ArkretEdge {
    /// Build an edge using the configured Service signer and a durable authoring store.
    pub fn new(config: Arc<Config>, store: Arc<dyn AuthoringStore>) -> Result<Self> {
        let service_did = config.arkret.service_did.clone();
        let seed = config.signing_seed()?;
        // The signer's `kid` MUST be the absolute DID URL
        // `<service_did>#<fragment>`; `verification_method_fragment` is configured as
        // a bare fragment, so it is absolutized here instead of being handed to
        // the signer verbatim.
        let signer = Ed25519PayloadSigner::from_did_key_seed(
            seed,
            service_did.clone(),
            config.arkret.verification_method_for(&service_did)?,
        );
        let client = default_client(&config)?;
        Self::build(
            config,
            client,
            signer,
            service_did,
            AuthoringJournal::new(store),
        )
    }

    /// Build an outbound-only edge from host-managed authenticated transport,
    /// signing material, and a reusable durable authoring journal.
    ///
    /// This is the integration path for hosts that own authentication and key
    /// storage. Rebuilding an edge can
    /// reuse the same journal without discarding pending signed publications.
    ///
    /// Kept for the out-of-repo consumer `savfox`
    /// (`crates/server/src/channel_runtime/arkret_applet.rs`);
    /// do not delete it without checking that consumer first.
    pub fn new_outbound(
        config: Arc<Config>,
        client: Client,
        signer: Ed25519PayloadSigner,
        journal: AuthoringJournal,
    ) -> Result<Self> {
        let service_did = config.arkret.service_did.clone();
        Self::build(config, client, signer, service_did, journal)
    }

    fn build(
        config: Arc<Config>,
        client: Client,
        signer: Ed25519PayloadSigner,
        service_did: Did,
        journal: AuthoringJournal,
    ) -> Result<Self> {
        let base = url::Url::parse(&config.arkret.server_url)
            .map_err(|e| BridgeError::Config(format!("server_url: {e}")))?;
        // Outbound transport policy (spec §7, sync/api-conventions §11.2): the
        // bridge actively connects out to this address, so require TLS. A plain
        // `http://` server_url would carry the bearer access token and signed
        // events in plaintext. Loopback over http is the one operator-controlled
        // dev exception. Fail closed otherwise.
        if base.scheme() != "https" && !host_is_loopback(base.host_str()) {
            return Err(BridgeError::Config(format!(
                "arkret.server_url must use https (got scheme `{}`); only loopback may use http",
                base.scheme()
            )));
        }
        // Applet service identities use verifiable-history DIDs. Managed actor
        // identities and namespaces are independent package-authority inputs,
        // unrelated to this service identity.
        match service_did.method() {
            "webvh" => {}
            other => {
                return Err(BridgeError::Config(format!(
                    "service DID method `{other}` is not allowed; \
                     a bridge service DID must be did:webvh"
                )));
            }
        }

        let applet_id = AppletId::new(config.arkret.applet_id.as_str())?;
        let service_actor_id = project_did_to_core_id(&service_did)?;
        let station_id = project_did_to_core_id(&config.arkret.trusted_server_did)?;

        let http_key = ed25519_dalek::SigningKey::from_bytes(&config.signing_seed()?);
        if config.arkret.service_resolution.is_some() {
            crate::service_identity::validate(&config)?;
        }
        if http_key.verifying_key() != signer.verifying_key() {
            return Err(BridgeError::Config(
                "Service HTTP key differs from the producer key".into(),
            ));
        }
        let client = client.with_service_http_signer(
            service_actor_id.clone(),
            station_id.clone(),
            arkret::http_client::HttpMessageSigner::new(
                config
                    .arkret
                    .verification_method_for(&service_did)?
                    .to_string(),
                http_key,
            ),
        );

        Ok(Self {
            #[cfg(test)]
            test_station: std::sync::OnceLock::new(),
            replay_slots: tokio::sync::Semaphore::new(4),
            config,
            client,
            signer,
            service_did,
            service_actor_id,
            applet_id,
            journal,
            #[cfg(any(test, feature = "managed-authoring", feature = "web"))]
            station_id,
        })
    }

    #[cfg(any(feature = "managed-authoring", feature = "web"))]
    pub(crate) fn authoring_store(&self) -> Arc<dyn AuthoringStore> {
        self.journal.store.clone()
    }

    pub(crate) fn config(&self) -> &Arc<Config> {
        &self.config
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Submit the single frozen creation Event. Management admission remains
    /// the governance Station's existing grant/review decision.
    pub async fn submit_managed_creation(
        &self,
        body: &PreparedManagedActor,
    ) -> Result<AuthoritySubmitResponseBody> {
        let candidate = creation_payload(&body.create_event)?;
        if candidate.applet_id != self.applet_id || candidate.service_id != self.service_actor_id {
            return Err(BridgeError::App(
                "creation targets another Applet Service".into(),
            ));
        }
        let route = self
            .realm_route(&body.create_event.require_realm_id()?)
            .await?;
        let context = arkret::ProducerVerificationContext {
            actor: ActorId::service(self.service_actor_id.clone()),
            verification_method: self.service_verification_method()?,
            public_key: PublicKeyMaterial::Ed25519Raw {
                bytes: self.signer.verifying_key().to_bytes().to_vec(),
            },
            digest_suite: PRODUCER_DIGEST_SUITE,
        };
        let request = arkret::VerifiedSubmission::verify(
            SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
                body.create_event.clone(),
            )),
            |_| Ok(context.clone()),
        )
        .map_err(|e| BridgeError::App(e.to_string()))?;
        let outcome = route
            .client
            .submit_to_realm_authority(&request, &ClientRequestOptions::new())
            .await?;
        let SelfAuthoritySubmitResponseBody::Ordinary(outcome) = outcome else {
            return Err(BridgeError::App(
                "creation returned an aggregate outcome".into(),
            ));
        };
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
            let target = arkret::CommittedEventRef {
                event_id: body.create_event.event_id.clone(),
                commit_id: commit.commit_id.clone(),
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
            };
            let query = arkret::RealmActorMaterialRequestBody::Event {
                actor_id: crate::managed_authoring::creation_actor(&body.create_event)?,
                request_nonce: crate::realm_governance::nonce()?,
                target,
            };
            let verified = route
                .material(&query, &ActorId::service(self.service_actor_id.clone()))
                .await?;
            let completion = AppletAuthoringTransactionRequestBody {
                applet_id: self.applet_id.clone(),
                source_id: route.authority.current_service_id().clone(),
                authoring_context: arkret::AppletManagedActorAuthoringContext {
                    material: verified.into_material(),
                },
            };
            self.install_managed_authoring_completion(&completion)
                .await?;
        }
        Ok(outcome)
    }

    /// The installed Applet service signing key.
    ///
    /// The Realm actor creation Event is authored by this service
    /// authority, and `arkret`'s authoring API takes the signer by reference,
    /// so the key is exposed here rather than copied. Managed-actor root keys
    /// are separate material and never travel through this accessor.
    pub fn signer(&self) -> &Ed25519PayloadSigner {
        &self.signer
    }

    /// Stable service actor core used in Event envelopes.
    pub fn service_actor_id(&self) -> &DidCoreId {
        &self.service_actor_id
    }

    /// Applet service verification method used by Event, payload and aggregate
    /// proofs. Managed actors have separate root keys; this method only exposes
    /// the installed Applet service authority.
    pub fn service_verification_method(&self) -> Result<DidUrl> {
        self.verification_method_for_actor(&self.service_did)
    }

    /// Current validated managed-Actor authoring material for one exact Actor
    /// in one effective security scope. The result is read from the same
    /// durable store used by the inbound completion CAS, so rebuilding the
    /// edge does not lose it.
    pub fn installed_managed_authoring(
        &self,
        effective_scope: &ScopeRef,
        actor_id: &arkret::ActorId,
    ) -> Result<Option<AppletAuthoringTransactionRequestBody>> {
        self.journal
            .load_managed_authoring(&ManagedAuthoringIdentity {
                applet_id: self.applet_id.clone(),
                actor_id: actor_id.clone(),
                effective_scope: effective_scope.clone(),
            })
    }

    pub fn prepare_managed_authoring(&self, command: &PreparedManagedActor) -> Result<bool> {
        self.journal.prepare_managed_authoring(
            command,
            &self.service_verification_method()?,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: self.signer.verifying_key().to_bytes().to_vec(),
            },
        )
    }

    /// Check an outbound creation against independently retained local custody.
    pub fn validate_prepared_creation(&self, command: &PreparedManagedActor) -> Result<()> {
        self.journal.validate_prepared_creation(command)
    }

    #[cfg(feature = "managed-authoring")]
    pub(crate) fn prepared_managed_actor(
        &self,
        body: &AppletAuthoringTransactionRequestBody,
    ) -> Result<PreparedManagedActor> {
        self.journal.prepared_command(body)
    }

    /// Reverify immutable accepted creation with the roots frozen by this
    /// host. These historical roots grant no current business authority.
    #[cfg(any(feature = "managed-authoring", feature = "web"))]
    pub(crate) fn retained_managed_actor(
        &self,
        actor: &ActorId,
    ) -> Result<AppletAuthoringTransactionRequestBody> {
        retained_managed_actor(
            &self.journal,
            actor,
            &self.station_id,
            &self.applet_id,
            &self.service_actor_id,
        )
    }

    #[cfg(feature = "managed-authoring")]
    pub(crate) fn managed_actor_ids(&self) -> Result<Vec<ActorId>> {
        self.journal.managed_actor_ids()
    }

    /// Historical creation is shared by local authoring and accepted custody.
    /// It describes the original creator, never the current manager's identity.
    #[cfg(any(feature = "managed-authoring", feature = "web"))]
    pub(crate) fn retained_actor_creation(
        &self,
        actor: &ActorId,
    ) -> Result<arkret::CommittedEventFullView> {
        let original = self.retained_managed_actor(actor)?;
        let arkret::RealmActorMaterial::Event { event, commit, .. } =
            original.authoring_context.material.material
        else {
            return Err(BridgeError::Database(
                "creation original is unavailable".into(),
            ));
        };
        Ok(arkret::CommittedEventFullView { event, commit })
    }

    /// Authenticate a pushed completion against fresh governance and the
    /// locally frozen creation. This never installs current write permission.
    pub async fn install_managed_authoring_completion(
        &self,
        body: &AppletAuthoringTransactionRequestBody,
    ) -> Result<()> {
        let verified = self.verify_managed_completion(body).await?;
        self.install_verified_managed_completion(verified)
    }

    pub(crate) async fn verify_managed_completion(
        &self,
        body: &AppletAuthoringTransactionRequestBody,
    ) -> Result<VerifiedManagedCompletion> {
        self.journal.verify_prepared_managed_signer(body)?;
        let material = &body.authoring_context.material;
        let route = self.realm_route(&material.realm_id).await?;
        let identity = validate_managed_authoring_completion(
            body,
            route.authority.current_service_id(),
            &self.applet_id,
            &self.service_actor_id,
        )?;
        let arkret::RealmActorMaterial::Event {
            event,
            commit,
            producer_signer_fact,
        } = &material.material
        else {
            return Err(BridgeError::App(
                "creation completion requires Event material".into(),
            ));
        };
        let request = arkret::RealmActorMaterialRequestBody::Event {
            actor_id: identity.actor_id.clone(),
            request_nonce: material.request_nonce.clone(),
            target: arkret::CommittedEventRef {
                event_id: event.event_id.clone(),
                commit_id: commit.commit_id.clone(),
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
            },
        };
        route
            .verify_material(
                material.clone(),
                &request,
                &ActorId::service(self.service_actor_id.clone()),
            )
            .await?;
        // A still-live pushed object proves an earlier private read. Re-read
        // the exact acceptance with a fresh nonce so a former manager cannot
        // use a cached completion after the current manager changes. Event
        // material reads deliberately do not require an active install/grant.
        let mut current_request = request.clone();
        if let arkret::RealmActorMaterialRequestBody::Event { request_nonce, .. } =
            &mut current_request
        {
            *request_nonce = crate::realm_governance::nonce()?;
        }
        let current = route
            .material(
                &current_request,
                &ActorId::service(self.service_actor_id.clone()),
            )
            .await?;
        if arkret::canonical::canonical_json_bytes(&current.material().material)?
            != arkret::canonical::canonical_json_bytes(&material.material)?
        {
            return Err(BridgeError::App(
                "current manager read returned a different creation acceptance".into(),
            ));
        }
        let arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::Service(fact) =
            producer_signer_fact
        else {
            return Err(BridgeError::App(
                "creation completion requires its historical Service signer fact".into(),
            ));
        };
        let registration_epoch = fact.key.registration_epoch.clone();
        let issuer = route
            .authority
            .authority_service_at(commit.governance_generation)
            .ok_or_else(|| {
                BridgeError::App("creation Commit has no verified governance tenure".into())
            })?;
        let commit_key = route
            .historical_station_key(
                issuer,
                &commit.signature.verification_method,
                commit.committed_at,
            )
            .await?;
        material.validate_for_request(
            &request,
            &ActorId::service(self.service_actor_id.clone()),
            arkret_canonical::Timestamp::now(),
        )?;
        let (method, service_key) = self.journal.prepared_service_root(body)?;
        let roots = ManagedAuthoringRoots {
            completion_digest: arkret::Hash::new(arkret::canonical::canonical_sha256(body)?)?,
            service_verification_method: method,
            service_public_key: service_key,
            station_verification_method: material.signature.verification_method.clone(),
            station_public_key: route
                .station_key(&material.signature.verification_method, material.issued_at)?,
            commit_verification_method: commit.signature.verification_method.clone(),
            commit_public_key: commit_key,
        };
        Ok(VerifiedManagedCompletion {
            body: body.clone(),
            identity,
            roots,
            route,
            destination_id: self.service_actor_id.clone(),
            registration_epoch,
            delivery: None,
            retained_outcome: None,
        })
    }

    pub fn install_verified_managed_completion(
        &self,
        verified: VerifiedManagedCompletion,
    ) -> Result<()> {
        if verified.body.applet_id != self.applet_id
            || verified.destination_id != self.service_actor_id
        {
            return Err(BridgeError::App(
                "verified completion belongs to another receiver".into(),
            ));
        }
        self.journal.install_managed_authoring_delivery(
            &verified.identity,
            &verified.body,
            &verified.roots,
            verified.delivery.as_ref(),
        )?;
        Ok(())
    }

    /// The complete service-actor write for `content`. Applet-originated writes
    /// carry the top-level `applet_id` in the signed envelope.
    ///
    /// A write is an [`EventIntent`] until [`Self::author_and_sign`] derives its
    /// identity: hosts fill in producer-signed members (`created_at`,
    /// `external_ref`, encrypted content) HERE, because the Event's identity is
    /// derived from them exactly once and nothing may rewrite it afterwards.
    pub fn service_intent<K>(&self, realm_id: &RealmId, content: K::Payload) -> Result<EventIntent>
    where
        K: EventSpec,
    {
        let scope = match K::KIND {
            arkret::EventKind::RealmGhostCreate => ScopeRef::RealmControl {
                realm_id: realm_id.clone(),
            },
            _ => ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
        };
        Ok(TypedEventDraft::<K>::new(
            scope,
            arkret::ActorId::service(self.service_actor_id.clone()),
            content,
        )?
        .with_applet_id(self.applet_id.clone())
        .into_intent(arkret_canonical::Timestamp::now())?)
    }

    /// Derive the one content-bound identity of `intent` and attach the service
    /// proof. The Event carries no predecessor, position, or basis.
    ///
    /// `operation_id` is the upstream delivery identity, stable across retries.
    /// Signed bytes are durable before this method returns.
    pub async fn author_and_sign(
        &self,
        realm_id: &RealmId,
        operation_id: &str,
        intent: EventIntent,
    ) -> Result<AuthoredEvent> {
        if intent.actor_id() != &ActorId::service(self.service_actor_id.clone()) {
            return Err(service_actor_required());
        }
        if operation_id.is_empty() || intent.realm_id_opt() != Some(realm_id) {
            return Err(BridgeError::App(
                "publication needs a stable operation id and exact Realm".into(),
            ));
        }
        let key = scope_key(realm_id, intent.actor_id())?;
        if let Some(record) = self.journal.load_operation(&key, operation_id).await? {
            // A transport retry reuses the frozen creation time; everything else
            // must be identical or the operation id is being reused for new
            // content, which would silently publish a different Event.
            let retry = intent.clone().with_created_at(record.intent.created_at());
            if !retry.matches_authored_event(record.authored.event()) {
                return Err(BridgeError::App(
                    "operation id is already bound to different publication content".into(),
                ));
            }
            return Ok(record.authored.clone());
        }
        // Freeze the same canonical timestamp that SDK Event authoring signs.
        // Keeping a nanosecond intent would disagree with its millisecond Event.
        let created_at = arkret::canonical::normalize_timestamp_canonical(intent.created_at());
        let intent = intent.with_created_at(created_at);
        let mut event = intent
            .clone()
            .author_with_digest_suite(PRODUCER_DIGEST_SUITE)?;
        self.sign_as_service(&mut event)?;
        let record = PublicationRecord::new(intent, event.clone());
        if self.journal.freeze(&key, operation_id, &record).await? {
            return Ok(event);
        }
        // Another writer froze this operation id first. Its bytes win, and the
        // content equality check above still applies to them.
        match self.journal.load_operation(&key, operation_id).await? {
            Some(record) => Ok(record.authored),
            None => Err(BridgeError::Runtime(
                "authoring contention; retry the same operation".into(),
            )),
        }
    }

    /// Recover a delivery before regenerating timestamps, encryption or other producer inputs.
    pub async fn retained_publication(
        &self,
        realm: &RealmId,
        actor: &arkret::ActorId,
        operation_id: &str,
    ) -> Result<Option<AuthoredEvent>> {
        let key = scope_key(realm, actor)?;
        Ok(self
            .journal
            .load_operation(&key, operation_id)
            .await?
            .map(|record| record.authored))
    }

    /// Resume immutable pending Events after a restart. No re-authoring occurs.
    pub async fn retry_pending_publications(&self) -> Result<()> {
        let mut cursor = None;
        loop {
            let start = std::time::Instant::now();
            let (events, next) = self.journal.pending_page(cursor).await?;
            let count = events.len();
            let mut independent = Vec::new();
            for item in events {
                use arkret_event_draft::EventPayloadExt as _;
                let event = item.authored.event();
                if event.kind == arkret::EventKind::MessageCreate
                    && event.semantic_refs.is_empty()
                    && event.as_message_create().is_ok_and(|message| {
                        message.reply_to_id.is_none() && message.poll_response_heads.is_empty()
                    })
                {
                    independent.push(item);
                } else {
                    // Keep control, dependent and non-message work as barriers.
                    self.replay_independent(std::mem::take(&mut independent))
                        .await?;
                    self.replay_one(&item).await;
                }
            }
            self.replay_independent(independent).await?;
            tracing::debug!(
                count,
                elapsed_ms = start.elapsed().as_millis(),
                "publication page processed"
            );
            if next.is_none() {
                return Ok(());
            }
            cursor = next;
        }
    }

    async fn replay_one(&self, item: &PendingPublication) {
        if let Err(error) = self.replay_pending(item).await {
            tracing::warn!(event_id = %item.authored.event_id(), %error, "publication replay failed");
        }
    }

    async fn replay_independent(&self, events: Vec<PendingPublication>) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        // Preserve each Realm's local iteration order. The Station assigns
        // Commit order. No detached worker can survive cancellation of this pass.
        let mut realms = std::collections::BTreeMap::<RealmId, Vec<_>>::new();
        for item in events {
            realms
                .entry(item.authored.require_realm_id()?)
                .or_default()
                .push(item);
        }
        // At most one future per Realm in the bounded pending page. A Realm
        // waiting for a saturated Station must not occupy a global replay slot.
        futures::future::join_all(realms.into_values().map(|batch| async move {
            for item in batch {
                self.replay_one(&item).await;
            }
        }))
        .await;
        Ok(())
    }

    /// The selector goes to the current governing Station, authenticated
    /// with this installation's Service. A denial never implies absence.
    pub async fn resolve_ghost(
        &self,
        query: &arkret_models_applet::AppletGhostLookupQuery,
    ) -> Result<Option<arkret_wire::GhostActorId>> {
        if &query.applet_id != self.applet_identifier() {
            return Err(BridgeError::Config(
                "Ghost lookup for a different Applet".into(),
            ));
        }
        let route = self.realm_route(&query.realm_id).await?;
        let result = route
            .client
            .applet_resolve_ghost(
                &self.service_actor_id,
                route.authority.current_service_id(),
                query,
            )
            .await?;
        if result.exists
            && result.status
                != Some(arkret_models_kernel::events_payloads::realm::RealmGhostStatus::Active)
        {
            return Err(BridgeError::App("Ghost is not active".into()));
        }
        Ok(result.actor_id)
    }

    /// The configured applet id this bridge presents to arkret.
    pub fn applet_id(&self) -> &str {
        self.applet_id.as_str()
    }

    pub(crate) fn applet_identifier(&self) -> &AppletId {
        &self.applet_id
    }
}

/// The Station reason code carried by a terminal rejection.
fn rejection_reason(outcome: &AuthoritySubmitResponseBody) -> &str {
    match outcome {
        AuthoritySubmitResponseBody::Rejected {
            status: AuthorityRejectionStatus::Rejected,
            reason_code,
        } => reason_code.as_str(),
        _ => "unspecified",
    }
}

fn service_actor_required() -> BridgeError {
    BridgeError::App(
        "Service signer cannot consume another actor's authority; use the actor's accepted Device"
            .into(),
    )
}

fn default_client(config: &Config) -> Result<Client> {
    crate::install_default_crypto_provider();
    let base = url::Url::parse(&config.arkret.server_url)
        .map_err(|e| BridgeError::Config(format!("server_url: {e}")))?;
    Client::builder(base).build().map_err(Into::into)
}

#[cfg(feature = "web")]
/// Signed management completion receiver. Group data belongs to managed Devices.
pub struct BridgeAppletHandler {
    applet_id: AppletId,
    service_did: Did,
    trust_domain: arkret::TrustDomainId,
    transport_base_url: String,
    development_mode: bool,
    service_resolution: Option<arkret::ResolutionCommitment>,
    supported_operation_bundles: Vec<String>,
    resolver: Option<Arc<dyn AppletResolver>>,
    /// Inbound DID **binding store** (`did-usage-and-verification.md` §6).
    ///
    /// Discovery uses configured bindings. Creation completions enter through
    /// the async governance verifier on ArkretEdge.
    did_authority: Arc<DidAuthority>,
}

#[cfg(feature = "web")]
fn unique_location<'a, T>(
    instances: impl Iterator<Item = &'a str>,
    requested: Option<&str>,
    mut resolve: impl FnMut(&str) -> Result<Option<T>>,
) -> Result<Option<T>> {
    let mut found = None;
    for id in instances.filter(|id| requested.is_none_or(|wanted| *id == wanted)) {
        if let Some(row) = resolve(id)?
            && found.replace(row).is_some()
        {
            return Err(BridgeError::Rejected(
                "ambiguous location; specify external_instance_id".into(),
            ));
        }
    }
    Ok(found)
}

#[cfg(all(test, feature = "web"))]
#[test]
fn ambiguous_location_requires_instance() {
    let query = |instance| {
        unique_location(["a", "b"].into_iter(), instance, |id| {
            Ok(Some(id.to_owned()))
        })
    };
    assert!(matches!(query(None), Err(BridgeError::Rejected(_))));
    assert_eq!(query(Some("b")).unwrap().as_deref(), Some("b"));
    assert!(query(Some("c")).unwrap().is_none());
    assert_eq!(
        unique_location(["a", "b"].into_iter(), None, |id| Ok(
            (id == "b").then_some(1)
        ))
        .unwrap(),
        Some(1)
    );
}

#[cfg(feature = "web")]
impl BridgeAppletHandler {
    pub(crate) fn resolve_location(
        &self,
        protocol: &str,
        instance: Option<&str>,
        external: &str,
    ) -> Result<Option<crate::ResolvedLocation>> {
        let Some(resolver) = &self.resolver else {
            return Ok(None);
        };
        let Some(metadata) = resolver.resolve_protocol(protocol) else {
            return Ok(None);
        };
        unique_location(
            metadata
                .instances
                .iter()
                .map(|entry| entry.external_instance_id.as_str()),
            instance,
            |id| resolver.resolve_location(protocol, Some(id), external),
        )
    }

    /// Build the signed management receiver from the actual Service key and
    /// durable authoring journal. Group queues are not a management capability.
    pub fn new(
        edge: &ArkretEdge,
        resolver: Option<Arc<dyn AppletResolver>>,
        did_authority: Arc<DidAuthority>,
    ) -> Result<Self> {
        let management_url =
            crate::applet_ingress::public_base(&edge.config.arkret.applet_base_url)
                .map_err(|error| BridgeError::Config(format!("applet_base_url: {error}")))?;
        let service_did = edge.service_did.clone();
        let mut supported_operation_bundles = vec![
            arkret_wire::OperationBundleDescriptor::APPLET_SERVICE_SERVICE_RESOLUTION_V1.to_owned(),
            arkret_wire::OperationBundleDescriptor::APPLET_SERVICE_APPLET_CURRENT_V1.to_owned(),
        ];
        supported_operation_bundles.sort();
        Ok(Self {
            applet_id: edge.applet_id.clone(),
            service_did: service_did.clone(),
            trust_domain: edge.config.arkret.trust_domain.clone(),
            transport_base_url: management_url.to_string(),
            development_mode: edge.config.arkret.development_mode,
            service_resolution: edge
                .config
                .arkret
                .service_resolution
                .as_ref()
                .map(|_| crate::service_identity::commitment(&edge.config))
                .transpose()?,
            supported_operation_bundles,
            resolver,
            did_authority,
        })
    }

    pub(crate) fn with_supported_operation_bundles(mut self, mut bundles: Vec<String>) -> Self {
        bundles.sort();
        bundles.dedup();
        self.supported_operation_bundles = bundles;
        self
    }
}

/// Whether a URL host is a loopback address (the only operator-controlled
/// exception to the https requirement on `arkret.server_url`, for local dev).
fn host_is_loopback(host: Option<&str>) -> bool {
    match host {
        Some(host) => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        }
        None => false,
    }
}

/// Opaque admission capability. Hosts cannot manufacture authority or bypass
/// freshness checks by deserializing a completion into this type.
pub struct VerifiedManagedCompletion {
    pub(crate) body: AppletAuthoringTransactionRequestBody,
    identity: ManagedAuthoringIdentity,
    roots: ManagedAuthoringRoots,
    pub(crate) route: crate::realm_governance::RealmRoute,
    pub(crate) destination_id: DidCoreId,
    pub(crate) registration_epoch: arkret::Hash,
    pub(crate) delivery: Option<arkret::AppletDeliveryAuthenticationRecord>,
    pub(crate) retained_outcome: Option<arkret::AppletTransactionResponseBody>,
}

impl VerifiedManagedCompletion {
    /// Exact outcome retained atomically with the original and delivery record.
    /// It is exposed only after this request's complete fresh admission.
    pub fn retained_outcome(&self) -> Option<&arkret::AppletTransactionResponseBody> {
        self.retained_outcome.as_ref()
    }
}

#[cfg(any(feature = "managed-authoring", feature = "web"))]
fn retained_managed_actor(
    journal: &AuthoringJournal,
    actor: &ActorId,
    _station: &DidCoreId,
    applet: &AppletId,
    _service: &DidCoreId,
) -> Result<AppletAuthoringTransactionRequestBody> {
    let (body, roots) = journal.retained_managed_actor(actor)?;
    // Retained creation is historical evidence. Service changes preserve its signer.
    let candidate = crate::managed_authoring::creation_payload(
        match &body.authoring_context.material.material {
            arkret::RealmActorMaterial::Event { event, .. } => event,
            _ => {
                return Err(BridgeError::Database(
                    "retained creation is not an Event".into(),
                ));
            }
        },
    )?;
    let identity = validate_managed_authoring_completion(
        &body,
        &body.source_id,
        applet,
        &candidate.service_id,
    )?;
    if identity.actor_id != *actor {
        return Err(BridgeError::Database(
            "retained creation names another actor".into(),
        ));
    }
    let material = &body.authoring_context.material;
    let arkret::RealmActorMaterial::Event {
        event,
        commit,
        producer_signer_fact,
    } = &material.material
    else {
        return Err(BridgeError::Database(
            "retained creation Event is missing".into(),
        ));
    };
    if roots.station_verification_method != material.signature.verification_method
        || roots.commit_verification_method != commit.signature.verification_method
        || commit.event_ref != event.event_id
        || commit.producer_signer_fact_digest.as_ref() != Some(&producer_signer_fact.digest()?)
    {
        return Err(BridgeError::Database(
            "retained creation historical anchors differ".into(),
        ));
    }
    for (signature, unsigned, context, key) in [
        (
            &material.signature,
            arkret::canonical::unsigned_value(material, &["signature"])?,
            arkret::DetachedSignatureContext::RealmActorMaterial,
            &roots.station_public_key,
        ),
        (
            &commit.signature,
            arkret::canonical::unsigned_value(commit, &["signature"])?,
            arkret::DetachedSignatureContext::StreamCommit,
            &roots.commit_public_key,
        ),
    ] {
        arkret::signatures::detached_object::verify_detached_object_signature(
            signature, &unsigned, context, key,
        )
        .map_err(|e| BridgeError::Database(e.to_string()))?;
    }
    Ok(body)
}

#[cfg(feature = "web")]
mod handler;

#[cfg(test)]
pub(crate) mod tests;

mod publication;
