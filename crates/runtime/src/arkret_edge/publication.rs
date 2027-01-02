use tokio::sync::{OwnedSemaphorePermit, SemaphorePermit};

use super::*;

enum AppletTransport {
    Station(Box<Client>),
    #[cfg(test)]
    Fixture(Arc<dyn TestStation>),
}

impl ArkretEdge {
    /// Sign `event` with the service key. The signer verifies the authored
    /// identity against its own content and fails closed on a mismatch, so
    /// there is no signed-envelope mutation after this point.
    pub(super) fn sign_as_service(&self, event: &mut AuthoredEvent) -> Result<()> {
        sign_event(event, &self.signer, SignEventOptions::new())?;
        Ok(())
    }

    pub(super) fn verification_method_for_actor(&self, actor: &Did) -> Result<DidUrl> {
        self.config.arkret.verification_method_for(actor)
    }

    /// Authenticate frozen producer bytes using their original method-native
    /// public source. Current HTTP authentication remains the configured key.
    pub(super) fn publication_producer_context(
        &self,
        original: &AuthoredEvent,
    ) -> Result<arkret::ProducerVerificationContext> {
        let Some(resolution) = self.config.arkret.service_resolution.as_ref() else {
            // Outbound-only hosts may publish their Service history separately.
            // Preserve the existing own-key path; a rotated unmatched original
            // still fails the SDK's real method/signature verification.
            return Ok(arkret::ProducerVerificationContext {
                actor: ActorId::service(self.service_actor_id.clone()),
                verification_method: self.service_verification_method()?,
                public_key: PublicKeyMaterial::Ed25519Raw {
                    bytes: self.signer.verifying_key().to_bytes().to_vec(),
                },
                digest_suite: PRODUCER_DIGEST_SUITE,
            });
        };
        let proof = original.producer_proof.as_ref().ok_or_else(|| {
            BridgeError::Arkret("frozen publication has no producer proof".into())
        })?;
        let document = arkret::identity::authenticated_service_document_at(
            resolution,
            &self.service_actor_id,
            proof.created_at,
        )
        .map_err(|error| BridgeError::Arkret(error.to_string()))?;
        // The SDK above authenticates this historical document to the same
        // stable Service. Its own DID binds the historical method/controller.
        arkret::identity::validate_verification_method_relationship(
            &document,
            &proof.verification_method,
            &document.id,
            arkret::identity::DidVerificationRelationship::AssertionMethod,
        )
        .map_err(|error| BridgeError::Arkret(error.to_string()))?;
        let public_key = arkret::identity::public_key_material_from_document(
            &document,
            &proof.verification_method,
        )
        .map_err(|error| BridgeError::Arkret(error.to_string()))?;
        Ok(arkret::ProducerVerificationContext {
            actor: ActorId::service(self.service_actor_id.clone()),
            verification_method: proof.verification_method.clone(),
            public_key,
            digest_suite: PRODUCER_DIGEST_SUITE,
        })
    }

    /// Read the actual durable winner after either a successful answer write
    /// or a lost result-row CAS. Acceptance cannot be inferred from a bool.
    pub(super) async fn accepted_publication_result(
        &self,
        scope: &str,
        operation: &str,
        incoming: Option<&arkret::CommittedEventRef>,
    ) -> Result<Option<arkret::CommittedEventRef>> {
        let durable = self
            .journal
            .load_operation(scope, operation)
            .await?
            .ok_or_else(|| BridgeError::Database("frozen publication disappeared".into()))?;
        if let Some(accepted) = &durable.committed
            && incoming.is_some_and(|candidate| candidate != accepted)
        {
            return Err(BridgeError::Database(
                "accepted publication has different committed coordinates".into(),
            ));
        }
        Ok(durable.committed)
    }

    // A standing Ghost grant is consumed by the Applet transaction. Per-item
    // approval belongs to the approving user's client, never this transport.
    pub(super) fn service_transaction(
        &self,
        event: &AuthoredEvent,
    ) -> Result<Option<AppletTransactionRequestBody>> {
        if event.kind == arkret::EventKind::RealmGhostCreate {
            use arkret_event_draft::EventPayloadExt as _;
            let payload = event.event().as_realm_ghost_create()?;
            if event.actor_id != ActorId::service(self.service_actor_id.clone())
                || !matches!(event.scope_ref, ScopeRef::RealmControl { .. })
                || payload.applet_id != self.applet_id
                || event.applet_id.as_ref() != Some(&self.applet_id)
                || event.authorization_ref.as_ref().map(|r| r.as_str())
                    != Some(payload.authorization_ref.as_str())
                || event.executed_by.is_some()
            {
                return Err(BridgeError::App(
                    "Ghost creation requires its signed installation and grant".into(),
                ));
            }
        } else if !matches!(event.actor_id, ActorId::Service { .. })
            || matches!(event.scope_ref, ScopeRef::RealmControl { .. })
        {
            return Ok(None);
        }
        Ok(Some(AppletTransactionRequestBody::Events(
            arkret::AppletEventTransactionRequestBody {
                applet_id: self.applet_id.clone(),
                source_id: self.service_actor_id.clone(),
                events: vec![event.event().clone()],
                signals: vec![],
            },
        )))
    }

    /// Hand one exact signed Event to the current governance Station and return
    /// its event id once the Station's authority-signed commit covers it.
    ///
    /// Only a publication already frozen in the durable journal can be sent: an
    /// arbitrary signed Event cannot bypass the authoring boundary.
    pub async fn submit_event(&self, event: &AuthoredEvent) -> Result<String> {
        Ok(self
            .submit_event_committed(event)
            .await?
            .event_id
            .to_string())
    }

    pub async fn submit_event_committed(
        &self,
        event: &AuthoredEvent,
    ) -> Result<arkret::CommittedEventRef> {
        let _attempt = self.journal.event_lock(event.event_id()).lock_owned().await;
        if !matches!(event.actor_id, ActorId::Service { .. })
            && matches!(
                event.event().actual_signer(),
                arkret::ActorId::Service { .. }
            )
        {
            return Err(service_actor_required());
        }
        let key = scope_key(&event.require_realm_id()?, &event.actor_id)?;
        let (stored_scope, operation) = self
            .journal
            .operation_for_event(event.event_id())
            .await?
            .ok_or_else(|| {
            BridgeError::App("publication is outside the durable journal".into())
        })?;
        if stored_scope != key {
            return Err(BridgeError::Database(
                "publication scope index mismatch".into(),
            ));
        }
        let original = self
            .journal
            .load_operation(&key, &operation)
            .await?
            .ok_or_else(|| BridgeError::Database("frozen publication disappeared".into()))?;
        if original.authored.event() != event.event() {
            return Err(BridgeError::App("frozen publication bytes changed".into()));
        }
        // An accepted publication keeps its exact committed reference forever.
        if let Some(committed) = &original.committed {
            return Ok(committed.clone());
        }
        // An explicit retry of a Station-rejected delivery becomes replayable
        // again before transport. Its original bytes stay immutable.
        if original.outcome.is_some() && !self.journal.reopen(&key, &operation).await? {
            return Err(BridgeError::Runtime("publication retry contention".into()));
        }
        self.send_frozen(&key, &operation, &original.authored, None)
            .await
    }

    pub(super) async fn replay_pending(
        &self,
        item: &crate::authoring::PendingPublication,
    ) -> Result<()> {
        let slot = self.replay_slot().await?;
        let event = &item.authored;
        let Ok(_attempt) = self.journal.event_lock(event.event_id()).try_lock_owned() else {
            return Ok(());
        };
        if !matches!(event.actor_id, ActorId::Service { .. })
            && matches!(
                event.event().actual_signer(),
                arkret::ActorId::Service { .. }
            )
        {
            return Err(service_actor_required());
        }
        let Some(original) = self.journal.recheck_pending(item).await? else {
            return Ok(());
        };
        self.send_frozen(&item.scope, &item.operation, &original.authored, Some(slot))
            .await?;
        Ok(())
    }

    async fn replay_slot(&self) -> Result<SemaphorePermit<'_>> {
        self.replay_slots
            .acquire()
            .await
            .map_err(|error| BridgeError::Runtime(error.to_string()))
    }

    async fn replay_permits(
        &self,
        station: &DidCoreId,
        slot: Option<SemaphorePermit<'_>>,
    ) -> Result<Option<(OwnedSemaphorePermit, SemaphorePermit<'_>)>> {
        let Some(slot) = slot else { return Ok(None) };
        // The database pool already bounds storage. Do not tie independent
        // network deliveries to the number of database connections.
        drop(slot);
        let permit = self.journal.station_permit(station).await?;
        Ok(Some((permit, self.replay_slot().await?)))
    }

    async fn applet_transport(&self, realm: &RealmId) -> Result<(DidCoreId, AppletTransport)> {
        #[cfg(test)]
        if let Some(station) = self.test_station.get() {
            return Ok((
                station.station(realm),
                AppletTransport::Fixture(station.clone()),
            ));
        }
        let route = self.realm_route(realm).await?;
        Ok((
            route.authority.current_service_id().clone(),
            AppletTransport::Station(Box::new(route.client)),
        ))
    }

    async fn send_frozen(
        &self,
        key: &str,
        operation: &str,
        event: &AuthoredEvent,
        replay_slot: Option<SemaphorePermit<'_>>,
    ) -> Result<arkret::CommittedEventRef> {
        if let Some(transaction) = self.service_transaction(event)? {
            let (station, transport) = self.applet_transport(&event.require_realm_id()?).await?;
            let _permits = self.replay_permits(&station, replay_slot).await?;
            let producer = self.publication_producer_context(event)?;
            let transaction =
                arkret::VerifiedSubmission::verify(transaction, |_| Ok(producer.clone()))
                    .map_err(|e| BridgeError::Arkret(e.to_string()))?;
            // A new explicit publication attempt is a new transport delivery.
            // HTTP authentication may have rotated since an unobserved accept;
            // the frozen Event remains the exact business replay identity.
            // This branch carries only that Event, never non-idempotent Signals.
            // SDK retries within this call retain this one delivery key/body.
            let delivery_id = arkret::RequestId::new_v7_at(
                arkret_canonical::Timestamp::now()
                    .as_millisecond()
                    .try_into()
                    .map_err(|_| {
                        BridgeError::Runtime("delivery clock predates Unix epoch".into())
                    })?,
            );
            let outcome = match transport {
                AppletTransport::Station(client) => {
                    client
                        .applet_transaction_from_service(
                            delivery_id.as_str(),
                            &transaction,
                            &self.service_actor_id,
                            &station,
                        )
                        .await?
                }
                #[cfg(test)]
                AppletTransport::Fixture(mock) => mock.submit(event).await?,
            };
            let committed = crate::authoring::applet_publication_outcome(event, &outcome)?;
            let recorded = self
                .journal
                .record_applet_outcome(key, operation, &station, &outcome, committed.as_ref())
                .await?;
            if let Some(accepted) = self
                .accepted_publication_result(key, operation, committed.as_ref())
                .await?
            {
                return Ok(accepted);
            }
            if !recorded {
                return Err(BridgeError::Runtime(
                    "Applet outcome persistence contended; retry original".into(),
                ));
            }
            return committed.ok_or_else(|| {
                BridgeError::App(format!(
                    "Applet Event {} rejected: {:?}",
                    event.event_id(),
                    outcome.rejections()
                ))
            });
        }
        let request = SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
            event.event().clone(),
        ));
        let producer = self.publication_producer_context(event)?;
        let request = arkret::VerifiedSubmission::verify(request, |_| Ok(producer.clone()))
            .map_err(|error| BridgeError::Arkret(error.to_string()))?;
        let options = ClientRequestOptions::new();
        let route = self.realm_route(&event.require_realm_id()?).await?;
        let _permits = self
            .replay_permits(route.authority.current_service_id(), replay_slot)
            .await?;
        let outcome = route
            .client
            .submit_to_realm_authority(&request, &options)
            .await?;
        let SelfAuthoritySubmitResponseBody::Ordinary(outcome) = outcome else {
            return Err(BridgeError::Arkret(
                "ordinary Event submission returned an aggregate outcome".to_owned(),
            ));
        };
        // A retryable answer settles nothing: the frozen bytes stay replayable
        // and the pending index is left in place for the recovery loop.
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
            let keys = garth::historical_station_keys::fetch_historical_station_keys_for_commits(
                &route.client,
                &route.bundle,
                &[commit],
            )
            .await
            .map_err(|e| BridgeError::Arkret(e.to_string()))?;
            route
                .authority
                .verify_commit(commit, &keys)
                .map_err(|e| BridgeError::Arkret(e.to_string()))?;
        }
        let committed = publication_outcome(event, &outcome)?;
        let recorded = self
            .journal
            .record_outcome(
                key,
                operation,
                route.authority.current_service_id(),
                &outcome,
                committed.as_ref(),
            )
            .await?;
        if let Some(accepted) = self
            .accepted_publication_result(key, operation, committed.as_ref())
            .await?
        {
            return Ok(accepted);
        }
        if !recorded {
            return Err(BridgeError::Runtime(
                "answer persistence contention; retry the exact publication".into(),
            ));
        }
        match committed {
            Some(committed) => Ok(committed),
            None => Err(BridgeError::App(format!(
                "governance Station rejected publication {}: {}",
                event.event_id(),
                rejection_reason(&outcome)
            ))),
        }
    }

    #[cfg(not(feature = "managed-authoring"))]
    pub(super) async fn audit_grant(&self, _realm: &RealmId) -> Result<arkret::GrantId> {
        // The protocol-only edge has no sealed installation receipt custody.
        Err(BridgeError::AuditUnauthorized)
    }

    #[cfg(feature = "managed-authoring")]
    /// Only the governing Station can confirm installation liveness and
    /// revocation at commit time. Select an effective, precisely bound Service
    /// grant before authoring. Never infer authority from a Device or Ghost.
    pub(super) async fn audit_grant(&self, realm: &RealmId) -> Result<arkret::GrantId> {
        use arkret_models_kernel::governance::grant_constraint::{
            CapabilityGrant, CapabilitySubject, GrantConstraintEffect, GrantConstraintKind,
            GrantConstraintSubkind,
        };
        const ACTION: &str = arkret_wire::CapabilityActionId::APPLET_BRIDGE_ERROR;
        let actor = ActorId::service(self.service_actor_id.clone());
        let scope = ScopeRef::realm(realm.clone());
        let grants = crate::managed_device::installation_grants(self, &scope)
            .await
            .map_err(|error| match error {
                BridgeError::App(_) => BridgeError::AuditUnauthorized,
                other => other,
            })?;
        let audit_epoch = |grant: &CapabilityGrant| {
            if grant.realm_id.as_ref() != Some(realm)
                || !matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == &actor)
                || !grant.actions.iter().any(|a| a == ACTION)
                || !matches!(grant.resources.as_slice(), [resource] if resource.is_exact_scope(&scope))
            {
                return None;
            }
            let mut authorities = grant
                .constraints
                .iter()
                .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority));
            let binding = authorities.next()?;
            let epoch = binding.registration_epoch.clone()?;
            (authorities.next().is_none()
                && binding.constraint_kind == GrantConstraintKind::AuthorityControl
                && binding.effect == GrantConstraintEffect::Allow
                && binding.applet_id.as_ref() == Some(&self.applet_id)
                && binding.executed_by.as_ref() == Some(&actor)
                && binding.validate_identifiers().is_ok()
                && (binding.applies_to_actions.is_empty()
                    || binding.applies_to_actions.iter().any(|a| a == ACTION)))
            .then_some(epoch)
        };
        grants
            .into_iter()
            .find(|grant| audit_epoch(grant).is_some())
            .map(|grant| grant.id)
            .ok_or(BridgeError::AuditUnauthorized)
    }

    /// Emit a `ak.applet.bridge_error` Event so a bridging failure is durable
    /// and auditable rather than silently dropped (applet-integration §14/§16;
    /// Event Draft [`arkret_event_draft::AppletBridgeErrorBuilder`]). The builder is filled with
    /// all required bindings (realm/failed_transaction_ref/retriable/visibility) by
    /// the caller; this derives the Event identity, signs it with the service
    /// key, and submits it to the current governance Station. Returns the new
    /// event_id.
    pub async fn submit_bridge_error(
        &self,
        realm_id: &RealmId,
        builder: arkret_event_draft::AppletBridgeErrorBuilder,
    ) -> Result<String> {
        // applet-integration §8: the signed envelope of every Applet-originated
        // write Event MUST carry the top-level `applet_id`; the builder only
        // binds it inside the content, so it rides the intent and the one
        // derived identity covers it.
        let grant = self.audit_grant(realm_id).await?;
        let intent = builder
            .build(arkret_canonical::Timestamp::now())?
            .with_applet_id(self.applet_id.clone())
            .with_authorization_ref(grant.clone().into());
        // A transient failure and a terminal outcome for one upstream event
        // are distinct audits. A transport retry of either is the same write.
        let operation_id =
            arkret::canonical::canonical_sha256(&("bridge_error", grant, intent.payload()))?;
        let event = self
            .author_and_sign(realm_id, &operation_id, intent)
            .await?;
        self.submit_event(&event).await
    }
}
