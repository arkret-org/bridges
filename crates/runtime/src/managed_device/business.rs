//! Native Realm Device publication, with the send ratchet and original bytes
//! committed in the same encrypted custody CAS before network submission.
use arkret_event_draft::EventSpec;
use arkret_models_collaboration::events_payloads::{
    MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE, MESSAGE_METADATA_MLS_CONTENT_TYPE,
    MessageCreatePayload, MessageRedactPayload, MessageRevisePayload,
    ReactionAddEncryptedPayloadPlaintext, ReactionPayload, ReactionRemovePayload,
    StrandCreatePayload,
};
use arkret_models_kernel::events_payloads::capability::{
    CapabilityGrantCreateBody, CapabilityGrantPayload,
};
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, CapabilitySubject, GhostChannelBinding, GrantConstraint,
    GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind, IssuerAuthorityRef,
    ManagedActorRole,
};

use super::*;

mod gateway;
pub(super) mod reaction;
pub use reaction::{ReactionChange, ReactionEmoji};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManagedPublication {
    input_digest: String,
    device_operation_id: String,
    event: AuthoredEvent,
    outcome: Option<AuthoritySubmitResponseBody>,
    commit_key: Option<PublicKeyMaterial>,
}

impl crate::managed_actor_authoring::DeviceValue for ManagedPublication {
    const PREFIX: &'static str = "managed-publication/v1/";
}

struct ContentIntent<P> {
    operation: String,
    digest: String,
    at: arkret_canonical::Timestamp,
    content: P,
    external: serde_json::Map<String, serde_json::Value>,
    author: ActorId,
}

const SELF_JOIN: &str = "realm-self-join";

struct RealmJoin {
    body: arkret::MembershipPayload,
    digest: String,
}

impl RealmJoin {
    fn new(actor: &ActorId, scope: &ScopeRef) -> Result<Self> {
        let ScopeRef::Realm { realm_id } = scope else {
            return Err(invalid("managed membership requires a Realm"));
        };
        if actor
            .as_realm_actor_id()
            .is_some_and(|id| &id.realm_id != realm_id)
        {
            return Err(invalid(
                "managed Realm actor membership cannot target another Realm",
            ));
        }
        Ok(Self {
            body: arkret::MembershipPayload::join_realm(realm_id.clone(), actor.clone()),
            digest: canonical_sha256(&(actor, realm_id, SELF_JOIN))?,
        })
    }

    fn matches(&self, event: &arkret::Event, applet: &arkret::AppletId) -> bool {
        event.kind == arkret::EventKind::MemberState
            && event.actor_id == self.body.member_id
            && event.executed_by.is_none()
            && event.applet_id.as_ref() == Some(applet)
            && matches!(&event.scope_ref, ScopeRef::Realm { realm_id } if Some(realm_id) == self.body.realm_id.as_ref())
            && serde_json::to_value(&self.body)
                .is_ok_and(|body| body == serde_json::json!(event.payload))
            && arkret_event_draft::validate_event_for_submit(event).is_ok()
    }
}

#[derive(Clone, Copy)]
enum GhostPublicationSubject<'a> {
    MessageCreate,
    Message(&'a str),
    Reaction { target_ref: &'a str, key: &'a str },
    Unsupported,
}

trait ManagedContentPayload: Sized {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_>;
    fn reaction_routing(&self) -> Option<(&str, &str)> {
        None
    }
    fn bind_created_at(self, _at: arkret_canonical::Timestamp) -> Self {
        self
    }
}

impl ManagedContentPayload for MessageCreatePayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::MessageCreate
    }
}

impl ManagedContentPayload for MessageRevisePayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::Message(self.message_id.as_str())
    }
}

impl ManagedContentPayload for MessageRedactPayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::Message(self.message_id.as_str())
    }
}

impl ManagedContentPayload for ReactionPayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::Reaction {
            target_ref: self.target_ref.as_str(),
            key: self.key.as_str(),
        }
    }
    fn reaction_routing(&self) -> Option<(&str, &str)> {
        Some((self.target_ref.as_str(), self.key.as_str()))
    }
}

impl ManagedContentPayload for ReactionRemovePayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::Reaction {
            target_ref: self.target_ref.as_str(),
            key: self.key.as_str(),
        }
    }
    fn reaction_routing(&self) -> Option<(&str, &str)> {
        Some((self.target_ref.as_str(), self.key.as_str()))
    }
}

impl ManagedContentPayload for StrandCreatePayload {
    fn ghost_publication_subject(&self) -> GhostPublicationSubject<'_> {
        GhostPublicationSubject::Unsupported
    }
    fn bind_created_at(mut self, at: arkret_canonical::Timestamp) -> Self {
        self.object.created_at = at;
        self
    }
}

fn ghost_publication_slot(
    gateway: &ActorId,
    author: &ActorId,
    scope: &ScopeRef,
    kind: arkret::EventKind,
    external: &serde_json::Value,
    delivery_id: &str,
    subject: GhostPublicationSubject<'_>,
) -> Result<String> {
    if delivery_id.is_empty() {
        return Err(invalid("missing local delivery coordinate"));
    }
    let (target, key): (serde_json::Value, Option<&str>) = match subject {
        GhostPublicationSubject::Reaction { target_ref, key } => {
            (serde_json::Value::String(target_ref.to_owned()), Some(key))
        }
        GhostPublicationSubject::Message(message_id) => {
            (serde_json::Value::String(message_id.to_owned()), None)
        }
        GhostPublicationSubject::MessageCreate => (
            external
                .get("event_id")
                .filter(|id| !id.is_null())
                .cloned()
                .ok_or_else(|| invalid("missing Ghost publication target"))?,
            None,
        ),
        GhostPublicationSubject::Unsupported => {
            return Err(invalid("unsupported Ghost publication"));
        }
    };
    let digest = canonical_sha256(&(
        gateway,
        author,
        scope,
        kind,
        external,
        delivery_id,
        &target,
        key,
    ))?;
    Ok(format!("ghost-content/{digest}"))
}

#[test]
fn ghost_batch_partitions_targets_and_reaction_steps_without_signed_action_ids() {
    use arkret::EventKind::*;
    let id = |seed| arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let realm = arkret::RealmId::from_event_id(&id(1));
    let actor = ActorId::ghost(arkret_wire::RealmGhostId::from_creation(
        realm.clone(),
        &id(2),
    ));
    let scope = ScopeRef::realm(realm);
    let origin = serde_json::json!({"protocol":"test","instance_id":"tenant","location_id":"room"});
    let slot = |kind, subject: GhostPublicationSubject<'_>, delivery: &str| {
        ghost_publication_slot(&actor, &actor, &scope, kind, &origin, delivery, subject).unwrap()
    };
    assert_ne!(
        slot(
            MessageRevise,
            GhostPublicationSubject::Message("A"),
            "edit1"
        ),
        slot(
            MessageRevise,
            GhostPublicationSubject::Message("A"),
            "edit2"
        )
    );
    assert_ne!(
        slot(
            MessageRedact,
            GhostPublicationSubject::Message("A"),
            "batch"
        ),
        slot(
            MessageRedact,
            GhostPublicationSubject::Message("B"),
            "batch"
        )
    );
    let add = slot(
        ReactionAdd,
        GhostPublicationSubject::Reaction {
            target_ref: "A",
            key: "new",
        },
        "batch",
    );
    assert_ne!(
        add,
        slot(
            ReactionAdd,
            GhostPublicationSubject::Reaction {
                target_ref: "B",
                key: "new",
            },
            "batch",
        )
    );
    assert_ne!(
        add,
        slot(
            ReactionAdd,
            GhostPublicationSubject::Reaction {
                target_ref: "A",
                key: "old",
            },
            "batch",
        )
    );
    assert_ne!(
        add,
        slot(
            ReactionRemove,
            GhostPublicationSubject::Reaction {
                target_ref: "A",
                key: "new",
            },
            "batch",
        )
    );
    assert_eq!(
        add,
        slot(
            ReactionAdd,
            GhostPublicationSubject::Reaction {
                target_ref: "A",
                key: "new",
            },
            "batch",
        )
    );
}

/// Candidate selection for the registered finite terminal-child profile.
/// Its accepted parent has one exact Realm resource. This does not
/// establish the immutable installation source association or business allow;
/// the governing Station rechecks those against the accepted original parent.
fn parent_scope_candidate(grant: &CapabilityGrant, scope: &ScopeRef) -> bool {
    matches!(grant.resources.as_slice(), [resource] if resource.is_exact_scope(scope))
}

/// Shared by terminal delegation and the read-only mention check. General
/// send authority alone never selects a channel on behalf of a Ghost.
fn applet_authority_permits(
    authority: &GrantConstraint,
    applet: &arkret::AppletId,
    executor: &ActorId,
    action: &str,
    binding: Option<&GhostChannelBinding>,
) -> bool {
    authority.constraint_kind == GrantConstraintKind::AuthorityControl
        && authority.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
        && authority.effect == GrantConstraintEffect::Allow
        && authority.applet_id.as_ref() == Some(applet)
        && authority.executed_by.as_ref() == Some(executor)
        && authority.registration_epoch.is_some()
        && authority.validate_identifiers().is_ok()
        && (authority.applies_to_actions.is_empty()
            || authority.applies_to_actions.iter().any(|a| a == action))
        && binding.is_none_or(|binding| {
            authority
                .allowed_channel_bindings
                .as_ref()
                .is_some_and(|allowed| allowed.contains(binding))
        })
}

impl ManagedDeviceRuntime {
    /// Bootstrap only the explicitly configured Device scopes and finite window.
    pub async fn device_for_actor(&self, actor: &ActorId) -> Result<ManagedDevice> {
        let config = self.edge.device_config().ok_or_else(|| {
            BridgeError::Config("native managed Device configuration is required".into())
        })?;
        config.validate()?;
        let seconds = i64::try_from(config.lifetime_seconds)
            .map_err(|_| invalid("Device lifetime overflow"))?;
        let lifetime = Some(jiff::SignedDuration::from_secs(seconds))
            .ok_or_else(|| invalid("Device lifetime overflow"))?;
        let mut actions = config.actions.clone();
        actions.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        actions.dedup();
        device_step(|| self.bootstrap_actor(actor, &actions, lifetime)).await
    }

    async fn service_grants(&self, device: &ManagedDevice) -> Result<Vec<CapabilityGrant>> {
        let route = self
            .edge
            .realm_route(device.effective_scope.require_realm_id()?)
            .await?;
        let service = ActorId::service(self.edge.service_actor_id().clone());
        let list = route
            .client
            .effective_grants(device.effective_scope.require_realm_id()?, &service)
            .await?;
        let mut grants: Vec<_> = list
            .grants
            .into_iter()
            .map(|row| row.grant)
            .filter(|grant| {
                matches!(&grant.subject, CapabilitySubject::Actor(actor) if actor == &service)
                    && grant
                        .realm_id
                        .as_ref()
                        .is_some_and(|id| Some(id) == device.effective_scope.realm_id())
            })
            .collect();
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(grants)
    }

    /// Select only an actual Service parent; the governing Station validates
    /// its current installation, role, narrowing, quotas and approval constraints.
    async fn terminal_child(
        &self,
        device: &ManagedDevice,
        action: &str,
        binding: Option<&GhostChannelBinding>,
    ) -> Result<arkret::GrantId> {
        let original = self.authoring.managed_creation(&device.actor_id).await?;
        let creation = crate::managed_authoring::creation_payload(&original.event)?;
        let role = match creation.actor_role {
            arkret::RealmActorCreatePayloadActorRole::Bot => ManagedActorRole::Bot,
        };
        let service = ActorId::service(self.edge.service_actor_id().clone());
        let parent = self
            .service_grants(device)
            .await?
            .into_iter()
            .find(|grant| {
                let mut authorities = grant.constraints.iter().filter(|c| {
                    c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
                });
                let Some(authority) = authorities.next() else {
                    return false;
                };
                authorities.next().is_none()
                    && applet_authority_permits(
                        authority,
                        &creation.applet_id,
                        &service,
                        action,
                        binding,
                    )
                    && !grant.actions.iter().any(|a| a == "ak.realm.ghost.resolve")
                    && parent_scope_candidate(grant, &device.effective_scope)
                    && grant.actions.iter().any(|item| item == action)
                    && grant.constraints.iter().any(|c| {
                        c.constraint_kind == GrantConstraintKind::AuthorityControl
                            && c.constraint_subkind.is_none()
                            && c.effect == GrantConstraintEffect::Allow
                            && c.max_authority_depth != Some(0)
                            && (c.applies_to_actions.is_empty()
                                || c.applies_to_actions.iter().any(|a| a == action))
                            && c.allowed_managed_actor_roles.contains(&role)
                    })
            })
            .ok_or_else(|| {
                BridgeError::App(format!(
                    "no current approved Service parent covers {action}"
                ))
            })?;
        let mut operation = format!("managed-child/{}/{action}/{}", device.actor_id, parent.id);
        if let Some(binding) = binding {
            // Read the Service parent from its accepted installation material, not
            // just the effective-grant index. A child is never an install source.
            let current = self
                .exact_source_grant(&device.effective_scope, &parent.id, None)
                .await?;
            if canonical_sha256(&current)? != canonical_sha256(&parent)? {
                return Err(invalid("gateway parent changed during selection"));
            }
            operation.push('/');
            operation.push_str(&canonical_sha256(binding)?);
        }
        let mut constraints = parent.constraints.clone();
        for (original, c) in parent
            .constraints
            .iter()
            .zip(constraints.as_option_mut().into_iter().flatten())
        {
            if c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority) {
                c.executed_by = Some(device.actor_id.clone());
                if let Some(binding) = binding {
                    c.allowed_channel_bindings = Some(vec![binding.clone()]);
                    c.ghost_lookup_namespaces = None;
                    if !original.permits_gateway_child(c) {
                        return Err(invalid(
                            "gateway child exceeds its approved channel binding",
                        ));
                    }
                }
            } else if c.constraint_kind == GrantConstraintKind::AuthorityControl
                && c.constraint_subkind.is_none()
                && c.effect == GrantConstraintEffect::Allow
            {
                c.allowed_managed_actor_roles.clear();
                c.max_authority_depth = Some(0);
                c.authority_regrant_allowed = Some(false);
            }
        }
        let retained = self
            .edge
            .retained_publication(
                device.effective_scope.require_realm_id()?,
                &service,
                &operation,
            )
            .await?;
        let at = retained.as_ref().map_or_else(
            || arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            |event| event.created_at,
        );
        let body = CapabilityGrantPayload {
            grant: CapabilityGrantCreateBody {
                schema: parent.schema,
                realm_id: parent.realm_id,
                issuer_id: service.clone(),
                subject: CapabilitySubject::Actor(device.actor_id.clone()),
                actions: vec![action.to_owned()],
                resources: parent.resources,
                constraints,
                issued_at: at,
                issuer_authority_refs: vec![IssuerAuthorityRef::Grant {
                    grant_id: parent.id.clone(),
                }],
            },
        };
        if let Some(event) = retained {
            if event.kind != arkret::EventKind::CapabilityGrant
                || event.actor_id != service
                || event.executed_by.is_some()
                || event.applet_id.as_ref() != Some(&creation.applet_id)
                || event.authorization_ref != Some(parent.id.clone().into())
                || serde_json::to_value(&event.payload)? != serde_json::to_value(&body)?
            {
                return Err(invalid(
                    "retained terminal child differs from approved delegation",
                ));
            }
            self.edge.submit_event(&event).await?;
            return Ok(arkret::GrantId::from_event_id(event.event_id()));
        }
        let intent = TypedEventDraft::<event_spec::CapabilityGrant>::new(
            ScopeRef::Realm {
                realm_id: device.effective_scope.require_realm_id()?.clone(),
            },
            service,
            body,
        )?
        .with_applet_id(creation.applet_id)
        .with_authorization_ref(parent.id.into())
        .into_intent(at)?;
        let event = self
            .edge
            .author_and_sign(
                device.effective_scope.require_realm_id()?,
                &operation,
                intent,
            )
            .await?;
        self.edge.submit_event(&event).await?;
        Ok(arkret::GrantId::from_event_id(event.event_id()))
    }

    /// Subject-only Realm membership still uses the existing join rules and
    /// management gate. An approval-required outcome remains pending at the host.
    pub async fn ensure_realm_membership(&self, device: &ManagedDevice) -> Result<()> {
        let join = RealmJoin::new(&device.actor_id, &device.effective_scope)?;
        let applet = self.edge.applet_identifier();
        // Membership belongs to the full Realm identity, not to the Device that
        // originally joined. Retained originals survive a manager/generation change.
        if let Some((publication_key, raw, saved)) = self
            .publication(&device.actor_id, &device.effective_scope, SELF_JOIN)
            .await?
        {
            if Self::accepted_publication(&saved)?.is_some() {
                let reader = self.open_reader(device).await?;
                let response = reader
                    .client()
                    .snapshot_head(&arkret::StreamRef::from_scope(
                        &device.effective_scope,
                        None,
                    )?)
                    .await?;
                let snapshot =
                    garth::own_station_results::consume_own_station_device_snapshot(&response)
                        .map_err(|e| invalid(e.to_string()))?;
                let joined = snapshot.current_state_entries.iter().any(|row| {
                    let arkret::CurrentState::Value {
                        selector, value, ..
                    } = row;
                    matches!(selector, arkret::CurrentSelector::MemberState { actor_id } if actor_id == &device.actor_id)
                        && serde_json::to_value(value)
                            .is_ok_and(|value| value["membership"] == "join")
                });
                return if joined {
                    Ok(())
                } else {
                    Err(invalid("the retained Realm join is no longer current"))
                };
            }
            if saved.input_digest != join.digest
                || saved.device_operation_id != device.operation_id
                || !join.matches(saved.event.event(), applet)
            {
                self.discard_unaccepted_publication(&publication_key, &raw, &saved)
                    .await?;
            }
        }
        let event = match self
            .retained_device_publication(device, SELF_JOIN, &join.digest)
            .await?
        {
            Some(event) => event,
            None => {
                let installation_source = self.subject_installation_source(device).await?;
                let intent = TypedEventDraft::<event_spec::MemberState>::new(
                    device.effective_scope.clone(),
                    device.actor_id.clone(),
                    join.body.clone(),
                )?
                .with_applet_id(applet.clone())
                .with_authorization_ref(installation_source.into())
                .into_intent(arkret_canonical::Timestamp::now())?;
                self.freeze_device_intent(device, SELF_JOIN, &join.digest, intent)
                    .await?
            }
        };
        // A concurrent publisher may have won the freeze CAS. Check the
        // original it actually retained, even when the metadata digest matches.
        if !join.matches(event.event(), applet) {
            return Err(invalid(
                "retained Realm join differs from requested membership",
            ));
        }
        self.submit_device_original(device, SELF_JOIN, event)
            .await?;
        Ok(())
    }

    async fn discard_unaccepted_publication(
        &self,
        publication_key: &str,
        raw: &str,
        saved: &ManagedPublication,
    ) -> Result<()> {
        if saved.outcome.is_some() {
            return Err(invalid(
                "refusing to discard a publication with a recorded submission outcome",
            ));
        }
        let event_key = Self::publication_event_key(saved.event.event_id())?;
        let publication_key = publication_key.to_owned();
        let raw = raw.to_owned();
        let store = self.store.clone();
        run_blocking(move || {
            let expected_event = store.load(&event_key)?;
            let mut expected = vec![(publication_key.clone(), Some(raw))];
            let mut writes = vec![(publication_key.clone(), None)];
            if expected_event.as_deref() == Some(publication_key.as_str()) {
                expected.push((event_key.clone(), expected_event));
                writes.push((event_key, None));
            }
            store.compare_exchange_batch(&expected, &writes)
        })
        .await?;
        Ok(())
    }

    fn publication_key(actor: &ActorId, scope: &ScopeRef, operation: &str) -> Result<String> {
        Ok(format!(
            "managed-publication/v1/{}",
            canonical_sha256(&(actor, scope, operation))?
        ))
    }

    async fn publication(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        operation: &str,
    ) -> Result<Option<(String, String, ManagedPublication)>> {
        let key = Self::publication_key(actor, scope, operation)?;
        let Some(raw) = self.read(&key).await? else {
            return Ok(None);
        };
        let record: ManagedPublication = self.store.open(&key, &raw)?;
        record.event.verify_identity()?;
        if !self.matches_producer(record.event.event(), actor, scope) {
            return Err(invalid(
                "publication index differs from its original actor or scope",
            ));
        }
        Ok(Some((key, raw, record)))
    }

    fn accepted_publication(saved: &ManagedPublication) -> Result<Option<String>> {
        let Some(AuthoritySubmitResponseBody::Accepted { commit, .. }) = &saved.outcome else {
            return Ok(None);
        };
        arkret::signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &arkret::canonical::unsigned_value(commit, &["signature"])?,
            DetachedSignatureContext::StreamCommit,
            saved
                .commit_key
                .as_ref()
                .ok_or_else(|| invalid("publication Commit key missing"))?,
        )
        .map_err(|e| invalid(e.to_string()))?;
        crate::authoring::publication_outcome(&saved.event, saved.outcome.as_ref().unwrap())?;
        Ok(Some(saved.event.event_id().to_string()))
    }

    async fn retained_device_publication(
        &self,
        device: &ManagedDevice,
        operation: &str,
        digest: &str,
    ) -> Result<Option<AuthoredEvent>> {
        match self
            .publication(&device.actor_id, &device.effective_scope, operation)
            .await?
        {
            Some((_, _, saved))
                if saved.input_digest == digest
                    && saved.device_operation_id == device.operation_id =>
            {
                Ok(Some(saved.event))
            }
            Some(_) => Err(invalid(
                "delivery identity already binds different content or Device",
            )),
            None => Ok(None),
        }
    }

    /// Atomically freeze original ciphertext with the advanced private send
    /// ratchet. The publication is indexed separately so each send is bounded
    /// by current group state, rather than rewriting all previous messages.
    #[allow(
        clippy::too_many_arguments,
        reason = "Freeze the complete publication and original Device custody in one transaction."
    )]
    async fn freeze_publication(
        &self,
        device: &ManagedDevice,
        operation: &str,
        digest: &str,
        event: &AuthoredEvent,
        device_key: String,
        previous: String,
        record: &DeviceRecord,
    ) -> Result<bool> {
        let publication_key =
            Self::publication_key(&device.actor_id, &device.effective_scope, operation)?;
        let publication = ManagedPublication {
            input_digest: digest.into(),
            device_operation_id: device.operation_id.clone(),
            event: event.clone(),
            outcome: None,
            commit_key: None,
        };
        let encrypted_publication = self.store.seal(&publication_key, &publication)?;
        let encrypted_device = self.store.seal(&device_key, record)?;
        let event_key = Self::publication_event_key(event.event_id())?;
        let store = self.store.clone();
        run_blocking(move || {
            store.compare_exchange_batch(
                &[
                    (device_key.clone(), Some(previous)),
                    (publication_key.clone(), None),
                    (event_key.clone(), None),
                ],
                &[
                    (device_key, Some(encrypted_device)),
                    (event_key, Some(publication_key.clone())),
                    (publication_key, Some(encrypted_publication)),
                ],
            )
        })
        .await
    }

    fn publication_event_key(id: &arkret::EventId) -> Result<String> {
        Ok(format!(
            "managed-publication-event/v1/{}",
            canonical_sha256(id)?
        ))
    }

    pub(super) async fn is_local_publication(&self, event: &arkret::Event) -> Result<bool> {
        let Some(key) = self
            .read(&Self::publication_event_key(&event.event_id)?)
            .await?
        else {
            return Ok(false);
        };
        let raw = self
            .read(&key)
            .await?
            .ok_or_else(|| invalid("publication index has no original"))?;
        let saved: ManagedPublication = self.store.open(&key, &raw)?;
        if saved.event.event() != event {
            return Err(invalid("publication index has different original bytes"));
        }
        Ok(true)
    }

    /// A withdrawn local send has already advanced this Device's send ratchet.
    /// Only its exact accepted Commit may advance the stream without opening
    /// content again. This never returns plaintext or acknowledges remote work.
    pub(super) async fn already_applied_local_content(
        &self,
        device: &ManagedDevice,
        commit: &StreamCommit,
    ) -> Result<bool> {
        let Some(key) = self
            .read(&Self::publication_event_key(&commit.event_ref)?)
            .await?
        else {
            return Ok(false);
        };
        let raw = self
            .read(&key)
            .await?
            .ok_or_else(|| invalid("local publication index has no original"))?;
        let saved: ManagedPublication = self.store.open(&key, &raw)?;
        saved.event.verify_identity()?;
        if saved.event.event_id() != &commit.event_ref {
            return Err(invalid("local publication index names another Event"));
        }
        if !self.matches_producer(
            saved.event.event(),
            &device.actor_id,
            &device.effective_scope,
        ) || saved.device_operation_id != device.operation_id
            || !matches!(
                saved.event.kind,
                arkret::EventKind::MessageCreate
                    | arkret::EventKind::MessageRedact
                    | arkret::EventKind::MessageRevise
                    | arkret::EventKind::ReactionAdd
                    | arkret::EventKind::ReactionRemove
                    | arkret::EventKind::StrandCreate
            )
        {
            return Ok(false);
        }
        if Self::accepted_publication(&saved)?.is_none() {
            return Ok(false);
        }
        let Some(AuthoritySubmitResponseBody::Accepted {
            commit: retained, ..
        }) = &saved.outcome
        else {
            return Ok(false);
        };
        if retained != commit {
            return Err(invalid("local content has a different accepted Commit"));
        }
        Ok(true)
    }

    fn sign_device_intent(
        &self,
        device: &ManagedDevice,
        intent: arkret::EventIntent,
    ) -> Result<AuthoredEvent> {
        let at = arkret::canonical::normalize_timestamp_canonical(intent.created_at());
        let mut event = intent
            .with_created_at(at)
            .author_with_digest_suite(crate::PRODUCER_DIGEST_SUITE)?;
        if !self.matches_producer(event.event(), &device.actor_id, &device.effective_scope) {
            return Err(invalid(
                "Device intent belongs to another producer or scope",
            ));
        }
        sign_event(
            &mut event,
            device.signer(),
            SignEventOptions::new().with_created_at(at),
        )?;
        Ok(event)
    }

    async fn freeze_device_intent(
        &self,
        device: &ManagedDevice,
        operation: &str,
        digest: &str,
        intent: arkret::EventIntent,
    ) -> Result<AuthoredEvent> {
        for _ in 0..8 {
            if let Some(event) = self
                .retained_device_publication(device, operation, digest)
                .await?
            {
                return Ok(event);
            }
            let (key, previous, record) = self.accepted_device_record(device).await?;
            let event = self.sign_device_intent(device, intent.clone())?;
            if self
                .freeze_publication(device, operation, digest, &event, key, previous, &record)
                .await?
            {
                return Ok(event);
            }
        }
        Err(invalid("Device publication custody contended"))
    }

    async fn submit_device_original(
        &self,
        device: &ManagedDevice,
        operation: &str,
        event: AuthoredEvent,
    ) -> Result<String> {
        let (_, _, saved) = self
            .publication(&device.actor_id, &device.effective_scope, operation)
            .await?
            .ok_or_else(|| invalid("Device publication missing"))?;
        if saved.device_operation_id != device.operation_id {
            return Err(invalid(
                "publication belongs to another Device authorization",
            ));
        }
        if saved.event != event {
            return Err(invalid("Device publication bytes changed"));
        }
        event.verify_identity()?;
        if !self.matches_producer(event.event(), &device.actor_id, &device.effective_scope)
            || event
                .producer_proof
                .as_ref()
                .map(|p| p.verification_method.as_str())
                != Some(device.signer().verification_method())
        {
            return Err(invalid("frozen publication differs from its native Device"));
        }
        if let Some(event_id) = Self::accepted_publication(&saved)? {
            return Ok(event_id);
        }
        self.accepted_device_record(device).await?;
        let producer = arkret::ProducerVerificationContext {
            actor: device.actor_id.clone(),
            verification_method: arkret::DidUrl::new(device.signer().verification_method())
                .map_err(invalid)?,
            public_key: PublicKeyMaterial::Ed25519Raw {
                bytes: device.signer().verifying_key().to_bytes().to_vec(),
            },
            digest_suite: crate::PRODUCER_DIGEST_SUITE,
        };
        let request = arkret::VerifiedSubmission::verify(
            SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
                event.event().clone(),
            )),
            |_| Ok(producer.clone()),
        )
        .map_err(|e| invalid(e.to_string()))?;
        let SelfAuthoritySubmitResponseBody::Ordinary(outcome) = device
            .client()
            .submit_to_realm_authority(&request, &arkret::ClientRequestOptions::new())
            .await?
        else {
            return Err(invalid("Device Event returned aggregate result"));
        };
        let mut key = None;
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
            let route = self
                .edge
                .realm_route(device.effective_scope.require_realm_id()?)
                .await?;
            let keys = garth::historical_station_keys::fetch_historical_station_keys_for_commits(
                &route.client,
                &route.bundle,
                &[commit],
            )
            .await
            .map_err(|e| invalid(e.to_string()))?;
            route
                .authority
                .verify_commit(commit, &keys)
                .map_err(|e| invalid(e.to_string()))?;
            let issuer = route
                .authority
                .authority_service_at(commit.governance_generation)
                .ok_or_else(|| invalid("publication has no lawful issuer"))?;
            key = Some(
                route
                    .historical_station_key(
                        issuer,
                        &commit.signature.verification_method,
                        commit.committed_at,
                    )
                    .await?,
            );
        }
        let committed = crate::authoring::publication_outcome(&event, &outcome)?;
        for _ in 0..8 {
            let (storage_key, previous, mut saved) = self
                .publication(&device.actor_id, &device.effective_scope, operation)
                .await?
                .ok_or_else(|| invalid("publication vanished"))?;
            if saved.event != event {
                return Err(invalid("original publication changed"));
            }
            if let Some(AuthoritySubmitResponseBody::Accepted { commit, .. }) = &saved.outcome {
                if committed
                    .as_ref()
                    .is_some_and(|r| r.commit_id != commit.commit_id)
                {
                    return Err(invalid("publication accepted twice"));
                }
                return Ok(event.event_id().to_string());
            }
            saved.outcome = Some(outcome.clone());
            saved.commit_key = key.clone();
            let encrypted = self.store.seal(&storage_key, &saved)?;
            if self.cas(&storage_key, Some(previous), encrypted).await? {
                return committed.map(|r| r.event_id.to_string()).ok_or_else(|| {
                    BridgeError::App(
                        "governance Station did not accept the Device publication".into(),
                    )
                });
            }
        }
        Err(invalid("Device outcome persistence contended"))
    }

    pub async fn submit_message<E: Serialize>(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        payload: MessageCreatePayload,
        external: E,
    ) -> Result<String> {
        Self::validate_message(scope, payload.content.as_ref())?;
        self.submit_content::<event_spec::MessageCreate, _>(actor, scope, payload, external, None)
            .await
    }

    /// A Bot retracts its own message using its accepted Device. A gateway
    /// acting for an external author must use submit_ghost_redaction instead.
    pub async fn redact_bot_message<E: Serialize>(
        &self,
        device: &ManagedDevice,
        payload: MessageRedactPayload,
        external: E,
    ) -> Result<String> {
        self.submit_content::<event_spec::MessageRedact, _>(
            &device.actor_id,
            &device.effective_scope,
            payload,
            external,
            None,
        )
        .await
    }

    fn validate_message(scope: &ScopeRef, content: Option<&arkret::ContentBlock>) -> Result<()> {
        if let Some(content) = content {
            content.validate_media_carrier(true)?;
            let value = content.to_value()?;
            arkret_models_collaboration::events_payloads::validate_content_block(&value)
                .map_err(|error| invalid(error.to_string()))?;
            arkret_models_collaboration::events_payloads::validate_mentions_in_realm(
                &value,
                scope.require_realm_id()?,
            )
            .map_err(|error| invalid(error.to_string()))?;
        }
        Ok(())
    }

    /// A portal's title follows the same native MLS custody as message content.
    /// Its location remains in the original signed envelope for discovery.
    pub async fn submit_portal_strand<E: Serialize>(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        title: &str,
        external: E,
    ) -> Result<arkret::StrandId> {
        let mut object = arkret_models_collaboration::objects::strand::Strand::new_create(
            scope.require_realm_id()?.clone(),
            title,
            actor.clone(),
        );

        object.tracks.clear();
        object.tracks.insert(
            "discussion".into(),
            arkret::StrandTrack::discussion_primary(),
        );
        let id = device_step(|| {
            self.submit_content::<event_spec::StrandCreate, _>(
                actor,
                scope,
                StrandCreatePayload {
                    initial_placement: None,
                    object,
                    participant_authority_digest: None,
                    audience_revision: None,
                },
                external,
                None,
            )
        })
        .await?;
        Ok(arkret::StrandId::from_event_id(&arkret::EventId::new(id)?))
    }

    async fn submit_content<K, E>(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        content: K::Payload,
        external: E,
        ghost: Option<(&arkret_wire::GhostActorId, &str)>,
    ) -> Result<String>
    where
        K: EventSpec,
        K::Payload: ManagedContentPayload,
        E: Serialize,
    {
        let author = if let Some((ghost, _)) = ghost {
            let realm = &ghost.realm_ghost_id().realm_id;
            if scope.as_realm_scope() != Some(realm)
                || &self.gateway_for_realm(realm).await? != actor
            {
                return Err(invalid(
                    "Ghost publication requires the configured gateway in its Realm",
                ));
            }
            ActorId::ghost(ghost.realm_ghost_id().clone())
        } else {
            actor.clone()
        };
        let external = serde_json::to_value(external)?;
        let external_map = external
            .as_object()
            .ok_or_else(|| invalid("external provenance must be an object"))?
            .clone();
        // The signed event_id is optional. Delivery still needs the platform
        // identity and exact sender so two messages cannot share a reservation.
        let operation = if let Some((_, delivery_id)) = ghost {
            ghost_publication_slot(
                actor,
                &author,
                scope,
                K::KIND,
                &external,
                delivery_id,
                content.ghost_publication_subject(),
            )?
        } else {
            format!(
                "content/{}",
                canonical_sha256(&(actor, scope, K::KIND, &external))?
            )
        };
        let saved = self.publication(actor, scope, &operation).await?;
        // A create embeds its timestamp in the payload. Recover that one
        // producer input before comparing a retry, just as for the envelope.
        let at = saved.as_ref().map_or_else(
            || arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            |(_, _, saved)| saved.event.created_at,
        );
        let content = content.bind_created_at(at);
        let digest = canonical_sha256(&(&author, scope, K::KIND, &content, &external))?;
        if let Some((_, _, saved)) = saved {
            if saved.event.actor_id != author || saved.input_digest != digest {
                return Err(invalid("delivery identity already binds different content"));
            }
            if let Some(id) = Self::accepted_publication(&saved)? {
                return Ok(id);
            }
            let original = device_step(|| {
                self.recover_initial_device(actor, &saved.device_operation_id, scope)
            })
            .await?
            .ok_or_else(|| {
                invalid("pending publication's original Device custody is unavailable")
            })?;
            return device_step(|| self.submit_device_original(&original, &operation, saved.event))
                .await;
        }
        let device = device_step(|| self.device_for_actor(actor)).await?;
        device_step(|| {
            self.submit_new_content::<K>(
                actor,
                scope,
                &device,
                ContentIntent {
                    operation,
                    digest,
                    at,
                    content,
                    external: external_map,
                    author,
                },
            )
        })
        .await
    }

    // Keep device bootstrap outside the larger encryption/publication frame.
    // Both phases retain the original current gates and durable send ordering.
    async fn submit_new_content<K: EventSpec>(
        &self,
        actor: &ActorId,
        scope: &ScopeRef,
        device: &ManagedDevice,
        intent: ContentIntent<K::Payload>,
    ) -> Result<String>
    where
        K::Payload: ManagedContentPayload,
    {
        let ContentIntent {
            operation,
            digest,
            at,
            content,
            external: external_map,
            author,
        } = intent;
        let reaction_target = content
            .reaction_routing()
            .map(|(target, emoji)| (target.to_owned(), emoji.to_owned()));
        // The only outgoing remove is an exact self-removal. It copies
        // active metadata and never touches MLS or the old ciphertext.
        let encrypt = !matches!(
            K::KIND,
            arkret::EventKind::MessageRedact | arkret::EventKind::ReactionRemove
        );
        if &device.effective_scope != scope || &device.actor_id != actor {
            return Err(invalid(
                "content producer or scope differs from Device original",
            ));
        }
        if let Some(event) = self
            .retained_device_publication(device, &operation, &digest)
            .await?
        {
            return device_step(|| self.submit_device_original(device, &operation, event)).await;
        }
        device_step(|| self.ensure_realm_membership(device)).await?;
        let binding = if author.as_realm_ghost_id().is_some() {
            let value = serde_json::to_value(&content)?;
            Some(match K::KIND {
                arkret::EventKind::MessageCreate => {
                    if value["track_name"] != "discussion" {
                        return Err(invalid("Ghost publication requires the discussion track"));
                    }
                    let strand = serde_json::from_value(value["strand_id"].clone())?;
                    gateway::gateway_binding(&external_map, strand)?
                }
                arkret::EventKind::MessageRedact
                | arkret::EventKind::MessageRevise
                | arkret::EventKind::ReactionAdd
                | arkret::EventKind::ReactionRemove => {
                    let reaction = matches!(
                        K::KIND,
                        arkret::EventKind::ReactionAdd | arkret::EventKind::ReactionRemove
                    );
                    let field = if reaction { "target_ref" } else { "message_id" };
                    let message: arkret::MessageId = serde_json::from_value(value[field].clone())?;
                    self.ghost_target_binding(
                        device,
                        (!reaction).then_some(&author),
                        &message.event_id(),
                        &external_map,
                        crate::managed_device::PortalAccess::Write,
                    )
                    .await?
                }
                _ => return Err(invalid("unsupported Ghost business action")),
            })
        } else {
            None
        };
        let child = self
            .terminal_child(device, K::KIND.as_str(), binding.as_ref())
            .await?;
        let reader = self.open_reader(device).await?;
        if encrypt {
            let target = self
                .edge
                .device_config()
                .map_or(8, |c| c.key_package_inventory_target);
            device_step(|| self.maintain_mls_key_packages(device, target)).await?;
            device_step(|| self.poll_welcome_queue(device, &reader)).await?;
            device_step(|| self.poll_content_stream(device, &reader)).await?;
        }
        for _ in 0..8 {
            if let Some(event) = self
                .retained_device_publication(device, &operation, &digest)
                .await?
            {
                return device_step(|| self.submit_device_original(device, &operation, event))
                    .await;
            }
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            // Protected media cannot pass through a provisional plaintext wire payload.
            let draft = arkret::EventContentDraft::<K>::new(scope.clone(), author.clone(), at)?
                .with_applet_id(arkret::AppletId::new(self.edge.applet_id().to_owned())?);
            let mut intent = draft
                .intent()
                .clone()
                .with_authorization_ref(child.clone().into())
                .with_external_ref(
                    external_map
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                );
            if binding.is_some() {
                intent = intent.with_executed_by(actor.clone());
            }
            let mut value = serde_json::to_value(&content)?;
            if encrypt {
                let mut group = super::inbox::restore_group(&record, device)?.ok_or_else(|| {
                    BridgeError::App("managed Device is waiting for an accepted MLS Welcome".into())
                })?;
                let base = super::inbox::accepted_group_original(&record, device)?
                    .ok_or_else(|| invalid("MLS original missing"))?;
                // A durable plaintext delivery awaiting its consumer's ACK is
                // not an MLS transition. Sending still requires fresh public
                // coordinates matching the installed private GroupContext.
                device_step(|| {
                    self.verify_current_content_send(device, &reader, &record, &group, &base)
                })
                .await?;
                let genesis = device_step(|| {
                    self.install_received_roster(device, &reader, &base, &mut group)
                })
                .await?;
                let root_context = device_step(|| {
                    self.content_root_context(device, &reader, &base, &group, &genesis)
                })
                .await?;
                let root = group.export_content_root(&root_context).map_err(invalid)?;
                let root_ref =
                    arkret::crypto::content_history::content_root_ref(&root, &root_context)
                        .map_err(invalid)?;
                let crypto_operation = format!(
                    "native-crypto/v1/{}",
                    canonical_sha256(&(
                        &device.actor_id,
                        &device.operation_id,
                        &operation,
                        &root_context,
                        &root_ref,
                    ))?
                );
                let producer = group.local_content_endpoint().map_err(invalid)?;
                let publication = device_step(|| async {
                    self.publish_content_root(
                        device,
                        &reader,
                        &operation,
                        &arkret_models_crypto::ContentRootBackupEntry {
                            item_kind: arkret_models_crypto::ContentRootItemKind::ContentEpochRoot,
                            secret_id: format!(
                                "root_{}",
                                root_ref.as_str().trim_start_matches("sha256:")
                            ),
                            root_context: root_context.clone(),
                            root_ref: root_ref.clone(),
                            root_base64url: root.clone(),
                        },
                        at,
                    )
                    .await
                })
                .await?;
                let mut protection = arkret_models_crypto::ContentProtection {
                    root_refs: vec![root_ref.clone()],
                    blob_refs: vec![],
                    backup_refs: publication.backup_refs().map_err(invalid)?,
                };
                if matches!(
                    K::KIND,
                    arkret::EventKind::MessageCreate | arkret::EventKind::MessageRevise
                ) {
                    let block: arkret::ContentBlock =
                        serde_json::from_value(value["content"].clone())?;
                    device_step(|| {
                        self.bind_attachment_roots(
                            device,
                            &reader,
                            &operation,
                            at,
                            &block,
                            &root_context,
                            &producer,
                            &mut protection,
                        )
                    })
                    .await?;
                }
                let store = self.content_root_store(device)?;
                let endpoint = arkret::EndpointId::Device {
                    device_id: device.device_id.clone(),
                };
                let vault = garth::mls::content_roots::ContentRootVault::new(
                    &store,
                    &device.actor_id,
                    &endpoint,
                );
                let routing = reaction::routing_context(
                    &group,
                    scope,
                    at,
                    &author,
                    reaction_target
                        .as_ref()
                        .map(|(target, emoji)| (target.as_str(), emoji.as_str())),
                )?;
                let mut seal = async |content_type: &str, bytes: &[u8]| -> Result<_> {
                    let path = if content_type == MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE {
                        "/payload/encrypted_content"
                    } else if matches!(routing, arkret::EventContentRoutingContext::Reaction { .. })
                    {
                        "/payload/encrypted_payload"
                    } else if K::KIND == arkret::EventKind::StrandCreate {
                        "/payload/object/encrypted_metadata"
                    } else {
                        "/payload/encrypted_metadata"
                    };
                    let salt = vault
                        .reserve_salt(
                            &crypto_operation,
                            path,
                            &garth::mls::content_roots::ContentSaltBinding {
                                intent: &intent,
                                root_context: &root_context,
                                root_ref: &root_ref,
                                producer: &producer,
                                content_type,
                                protection: &protection,
                                plaintext: bytes,
                            },
                        )
                        .await
                        .map_err(invalid)?;
                    let context = arkret_models_crypto::ContentKdfContext {
                        root_ref: root_ref.clone(),
                        purpose: arkret_models_crypto::ContentPurpose::EventBody,
                        encryption_scheme: arkret::EncryptedPayloadScheme::EpochContentAead,
                        encryption_algorithm:
                            arkret_models_crypto::ContentEncryptionAlgorithm::Aes128Gcm,
                        producer: producer.clone(),
                        content_key_salt: salt,
                    }
                    .resolve(root_context.clone())
                    .map_err(invalid)?;
                    let key = arkret::crypto::content_history::derive_content_key(&root, &context)
                        .map_err(invalid)?;
                    let material = arkret_models_crypto::EventContentMaterial {
                        key_commitment: arkret::crypto::content_history::content_key_commitment(
                            &context, &key,
                        )
                        .map_err(invalid)?,
                        content_context: context,
                        outer_event: intent.pre_encryption_outer_event()?,
                        protection: protection.clone(),
                    };
                    let header = arkret::EventContentPreEncryptionHeader::reconstruct(
                        "1.0",
                        content_type,
                        arkret::EncryptedPayloadScheme::EpochContentAead,
                        scope.clone(),
                        K::KIND_STR,
                        group.epoch(),
                        base.event.event_id.clone(),
                        group
                            .local_content_sender_domain()
                            .map_err(|e| invalid(e.to_string()))?,
                        routing.clone(),
                        material,
                    )?;
                    let encrypted = group
                        .encrypt_payload(header, bytes)
                        .map_err(|e| invalid(e.to_string()))?;
                    arkret::mls::encrypted_envelope_from_payload(&encrypted)
                        .map_err(|e| invalid(e.to_string()))
                };
                value = match K::KIND {
                    arkret::EventKind::MessageCreate | arkret::EventKind::MessageRevise => {
                        if value.get("encrypted_content").is_some()
                            || value.get("encrypted_metadata").is_some()
                        {
                            return Err(invalid("host must supply plaintext for native MLS"));
                        }
                        let fields = value
                            .as_object_mut()
                            .ok_or_else(|| invalid("invalid message payload"))?;
                        let plaintext = fields
                            .remove("content")
                            .ok_or_else(|| invalid("message content missing"))?;
                        let encrypted = seal(
                            MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
                            &canonical_json_bytes(&plaintext)?,
                        )
                        .await?;
                        fields.insert("encrypted_content".into(), serde_json::to_value(encrypted)?);
                        if let Some(metadata) = fields.remove("metadata") {
                            let encrypted = seal(
                                MESSAGE_METADATA_MLS_CONTENT_TYPE,
                                &canonical_json_bytes(&metadata)?,
                            )
                            .await?;
                            fields.insert(
                                "encrypted_metadata".into(),
                                serde_json::to_value(encrypted)?,
                            );
                        }
                        value
                    }
                    arkret::EventKind::ReactionAdd => {
                        let arkret::EventContentRoutingContext::Reaction { routing_tag, .. } =
                            &routing
                        else {
                            return Err(invalid("missing reaction routing context"));
                        };
                        let plaintext = ReactionAddEncryptedPayloadPlaintext {
                            key: serde_json::from_value(value["key"].take())?,
                            annotation: None,
                        };
                        plaintext.validate_for_event_kind(&K::KIND, routing_tag)?;
                        value["key"] = serde_json::Value::String(routing_tag.clone());
                        value["encrypted_payload"] = serde_json::to_value(
                            seal("application/json", &canonical_json_bytes(&plaintext)?).await?,
                        )?;
                        value
                    }
                    arkret::EventKind::StrandCreate => {
                        let mut strand: StrandCreatePayload = serde_json::from_value(value)?;
                        if strand.object.encrypted_metadata.is_some()
                            || strand.object.content.is_some()
                            || strand.object.encrypted_content.is_some()
                        {
                            return Err(invalid("portal create requires plaintext metadata only"));
                        }
                        let metadata = strand
                            .object
                            .metadata
                            .take()
                            .ok_or_else(|| invalid("portal metadata missing"))?;
                        strand.object.encrypted_metadata = Some(
                            seal(
                                "application/vnd.arkret.strand-metadata+json",
                                &canonical_json_bytes(&metadata)?,
                            )
                            .await?,
                        );
                        serde_json::to_value(strand)?
                    }
                    _ => return Err(invalid("unsupported native content encryption")),
                };
                publication.backup_refs().map_err(invalid)?;
                reader.check_device(device)?;
                super::inbox::refresh_group_private_state(
                    &mut record,
                    device,
                    group
                        .export_state_record()
                        .map_err(|e| invalid(e.to_string()))?,
                )?;
            }
            let typed: K::Payload = serde_json::from_value(value)?;
            let intent = draft.with_prepared_outer(intent)?.install_payload(typed)?;
            let event = self.sign_device_intent(device, intent)?;
            reader.check_device(device)?;
            if device_step(|| {
                self.freeze_publication(device, &operation, &digest, &event, key, previous, &record)
            })
            .await?
            {
                return device_step(|| self.submit_device_original(device, &operation, event))
                    .await;
            }
        }
        Err(invalid("native content send custody contended"))
    }
}

#[cfg(test)]
mod source_selection_tests;
