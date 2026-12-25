//! Gateway publication keeps the represented author out of Device custody.
use arkret::{CurrentSelector, CurrentState, EventPayloadExt as _};
use arkret_wire::GhostActorId;

use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditWatermark {
    revision: String,
    input_digest: String,
    accepted: bool,
}

impl crate::managed_actor_authoring::DeviceValue for EditWatermark {
    const PREFIX: &'static str = "managed-edit-watermark/v1/";
}

impl EditWatermark {
    fn may_submit(&self, revision: i128, digest: &str) -> Result<bool> {
        let previous = self
            .revision
            .parse::<i128>()
            .map_err(|_| invalid("invalid external revision"))?;
        if previous == revision && self.input_digest != digest {
            return Err(invalid("external edit revision has conflicting content"));
        }
        if previous >= revision {
            return Ok(previous == revision && !self.accepted);
        }
        if !self.accepted {
            return Err(BridgeError::Database(
                "previous external edit is still pending".into(),
            ));
        }
        Ok(true)
    }
}

#[test]
fn external_edits_never_cross_an_unfinished_or_newer_revision() {
    let mut mark = EditWatermark {
        revision: "100".into(),
        input_digest: "one".into(),
        accepted: false,
    };
    assert!(mark.may_submit(100, "one").unwrap());
    assert!(mark.may_submit(100, "two").is_err());
    assert!(mark.may_submit(101, "two").is_err());
    mark.accepted = true;
    assert!(!mark.may_submit(99, "older").unwrap());
    assert!(!mark.may_submit(100, "one").unwrap());
    assert!(mark.may_submit(101, "two").unwrap());
}

pub(super) fn gateway_binding(
    external: &serde_json::Map<String, serde_json::Value>,
    strand_id: arkret::StrandId,
) -> Result<GhostChannelBinding> {
    if external.keys().any(|k| {
        !matches!(
            k.as_str(),
            "protocol" | "external_instance_id" | "external_location_id" | "external_event_id"
        )
    }) {
        return Err(invalid("unregistered Ghost provenance field"));
    }
    let field = |key: &str| {
        external
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with("ak:"))
            .map(str::to_owned)
            .ok_or_else(|| invalid("missing or invalid Ghost provenance"))
    };
    if external.contains_key("external_event_id") {
        field("external_event_id")?;
    }
    let binding = GhostChannelBinding {
        protocol: field("protocol")?,
        external_instance_id: field("external_instance_id")?,
        external_location_id: field("external_location_id")?,
        strand_id,
    };
    binding.validate()?;
    Ok(binding)
}

impl ManagedDeviceRuntime {
    /// Read-only authority check for an optional native ping. Do not create a
    /// Device or a terminal child as a side effect of rendering a reference.
    pub async fn can_forward_ghost_mention(
        &self,
        recipient: &NativeContentRecipient,
        protocol: &str,
        instance: &str,
        location: &str,
        strand: &arkret::StrandId,
    ) -> Result<bool> {
        let scope = recipient.scope();
        let realm = scope.require_realm_id()?;
        let gateway = recipient.actor_id();
        if self.gateway_for_realm(realm).await? != *gateway {
            return Ok(false);
        }
        let binding = GhostChannelBinding {
            protocol: protocol.to_owned(),
            external_instance_id: instance.to_owned(),
            external_location_id: location.to_owned(),
            strand_id: strand.clone(),
        };
        binding.validate()?;
        let route = self.edge.realm_route(realm).await?;
        let service = ActorId::service(self.edge.service_actor_id().clone());
        let children = route.client.effective_grants(realm, gateway).await?;
        let parents = route.client.effective_grants(realm, &service).await?;
        let action = "ak.message.create";
        let authority = |grant: &CapabilityGrant, who: &ActorId| {
            let mut found = grant
                .constraints
                .iter()
                .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority));
            let current = found.next()?;
            (found.next().is_none()
                && grant.realm_id.as_ref() == Some(realm)
                && matches!(&grant.subject,CapabilitySubject::Actor(actor) if actor==who)
                && parent_scope_candidate(grant, scope)
                && grant.actions.iter().any(|a| a == action)
                && applet_authority_permits(
                    current,
                    self.edge.applet_identifier(),
                    who,
                    action,
                    Some(&binding),
                ))
            .then(|| current.clone())
        };
        for row in &children.grants {
            let child = &row.grant;
            let [IssuerAuthorityRef::Grant { grant_id }] = child.issuer_authority_refs.as_slice()
            else {
                continue;
            };
            if child.issuer_id != service
                || !child.constraints.iter().any(|c| {
                    c.constraint_kind == GrantConstraintKind::AuthorityControl
                        && c.constraint_subkind.is_none()
                        && c.effect == GrantConstraintEffect::Allow
                        && c.max_authority_depth == Some(0)
                        && c.authority_regrant_allowed == Some(false)
                })
            {
                continue;
            }
            let Some(c) = authority(child, gateway) else {
                continue;
            };
            let Some(row) = parents.grants.iter().find(|r| &r.grant.id == grant_id) else {
                continue;
            };
            let Some(p) = authority(&row.grant, &service) else {
                continue;
            };
            if p.permits_gateway_child(&c)
                && canonical_sha256(&self.exact_source_grant(scope, grant_id, None).await?)?
                    == canonical_sha256(&row.grant)?
            {
                recipient.validate_current().await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn matches_producer(
        &self,
        event: &arkret::Event,
        producer: &ActorId,
        scope: &ScopeRef,
    ) -> bool {
        if &event.scope_ref != scope || event.actual_signer() != producer {
            return false;
        }
        if event.actor_id.as_realm_ghost_id().is_none() {
            return event.executed_by.is_none();
        }
        event.ghost_gateway() == Some(producer)
            && event.applet_id.as_ref() == Some(self.edge.applet_identifier())
    }

    pub async fn submit_ghost_message<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageCreatePayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        Self::validate_message(scope, payload.content.as_ref())?;
        self.submit_content::<event_spec::MessageCreate, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    pub async fn submit_ghost_redaction<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageRedactPayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        self.submit_content::<event_spec::MessageRedact, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    /// Serialize unnumbered edits by the platform revision, never the arrival order.
    pub async fn submit_versioned_ghost_revision<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageRevisePayload,
        external: E,
        revision: i128,
    ) -> Result<Option<String>> {
        Self::validate_message(scope, payload.content.as_ref())?;
        let origin = serde_json::to_value(external)?;
        if origin.get("external_event_id").is_some() || revision <= 0 {
            return Err(invalid("invalid unnumbered external edit"));
        }
        let key = format!(
            "managed-edit-watermark/v1/{}",
            canonical_sha256(&(gateway, ghost, scope, &origin, &payload.message_id))?
        );
        let digest = canonical_sha256(&(
            &payload.message_id,
            &payload.creation_context,
            &payload.track_name,
            &payload.content,
            &payload.encrypted_content,
            &payload.metadata,
            &payload.encrypted_metadata,
            &payload.reason,
        ))?;
        let coordinate = format!("revision/{revision}");
        for _ in 0..8 {
            let previous = self.read(&key).await?;
            if let Some(raw) = previous.as_ref() {
                let current: EditWatermark = self.store.open(&key, raw)?;
                if !current.may_submit(revision, &digest)? {
                    return Ok(None);
                }
            }
            let mut next = EditWatermark {
                revision: revision.to_string(),
                input_digest: digest.clone(),
                accepted: false,
            };
            let reservation = self.store.seal(&key, &next)?;
            if !self.cas(&key, previous, reservation.clone()).await? {
                continue;
            }
            let result = self
                .submit_content::<event_spec::MessageRevise, _>(
                    gateway,
                    scope,
                    payload,
                    origin,
                    Some((ghost, &coordinate)),
                )
                .await?;
            next.accepted = true;
            if !self
                .cas(&key, Some(reservation), self.store.seal(&key, &next)?)
                .await?
            {
                return Err(BridgeError::Database(
                    "external edit reservation changed".into(),
                ));
            }
            return Ok(Some(result));
        }
        Err(BridgeError::Database(
            "external edit reservation contended".into(),
        ))
    }

    pub async fn submit_ghost_revision<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageRevisePayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        Self::validate_message(scope, payload.content.as_ref())?;
        self.submit_content::<event_spec::MessageRevise, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    /// Recover creation facts and current revision precondition before the edit
    /// digest and signature are frozen. An external message mapping provides
    /// only the ID used for this read.
    pub async fn ghost_revision_context(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        message: &arkret::MessageId,
        external: &impl Serialize,
    ) -> Result<(arkret_wire::MessageCreationContext, arkret::StreamCommitId)> {
        let device = self.device_for_actor(gateway).await?;
        if &device.effective_scope != scope {
            return Err(invalid(
                "Ghost revision scope differs from its managed Device",
            ));
        }
        let origin = serde_json::to_value(external)?;
        let external = origin
            .as_object()
            .ok_or_else(|| invalid("invalid Ghost provenance"))?;
        let author = ActorId::ghost(ghost.realm_ghost_id().clone());
        self.ensure_realm_membership(&device).await?;
        let reader = self.open_reader(&device).await?;
        let creation_context = Self::read_ghost_creation(
            &reader,
            &device,
            Some(&author),
            &message.event_id(),
            external,
        )
        .await?;
        let stream = arkret::StreamRef::from_scope(&device.effective_scope, None)?;
        let response = reader.client().snapshot_head(&stream).await?;
        let snapshot = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(invalid)?;
        if snapshot.current_state_entries.iter().any(|row| {
            matches!(row, CurrentState::Value {
                selector: CurrentSelector::ObjectRedaction { target_ref }, ..
            } if target_ref == message.as_str())
        }) {
            return Err(BridgeError::App(
                "message revision target is already redacted".into(),
            ));
        }
        let expected_commit_id = snapshot
            .current_state_entries
            .iter()
            .find_map(|row| match row {
                CurrentState::Value {
                    selector: CurrentSelector::MessageRevision { message_id },
                    revision,
                    ..
                } if message_id == message => Some(revision.commit_id.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                BridgeError::App("message revision target is not currently visible".into())
            })?;
        reader.check_device(&device)?;
        Ok((creation_context, expected_commit_id))
    }

    /// Only the committed create establishes the channel and strand.
    /// The editor or redactor must also be the original author.
    pub(super) async fn ghost_target_binding(
        &self,
        device: &ManagedDevice,
        required_author: Option<&ActorId>,
        target: &arkret::EventId,
        external: &serde_json::Map<String, serde_json::Value>,
        access: crate::managed_device::PortalAccess,
    ) -> Result<GhostChannelBinding> {
        let reader = self.open_reader(device).await?;
        let context =
            Self::read_ghost_creation(&reader, device, required_author, target, external).await?;
        let binding = gateway_binding(external, context.strand_id)?;
        let location = serde_json::json!({
            "protocol": binding.protocol,
            "external_instance_id": binding.external_instance_id,
            "external_location_id": binding.external_location_id,
        });
        self.find_portal_strand(
            &device.actor_id,
            device.effective_scope.require_realm_id()?,
            &location,
            Some(binding.strand_id.as_str()),
            access,
        )
        .await?;
        reader.check_device(device)?;
        Ok(binding)
    }

    async fn read_ghost_creation(
        reader: &ManagedDeviceReader,
        device: &ManagedDevice,
        required_author: Option<&ActorId>,
        target: &arkret::EventId,
        external: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<arkret_wire::MessageCreationContext> {
        let original = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            target,
            reader.client().committed_event_get(target).await?,
        )
        .await
        .map_err(|e| invalid(e.to_string()))?;
        let full = original.full().map_err(|e| invalid(e.to_string()))?;
        let event = &full.event;
        if event.kind != arkret::EventKind::MessageCreate
            || event.scope_ref != device.effective_scope
            || required_author.is_some_and(|author| &event.actor_id != author)
            || !event.external_ref.as_ref().is_some_and(|origin| {
                ["protocol", "external_instance_id", "external_location_id"]
                    .iter()
                    .all(|key| origin.get(*key) == external.get(*key))
            })
        {
            return Err(invalid(
                "Ghost message target differs from its author, Realm or channel",
            ));
        }
        reader.check_device(device)?;
        let create = event.as_message_create()?;
        if create.track_name != "discussion" {
            return Err(invalid("Ghost target is not a discussion message"));
        }
        Ok(arkret_wire::MessageCreationContext {
            strand_id: create.strand_id.clone(),
            created_by: event.actor_id.clone(),
            created_at: event.created_at,
        })
    }
}
