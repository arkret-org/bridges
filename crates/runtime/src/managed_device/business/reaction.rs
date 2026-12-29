//! Current metadata selects the accepted add to withdraw. Keep the selected
//! source stable through retries, even when a replacement has two commits.
use arkret::mls::{
    ArkretMlsGroup, ReactionRoutingKeyContext, derive_reaction_routing_key,
    derive_reaction_routing_root,
};
use arkret::{
    CurrentSelector, CurrentState, EventContentRoutingContext, EventKind, MessageId,
    MessageReactionsCurrentValue, ReactionCurrentEntry,
};
use hmac::{Hmac, KeyInit, Mac};

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReactionEmoji(&'static str);

impl ReactionEmoji {
    pub fn as_str(self) -> &'static str {
        self.0
    }

    pub fn shortcode_name(self) -> Option<&'static str> {
        emojis::get(self.0)?.shortcode()
    }

    pub fn unicode(value: &str) -> Option<Self> {
        emojis::get(value).map(|emoji| Self(emoji.as_str()))
    }

    pub fn shortcode(value: &str) -> Option<Self> {
        emojis::get_by_shortcode(value).map(|emoji| Self(emoji.as_str()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReactionChange {
    Add(ReactionEmoji),
    Remove(ReactionEmoji),
}

#[derive(Clone, Copy)]
enum Request {
    Remove(ReactionEmoji),
    Set(Option<ReactionEmoji>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenReaction {
    digest: String,
    selection: Selection,
}

impl crate::managed_actor_authoring::DeviceValue for FrozenReaction {
    const PREFIX: &'static str = "managed-reaction-selection/v1/";
}

#[derive(Serialize, Deserialize)]
enum Selection {
    Vacant,
    Unchanged,
    Ambiguous,
    Replace(Box<ReactionCurrentEntry>),
}

fn add_payload(message: &MessageId, emoji: ReactionEmoji) -> ReactionPayload {
    ReactionPayload {
        target_ref: message.as_str().to_owned(),
        key: emoji.0.into(),
        annotation: None,
        encrypted_payload: None,
    }
}

fn exact_removal(message: &MessageId, source: ReactionCurrentEntry) -> ReactionRemovePayload {
    ReactionRemovePayload {
        target_ref: message.as_str().to_owned(),
        key: source.key,
        annotation: None,
        encrypted_payload: None,
        reaction_actor_id: None,
        expected_reaction_event_id: Some(source.source.event_id),
    }
}

impl ManagedDeviceRuntime {
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the gateway, ghost, scope and delivery identity explicit"
    )]
    pub async fn submit_ghost_reaction<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &arkret_wire::GhostActorId,
        scope: &ScopeRef,
        message: MessageId,
        change: ReactionChange,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        let author = Some((ghost, delivery_id));
        match change {
            ReactionChange::Add(emoji) => {
                self.submit_content::<event_spec::ReactionAdd, _>(
                    gateway,
                    scope,
                    add_payload(&message, emoji),
                    external,
                    author,
                )
                .await
            }
            ReactionChange::Remove(emoji) => {
                let origin = serde_json::to_value(external)?;
                let selection = self
                    .reaction_selection(
                        gateway,
                        ghost,
                        scope,
                        &message,
                        Request::Remove(emoji),
                        &origin,
                        delivery_id,
                    )
                    .await?;
                let Selection::Replace(entry) = selection else {
                    return Err(BridgeError::App(
                        "reaction removal has no unique active add".into(),
                    ));
                };
                self.submit_content::<event_spec::ReactionRemove, _>(
                    gateway,
                    scope,
                    exact_removal(&message, *entry),
                    origin,
                    author,
                )
                .await
            }
        }
    }

    /// A single-valued platform reports a desired state. Freeze the old
    /// active source before either write. A retry of the second step reuses
    /// the first submission and cannot erase the newly installed value.
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the gateway, ghost, scope and delivery identity explicit"
    )]
    pub async fn submit_ghost_single_reaction<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &arkret_wire::GhostActorId,
        scope: &ScopeRef,
        message: MessageId,
        desired: Option<ReactionEmoji>,
        external: E,
        delivery_id: &str,
    ) -> Result<Option<String>> {
        let origin = serde_json::to_value(external)?;
        let selection = self
            .reaction_selection(
                gateway,
                ghost,
                scope,
                &message,
                Request::Set(desired),
                &origin,
                delivery_id,
            )
            .await?;
        let author = Some((ghost, delivery_id));
        let removed = match selection {
            Selection::Ambiguous => {
                return Err(BridgeError::App(
                    "single reaction has multiple active adds".into(),
                ));
            }
            Selection::Unchanged => return Ok(None),
            Selection::Vacant => None,
            Selection::Replace(entry) => Some(
                self.submit_content::<event_spec::ReactionRemove, _>(
                    gateway,
                    scope,
                    exact_removal(&message, *entry),
                    &origin,
                    author,
                )
                .await?,
            ),
        };
        if let Some(emoji) = desired {
            return self
                .submit_content::<event_spec::ReactionAdd, _>(
                    gateway,
                    scope,
                    add_payload(&message, emoji),
                    origin,
                    author,
                )
                .await
                .map(Some);
        }
        Ok(removed)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "keep the gateway, ghost, scope and delivery identity explicit"
    )]
    async fn reaction_selection(
        &self,
        gateway: &ActorId,
        ghost: &arkret_wire::GhostActorId,
        scope: &ScopeRef,
        message: &MessageId,
        request: Request,
        origin: &serde_json::Value,
        delivery_id: &str,
    ) -> Result<Selection> {
        let realm = &ghost.realm_ghost_id().realm_id;
        if scope.as_realm_scope() != Some(realm)
            || &self.gateway_for_realm(realm).await? != gateway
            || delivery_id.is_empty()
        {
            return Err(BridgeError::App("invalid reaction delivery binding".into()));
        }
        let actor = ActorId::ghost(ghost.realm_ghost_id().clone());
        // One multi-value delta can withdraw several emoji, while a
        // single-value delivery must bind exactly one desired state.
        let (slot, desired) = match request {
            Request::Remove(emoji) => (Some(emoji.0), None),
            Request::Set(emoji) => (None, emoji.map(ReactionEmoji::as_str)),
        };
        let key = format!(
            "managed-reaction-selection/v1/{}",
            canonical_sha256(&(gateway, &actor, scope, origin, delivery_id, message, slot))?
        );
        let digest = canonical_sha256(&(message, desired))?;
        for _ in 0..8 {
            if let Some(raw) = self.read(&key).await? {
                let frozen: FrozenReaction = self.store.open(&key, &raw)?;
                if frozen.digest != digest {
                    return Err(BridgeError::App(
                        "reaction delivery already bound to another input".into(),
                    ));
                }
                return Ok(frozen.selection);
            }
            let device = self.device_for_actor(gateway).await?;
            if &device.effective_scope != scope || &device.actor_id != gateway {
                return Err(invalid("reaction reader differs from gateway or scope"));
            }
            self.ensure_realm_membership(&device).await?;
            let selection = self
                .select_active_reaction(&device, &actor, message, request, origin)
                .await?;
            let frozen = FrozenReaction {
                digest: digest.clone(),
                selection,
            };
            let encrypted = self.store.seal(&key, &frozen)?;
            if self.cas(&key, None, encrypted).await? {
                return Ok(frozen.selection);
            }
        }
        Err(invalid("reaction source selection contended"))
    }

    async fn select_active_reaction(
        &self,
        device: &ManagedDevice,
        actor: &ActorId,
        message: &MessageId,
        request: Request,
        origin: &serde_json::Value,
    ) -> Result<Selection> {
        let reader = self.open_reader(device).await?;
        let stream = arkret::StreamRef::from_scope(&device.effective_scope, None)?;
        let response = reader.client().snapshot_head(&stream).await?;
        let snapshot = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(invalid)?;
        let head = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream)
            .ok_or_else(|| invalid("missing reaction stream cut"))?;
        if !snapshot.current_state_entries.iter().any(|row| {
            matches!(row, CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id }, ..
            } if message_id == message)
        }) || snapshot.current_state_entries.iter().any(|row| {
            matches!(row, CurrentState::Value {
                selector: CurrentSelector::ObjectRedaction { target_ref }, ..
            } if target_ref == message.as_str())
        }) {
            return Err(BridgeError::App(
                "reaction target is not currently visible".into(),
            ));
        }
        let mut selected = Selection::Vacant;
        for row in &snapshot.current_state_entries {
            let CurrentState::Value {
                selector: CurrentSelector::MessageReactions { target_ref },
                value,
                revision,
            } = row
            else {
                continue;
            };
            if target_ref != message.as_str() {
                continue;
            }
            let current: MessageReactionsCurrentValue = serde_json::from_value(value.clone())?;
            current.validate_installation(target_ref, &stream, revision, head, None)?;
            for entry in current
                .into_entries()
                .into_iter()
                .filter(|e| &e.actor_id == actor)
            {
                let same = match request {
                    Request::Remove(emoji) | Request::Set(Some(emoji)) => {
                        self.matches_local_add(device, message, emoji, origin, &entry)
                            .await?
                    }
                    Request::Set(None) => false,
                };
                if matches!(request, Request::Remove(_)) && !same {
                    continue;
                }
                if !matches!(selected, Selection::Vacant) {
                    selected = Selection::Ambiguous;
                    break;
                }
                selected = if same && matches!(request, Request::Set(_)) {
                    Selection::Unchanged
                } else {
                    Selection::Replace(Box::new(entry))
                };
            }
        }
        response.value()?;
        reader.check_device(device)?;
        Ok(selected)
    }

    /// A named removal needs a local association between the real emoji
    /// and the opaque tag. Only the encrypted custody record of this exact
    /// active add can supply it. No key recovery or history scan is involved.
    async fn matches_local_add(
        &self,
        device: &ManagedDevice,
        message: &MessageId,
        emoji: ReactionEmoji,
        origin: &serde_json::Value,
        entry: &ReactionCurrentEntry,
    ) -> Result<bool> {
        let index = Self::publication_event_key(&entry.source.event_id)?;
        let Some(key) = self.read(&index).await? else {
            return Ok(false);
        };
        let raw = self
            .read(&key)
            .await?
            .ok_or_else(|| invalid("reaction publication missing"))?;
        let saved: ManagedPublication = self.store.open(&key, &raw)?;
        saved.event.verify_identity()?;
        let event = saved.event.event();
        if !self.matches_producer(event, &device.actor_id, &device.effective_scope) {
            return Ok(false);
        }
        Self::accepted_publication(&saved)?
            .ok_or_else(|| invalid("reaction acceptance not yet recorded"))?;
        let Some(AuthoritySubmitResponseBody::Accepted { commit, .. }) = &saved.outcome else {
            return Err(invalid("missing reaction Commit"));
        };
        entry.validate_source_binding(
            message.as_str(),
            &arkret::CommittedEventFullView {
                event: event.clone(),
                commit: commit.clone(),
            },
        )?;
        let previous = event
            .external_ref
            .as_ref()
            .ok_or_else(|| invalid("reaction origin missing"))?;
        if ["protocol", "external_instance_id", "external_location_id"]
            .iter()
            .any(|key| previous.get(*key) != origin.get(*key))
        {
            return Err(invalid("reaction channel differs from original add"));
        }
        let digest = canonical_sha256(&(
            &entry.actor_id,
            &device.effective_scope,
            EventKind::ReactionAdd,
            add_payload(message, emoji),
            previous,
        ))?;
        Ok(saved.input_digest == digest)
    }
}

pub(in crate::managed_device) fn routing_context(
    group: &ArkretMlsGroup,
    scope: &ScopeRef,
    at: Timestamp,
    actor: &ActorId,
    reaction: Option<(&str, &str)>,
) -> Result<EventContentRoutingContext> {
    let Some((raw_target, emoji)) = reaction else {
        return Ok(EventContentRoutingContext::None);
    };
    let target_ref = MessageId::new(raw_target.to_owned())?;
    let routing_window = u64::try_from(at.as_millisecond()).map_err(invalid)? / 3_600_000;
    let root = derive_reaction_routing_root(group, scope).map_err(invalid)?;
    let key = derive_reaction_routing_key(
        &root,
        &ReactionRoutingKeyContext {
            actor_id: actor.clone(),
            effective_scope: scope.clone(),
            target_ref: target_ref.clone(),
            routing_window,
        },
    )
    .map_err(invalid)?;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).map_err(invalid)?;
    mac.update(emoji.as_bytes());
    let routing_tag = arkret_canonical::base64url_encode(mac.finalize().into_bytes());
    Ok(EventContentRoutingContext::Reaction {
        target_ref,
        routing_window,
        routing_tag,
    })
}

#[test]
fn persisted_self_removal_reuses_the_selected_source_and_opaque_tag() {
    let id = |seed| arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let realm = arkret::RealmId::from_event_id(&id(1));
    let message = MessageId::from_event_id(&id(2));
    let tag = arkret_canonical::base64url_encode([4u8; 32]);
    let entry = ReactionCurrentEntry {
        actor_id: ActorId::ghost(arkret_wire::RealmGhostId::from_creation(
            realm.clone(),
            &id(3),
        )),
        key: tag.clone(),
        source: arkret::CommittedEventRef {
            event_id: id(4),
            commit_id: arkret_wire::StreamCommitId::from_digest([5; 32]),
            stream_ref: arkret::StreamRef::Realm { realm_id: realm },
            stream_position: 9,
        },
    };
    let frozen = FrozenReaction {
        digest: canonical_sha256(&message).unwrap(),
        selection: Selection::Replace(Box::new(entry)),
    };
    let saved = serde_json::to_vec(&frozen).unwrap();
    let restored: FrozenReaction = serde_json::from_slice(&saved).unwrap();
    let Selection::Replace(entry) = restored.selection else {
        panic!("expected frozen add")
    };
    let payload = exact_removal(&message, *entry);
    payload.validate().unwrap();
    assert_eq!(
        serde_json::to_value(payload).unwrap(),
        serde_json::json!({
            "target_ref": message, "key": tag, "expected_reaction_event_id": id(4)
        })
    );
}
