//! Private delivery projection, scoped to the Device stream and persisted
//! atomically with its receive checkpoint. No routing tag is sent to a vendor.
use arkret::mls::ArkretMlsGroup;
use arkret::{ActorId, Event, EventKind, EventPayloadExt as _};
use arkret_models_collaboration::events_payloads::{
    ReactionAddEncryptedPayloadPlaintext, ReactionRemoveEncryptedPayloadPlaintext,
};
use arkret_wire::EventId;
use serde::{Deserialize, Serialize};

use super::super::{ReactionChange, ReactionEmoji, business, invalid};
use crate::Result;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::managed_device) struct ActiveReaction {
    pub(super) target: String,
    actor: ActorId,
    key: String,
    add: EventId,
    emoji: String,
}

impl ActiveReaction {
    pub(super) fn replaced_by(&self, actor: &ActorId, target: &str, key: &str) -> bool {
        &self.actor == actor && self.target == target && self.key == key
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Projection {
    multi: Option<Delta>,
    single: Option<Delta>,
    removed_source: Option<EventId>,
    replacement_source: Option<EventId>,
}

#[derive(Clone, Serialize, Deserialize)]
enum Delta {
    Add(String),
    Remove(String),
}

impl Projection {
    pub(super) fn source(&self, change: ReactionChange) -> Option<&EventId> {
        match change {
            ReactionChange::Remove(_) => self.removed_source.as_ref(),
            ReactionChange::Add(_) => self.replacement_source.as_ref(),
        }
    }

    pub(super) fn change(&self, single: bool) -> Option<ReactionChange> {
        match (if single { &self.single } else { &self.multi }).as_ref()? {
            Delta::Add(s) => ReactionEmoji::unicode(s).map(ReactionChange::Add),
            Delta::Remove(s) => ReactionEmoji::unicode(s).map(ReactionChange::Remove),
        }
    }
}

pub(super) fn project(
    event: &Event,
    bytes: Option<&[u8]>,
    group: &ArkretMlsGroup,
    active: &mut Vec<ActiveReaction>,
) -> Result<Projection> {
    let adding = event.kind == EventKind::ReactionAdd;
    let (target, key, actor, expected) = if adding {
        let add = event.as_reaction_add()?;
        (add.target_ref, add.key, event.actor_id.clone(), None)
    } else {
        let remove = event.as_reaction_remove()?;
        (
            remove.target_ref,
            remove.key,
            remove
                .reaction_actor_id
                .unwrap_or_else(|| event.actor_id.clone()),
            remove.expected_reaction_event_id,
        )
    };
    let mut result = Projection::default();
    let emoji = if let Some(id) = expected {
        let Some(entry) = active.iter().find(|a| a.replaced_by(&actor, &target, &key)) else {
            // This Device never projected that add, e.g. before its join.
            return Ok(result);
        };
        if entry.add != id || bytes.is_some() {
            return Err(invalid(
                "exact reaction removal differs from its active add",
            ));
        }
        result.removed_source = Some(id);
        entry.emoji.clone()
    } else {
        let plaintext = bytes.ok_or_else(|| invalid("MLS reaction lacks ciphertext"))?;
        let emoji_key = if adding {
            let body: ReactionAddEncryptedPayloadPlaintext = serde_json::from_slice(plaintext)?;
            body.validate_for_event_kind(&event.kind, &key)?;
            body.key
        } else {
            let body: ReactionRemoveEncryptedPayloadPlaintext = serde_json::from_slice(plaintext)?;
            body.validate_for_event_kind(&event.kind, &key)?;
            body.key
        };
        let routing = business::reaction::routing_context(
            group,
            &event.scope_ref,
            event.created_at,
            &actor,
            Some((target.as_str(), emoji_key.as_str())),
        )?;
        if !matches!(routing, arkret::EventContentRoutingContext::Reaction {routing_tag, ..} if routing_tag == key)
        {
            return Err(invalid("reaction differs from its signed routing context"));
        }
        ReactionEmoji::unicode(&emoji_key)
            .ok_or_else(|| invalid("unregistered reaction emoji"))?
            .as_str()
            .to_owned()
    };
    let entry = ActiveReaction {
        target,
        actor,
        key,
        add: event.event_id.clone(),
        emoji,
    };
    apply(active, entry, adding, result)
}

fn apply(
    active: &mut Vec<ActiveReaction>,
    entry: ActiveReaction,
    adding: bool,
    mut result: Projection,
) -> Result<Projection> {
    let ActiveReaction {
        target,
        actor,
        key,
        add,
        emoji,
    } = entry;
    let index = active
        .iter()
        .position(|a| a.replaced_by(&actor, &target, &key));
    let first = |rows: &[ActiveReaction]| {
        rows.iter()
            .find(|a| a.target == target)
            .map(|a| (a.emoji.clone(), a.add.clone()))
    };
    let previous = first(active);
    let visible =
        |rows: &[ActiveReaction]| rows.iter().any(|a| a.target == target && a.emoji == emoji);
    if let Some(i) = index {
        if active[i].emoji != emoji {
            return Err(invalid("reaction key changed its verified emoji"));
        }
        if adding {
            active[i].add = add.clone();
        } else {
            active.remove(i);
            if !visible(active) {
                result.multi = Some(Delta::Remove(emoji.clone()));
            }
        }
    } else if adding {
        if !visible(active) {
            result.multi = Some(Delta::Add(emoji.clone()));
        }
        active.push(ActiveReaction {
            target: target.clone(),
            actor,
            key,
            add: add.clone(),
            emoji,
        });
    }
    // Keep the selected emoji while any contributor still owns it.
    if let Some((old, _)) = &previous
        && let Some(i) = active
            .iter()
            .position(|a| a.target == target && a.emoji == *old)
        && let Some(first) = active.iter().position(|a| a.target == target)
        && i != first
    {
        let retained = active.remove(i);
        active.insert(first, retained);
    }
    let current = first(active);
    if previous.as_ref().map(|p| &p.0) != current.as_ref().map(|p| &p.0) {
        if let Some((emoji, source)) = current {
            if source != add {
                result.replacement_source = Some(source);
            }
            result.single = Some(Delta::Add(emoji));
        } else if let Some((emoji, _)) = previous {
            result.single = Some(Delta::Remove(emoji));
        }
    }
    Ok(result)
}

#[test]
fn single_slot_preserves_shared_votes_and_restores_the_next_source() {
    let id = |seed| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let realm = arkret::RealmId::from_event_id(&id(1));
    let entry = |sender: u8, emoji: &str, tag: u8| ActiveReaction {
        actor: ActorId::ghost(arkret_wire::RealmGhostId::from_creation(
            realm.clone(),
            &id(sender),
        )),
        target: arkret::MessageId::from_event_id(&id(2)).to_string(),
        key: arkret_canonical::base64url_encode([tag; 32]),
        add: id(sender + 10),
        emoji: emoji.to_owned(),
    };
    let a = entry(3, "👍", 1);
    let b = entry(4, "🎉", 2);
    let c = entry(5, "👍", 3);
    let mut active = Vec::new();
    for add in [a.clone(), b.clone(), c.clone()] {
        apply(&mut active, add, true, Projection::default()).unwrap();
    }
    let active_bytes = serde_json::to_vec(&active).unwrap();
    let mut resumed = serde_json::from_slice(&active_bytes).unwrap();
    let shared = apply(&mut resumed, a, false, Projection::default()).unwrap();
    assert!(shared.change(true).is_none() && shared.change(false).is_none());
    let replacement = apply(&mut resumed, c, false, Projection::default()).unwrap();
    assert_eq!(
        replacement.change(true),
        Some(ReactionChange::Add(ReactionEmoji::unicode("🎉").unwrap()))
    );
    assert_eq!(replacement.replacement_source, Some(b.add));
    assert_eq!(
        replacement.change(false),
        Some(ReactionChange::Remove(
            ReactionEmoji::unicode("👍").unwrap()
        ))
    );
}
