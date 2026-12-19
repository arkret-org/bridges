//! Ordinary encrypted, self-authored reactions. The tag is local to the
//! accepted MLS epoch and signed hour; it cannot erase earlier windows.
use arkret::mls::{
    ArkretMlsGroup, ReactionRoutingKeyContext, derive_reaction_routing_key,
    derive_reaction_routing_root,
};
use arkret::{EventContentRoutingContext, EventKind, MessageId};
use hmac::{Hmac, KeyInit, Mac};

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReactionEmoji(&'static str);

impl ReactionEmoji {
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

impl ManagedDeviceRuntime {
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
        let target_ref = message.as_str().to_owned();
        let author = Some((ghost, delivery_id));
        match change {
            ReactionChange::Add(emoji) => {
                self.submit_content::<event_spec::ReactionAdd, _>(
                    gateway,
                    scope,
                    ReactionPayload {
                        target_ref,
                        key: emoji.0.into(),
                        annotation: None,
                        encrypted_payload: None,
                    },
                    external,
                    author,
                )
                .await
            }
            ReactionChange::Remove(emoji) => {
                self.submit_content::<event_spec::ReactionRemove, _>(
                    gateway,
                    scope,
                    ReactionRemovePayload {
                        target_ref,
                        key: emoji.0.into(),
                        annotation: None,
                        encrypted_payload: None,
                        reaction_actor_id: None,
                        expected_reaction_event_id: None,
                    },
                    external,
                    author,
                )
                .await
            }
        }
    }
}

pub(super) fn routing_context(
    group: &ArkretMlsGroup,
    scope: &ScopeRef,
    kind: EventKind,
    at: Timestamp,
    value: &serde_json::Value,
) -> Result<EventContentRoutingContext> {
    if !matches!(kind, EventKind::ReactionAdd | EventKind::ReactionRemove) {
        return Ok(EventContentRoutingContext::None);
    }
    let target_ref: MessageId = serde_json::from_value(value["target_ref"].clone())?;
    let emoji = value["key"]
        .as_str()
        .ok_or_else(|| invalid("reaction key missing"))?;
    let routing_window = u64::try_from(at.as_millisecond()).map_err(invalid)? / 3_600_000;
    let root = derive_reaction_routing_root(group, scope).map_err(invalid)?;
    let key = derive_reaction_routing_key(
        &root,
        &ReactionRoutingKeyContext {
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
