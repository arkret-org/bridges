//! Bot command floor gating and idempotent `(bot_actor_id, source_event_id, command_key)`
//! deduplication over `arkret::match_bot_command_message_event` (`ak.profile.applet_commands.v1`).

use std::collections::BTreeSet;

use arkret_models_applet::match_bot_command_message_event;
use arkret_models_collaboration::events_payloads::message::ContentBlock;
use arkret_wire::{ActorId, CommitStreamHead, Event, EventId};

use crate::{ReplayGuardStore, ReplayGuardVerdict, Result};

/// Matched inbound `bot_message` command ready for idempotent handler execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedBotCommand {
    pub bot_actor_id: ActorId,
    pub source_event_id: EventId,
    pub stream_position: u64,
    pub command_key: String,
}

impl MatchedBotCommand {
    /// Canonical replay-guard key scoping `(bot_actor_id, source_event_id, command_key)`.
    #[must_use]
    pub fn dedupe_key(&self) -> String {
        format!(
            "bot_cmd:{}:{}:{}",
            self.bot_actor_id,
            self.source_event_id.as_str(),
            self.command_key
        )
    }
}

/// Stateful consumer enforcing `command_consumption_floor` and exact-once
/// `(bot_actor_id, source_event_id, command_key)` command dispatch.
#[derive(Clone, Debug)]
pub struct BotCommandConsumer {
    bot_actor_id: ActorId,
    command_consumption_floor: u64,
    allowed_bot_message_keys: Vec<String>,
    executed: BTreeSet<(EventId, String)>,
}

impl BotCommandConsumer {
    /// Initialize `command_consumption_floor` from the activation `CommitStreamHead`.
    pub fn from_activation_head(
        bot_actor_id: ActorId,
        activation_head: &CommitStreamHead,
        allowed_bot_message_keys: Vec<String>,
    ) -> Self {
        Self::new(
            bot_actor_id,
            activation_head.stream_position,
            allowed_bot_message_keys,
        )
    }

    #[must_use]
    pub fn new(
        bot_actor_id: ActorId,
        command_consumption_floor: u64,
        allowed_bot_message_keys: Vec<String>,
    ) -> Self {
        Self {
            bot_actor_id,
            command_consumption_floor,
            allowed_bot_message_keys,
            executed: BTreeSet::new(),
        }
    }

    #[must_use]
    pub const fn command_consumption_floor(&self) -> u64 {
        self.command_consumption_floor
    }

    /// Evaluate an inbound committed Event against the activation floor,
    /// human-account author rule, non-bridged check, single-mention grammar,
    /// and local `(bot_actor_id, source_event_id, command_key)` dedupe set.
    pub fn try_accept_in_memory(
        &mut self,
        event: &Event,
        content: &ContentBlock,
        stream_position: u64,
    ) -> Option<MatchedBotCommand> {
        let allowed_refs: Vec<&str> = self
            .allowed_bot_message_keys
            .iter()
            .map(String::as_str)
            .collect();
        let matched = match_bot_command_message_event(
            event,
            content,
            stream_position,
            self.command_consumption_floor,
            &self.bot_actor_id,
            &allowed_refs,
        )?;
        let key_tuple = (event.event_id.clone(), matched.to_owned());
        if !self.executed.insert(key_tuple) {
            return None;
        }
        Some(MatchedBotCommand {
            bot_actor_id: self.bot_actor_id.clone(),
            source_event_id: event.event_id.clone(),
            stream_position,
            command_key: matched.to_owned(),
        })
    }

    /// Evaluate and claim the command against a durable [`ReplayGuardStore`].
    pub fn try_accept_durable<S: ReplayGuardStore + ?Sized>(
        &mut self,
        store: &S,
        scope: &str,
        ttl_secs: i64,
        event: &Event,
        content: &ContentBlock,
        stream_position: u64,
    ) -> Result<Option<MatchedBotCommand>> {
        let allowed_refs: Vec<&str> = self
            .allowed_bot_message_keys
            .iter()
            .map(String::as_str)
            .collect();
        let Some(matched) = match_bot_command_message_event(
            event,
            content,
            stream_position,
            self.command_consumption_floor,
            &self.bot_actor_id,
            &allowed_refs,
        ) else {
            return Ok(None);
        };
        let candidate = MatchedBotCommand {
            bot_actor_id: self.bot_actor_id.clone(),
            source_event_id: event.event_id.clone(),
            stream_position,
            command_key: matched.to_owned(),
        };
        if self.executed.contains(&(
            candidate.source_event_id.clone(),
            candidate.command_key.clone(),
        )) {
            return Ok(None);
        }
        let scoped_key = format!("{scope}:{}", candidate.dedupe_key());
        match store.check_and_record(&scoped_key, ttl_secs)? {
            ReplayGuardVerdict::Fresh => {
                self.executed.insert((
                    candidate.source_event_id.clone(),
                    candidate.command_key.clone(),
                ));
                Ok(Some(candidate))
            }
            ReplayGuardVerdict::Replay => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_applet::build_bot_command_message_content;
    use arkret_wire::{AccountId, BotId, DidCoreId, RealmActorId, RealmId, ScopeRef};
    use serde_json::json;

    use super::*;

    fn sample_message_event(
        realm: &RealmId,
        author: &ActorId,
        content: &ContentBlock,
        seed: u8,
    ) -> Event {
        let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
        serde_json::from_value(json!({
            "event_id": event_id,
            "kind": "ak.message.create",
            "scope_ref": ScopeRef::realm(realm.clone()),
            "actor_id": author,
            "created_at": "2026-12-25T00:00:00.000Z",
            "payload": {
                "strand_id": "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
                "track_name": "discussion",
                "content": content,
            },
            "producer_proof": {
                "verification_method": "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#ak:device:01904100-0000-7000-8000-000000000001",
                "created_at": "2026-12-25T00:00:00.000Z",
                "signature": arkret_canonical::base64url_encode([9u8; 64]),
            }
        }))
        .unwrap()
    }

    #[test]
    fn enforces_consumption_floor_human_author_and_idempotent_dedupe() {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [1; 32],
        ));
        let bot = ActorId::realm(
            RealmActorId::new(
                realm.clone(),
                BotId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [2; 32],
                )),
            )
            .unwrap(),
        );
        let other_bot = ActorId::realm(
            RealmActorId::new(
                realm.clone(),
                BotId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [3; 32],
                )),
            )
            .unwrap(),
        );
        let human = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let content = build_bot_command_message_content(&bot, "HelperBot", "ping").unwrap();
        let mut consumer = BotCommandConsumer::new(bot.clone(), 10, vec!["ping".into()]);

        let historical = sample_message_event(&realm, &human, &content, 11);
        assert_eq!(
            consumer.try_accept_in_memory(&historical, &content, 10),
            None,
            "events at or below command_consumption_floor must never trigger commands"
        );

        let bot_authored = sample_message_event(&realm, &other_bot, &content, 12);
        assert_eq!(
            consumer.try_accept_in_memory(&bot_authored, &content, 11),
            None,
            "Bot-authored messages must never trigger Bot commands"
        );

        let live = sample_message_event(&realm, &human, &content, 13);
        #[cfg(feature = "sqlite")]
        {
            use crate::db::{DatabaseManager, MIGRATIONS};
            use crate::{DatabaseConfig, DbReplayGuardStore};
            let db = std::sync::Arc::new(
                DatabaseManager::connect(&DatabaseConfig {
                    url: "sqlite://:memory:".into(),
                    pool_size: 1,
                })
                .unwrap(),
            );
            db.run_migrations(MIGRATIONS).unwrap();
            for fresh in [true, false] {
                let store = DbReplayGuardStore::new(db.clone());
                let mut restarted = BotCommandConsumer::new(bot.clone(), 10, vec!["ping".into()]);
                assert_eq!(
                    restarted
                        .try_accept_durable(&store, "instance", 600, &live, &content, 11)
                        .unwrap()
                        .is_some(),
                    fresh
                );
            }
        }
        let first = consumer
            .try_accept_in_memory(&live, &content, 11)
            .expect("first delivery above floor should match");
        assert_eq!(first.command_key, "ping");
        assert_eq!(
            consumer.try_accept_in_memory(&live, &content, 11),
            None,
            "duplicate delivery of the same source_event_id and command_key must be suppressed"
        );
    }
}
