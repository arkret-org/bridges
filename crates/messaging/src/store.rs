//! Channel/message/user mapping store and the DB-backed [`AppletResolver`].
//!
//! Owns the messaging mapping tables (`channel_realm_mappings`,
//! `message_mappings`, `user_mappings`) per applet-integration §10.1 / §16,
//! and answers the arkret server's actor/realm probes from them.

use std::sync::Arc;

use arkret::{AppletId, CommittedEventRef, GhostActorId, RealmId};
use arkret_bridge_runtime::app::{AppletResolver, ResolvedActor, ResolvedRealm};
use arkret_bridge_runtime::db::DatabaseManager;
use arkret_bridge_runtime::{BridgeError, Result, run_blocking};
use arkret_wire::GhostId;
use diesel::prelude::*;
use diesel_migrations::{EmbeddedMigrations, embed_migrations};
use horme::{OptionalExtension, RunQueryDsl};

use crate::ghost::MessageChannel;
pub use crate::models::{ChannelRealmMapping, MessageMapping, UserMapping};
use crate::models::{NewChannelRealmMapping, NewMessageMapping, NewUserMapping, UserMappingRow};
use crate::schema;

/// Embedded migrations for the messaging-owned mapping tables
/// (`channel_realm_mappings`, `message_mappings`, `user_mappings`). The backend
/// dialect is selected at compile time, matching the runtime's active
/// connection feature.
#[cfg(feature = "sqlite")]
const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgres");

pub(crate) fn now_ts() -> i64 {
    arkret_canonical::Timestamp::now().as_second()
}

/// Channel/message/user mapping store persisted through the runtime database.
pub struct MessageStore {
    db: Arc<DatabaseManager>,
}

// Covers authentication and the actual send. Expiry never permits a resend.
pub(crate) const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

pub(crate) enum Claim {
    Send(i64),
    Accepted(String),
    Rejected,
    Authentication,
    Unknown,
    Unmapped,
}

impl MessageStore {
    pub(crate) async fn record_deployment_audit(
        &self,
        key: &str,
        realm: &str,
        failed: &str,
        code: &str,
        retriable: bool,
    ) -> Result<()> {
        use schema::deployment_audit::dsl;
        diesel::insert_into(dsl::deployment_audit)
            .values((
                dsl::audit_key.eq(key),
                dsl::realm_id.eq(realm),
                dsl::failed_ref.eq(failed),
                dsl::error_code.eq(code),
                dsl::retriable.eq(retriable),
                dsl::created_at.eq(now_ts()),
            ))
            .on_conflict_do_nothing()
            .execute(&mut self.db.queries())
            .await?;
        Ok(())
    }

    pub fn new(db: Arc<DatabaseManager>) -> Result<Self> {
        db.run_migrations(MIGRATIONS)?;
        // Fail at startup if the runtime cannot query its outbound delivery table.
        db.block_on(async {
            let mut conn = db.queries();
            schema::outbound_intents::table.limit(0)
                .select(schema::outbound_intents::disposition).load::<String>(&mut conn).await
                .map_err(|error| BridgeError::Database(format!(
                    "cannot access outbound_intents ({error}). Check database permissions and the schema for this deployment"
                )))?;
            Ok::<(), BridgeError>(())
        })?;
        Ok(Self { db })
    }

    pub fn prepared_ghost_provision(&self, provision_key: &str) -> Result<Option<String>> {
        self.db.block_on(async {
            use schema::prepared_ghost_provisions::dsl;

            let mut conn = self.db.queries();
            Ok(dsl::prepared_ghost_provisions
                .filter(dsl::provision_key.eq(provision_key))
                .select(dsl::request_json)
                .first::<String>(&mut conn)
                .await
                .optional()?)
        })
    }

    pub async fn prepared_ghost_provision_async(
        self: Arc<Self>,
        provision_key: String,
    ) -> Result<Option<String>> {
        run_blocking(move || self.prepared_ghost_provision(&provision_key)).await
    }

    /// Persist the exact signed Ghost provisioning request before transport.
    /// A concurrent writer for the same tuple wins; all callers return the
    /// same durable bytes.
    pub fn prepare_ghost_provision(
        &self,
        provision_key: &str,
        request_json: &str,
    ) -> Result<String> {
        self.db.block_on(async {
            use schema::prepared_ghost_provisions::dsl;

            let mut conn = self.db.queries();
            let inserted = diesel::insert_into(dsl::prepared_ghost_provisions)
                .values((
                    dsl::provision_key.eq(provision_key),
                    dsl::request_json.eq(request_json),
                    dsl::created_at.eq(now_ts()),
                ))
                .execute(&mut conn)
                .await;
            match inserted {
                Ok(_) => Ok(request_json.to_owned()),
                Err(horme::Error::Query(diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                    _,
                ))) => dsl::prepared_ghost_provisions
                    .filter(dsl::provision_key.eq(provision_key))
                    .select(dsl::request_json)
                    .first::<String>(&mut conn)
                    .await
                    .map_err(Into::into),
                Err(error) => Err(error.into()),
            }
        })
    }

    pub async fn prepare_ghost_provision_async(
        self: Arc<Self>,
        provision_key: String,
        request_json: String,
    ) -> Result<String> {
        run_blocking(move || self.prepare_ghost_provision(&provision_key, &request_json)).await
    }

    pub fn upsert_channel_realm(
        &self,
        app_channel: &str,
        realm_id: &str,
        alias: Option<&str>,
    ) -> Result<()> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            diesel::insert_into(dsl::channel_realm_mappings)
                .values(NewChannelRealmMapping {
                    app_channel_id: app_channel,
                    arkret_realm_id: realm_id,
                    portal_alias: alias,
                    portal_strand_id: None,
                    created_at: now_ts(),
                })
                .on_conflict(dsl::app_channel_id)
                .do_update()
                .set((
                    dsl::arkret_realm_id.eq(realm_id),
                    dsl::portal_alias.eq(alias),
                    dsl::portal_strand_id.eq(diesel::dsl::case_when(
                        dsl::arkret_realm_id.eq(realm_id),
                        dsl::portal_strand_id,
                    )
                    .otherwise(None::<String>)),
                ))
                .execute(&mut conn)
                .await?;
            Ok(())
        })
    }

    /// The full portal mapping row for an app channel (realm + cached portal
    /// strand, applet-integration §10.1).
    pub fn portal_for_channel(&self, app_channel: &str) -> Result<Option<ChannelRealmMapping>> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            Ok(dsl::channel_realm_mappings
                .filter(dsl::app_channel_id.eq(app_channel))
                .first::<ChannelRealmMapping>(&mut conn)
                .await
                .optional()?)
        })
    }

    /// Persist the resolved portal strand for an app channel (§10.1 step 1 cache).
    pub fn set_channel_portal_strand(
        &self,
        app_channel: &str,
        realm: &str,
        strand_id: &str,
    ) -> Result<()> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            let changed = diesel::update(
                dsl::channel_realm_mappings
                    .filter(dsl::app_channel_id.eq(app_channel))
                    .filter(dsl::arkret_realm_id.eq(realm))
                    .filter(
                        dsl::portal_strand_id
                            .is_null()
                            .or(dsl::portal_strand_id.eq(strand_id)),
                    ),
            )
            .set(dsl::portal_strand_id.eq(Some(strand_id)))
            .execute(&mut conn)
            .await?;
            if changed != 1 {
                return Err(BridgeError::Database(
                    "portal mapping changed during strand resolution".into(),
                ));
            }
            Ok(())
        })
    }

    /// The portal mapping row for a realm (arkret → app direction).
    pub fn channel_for_realm(&self, realm_id: &str) -> Result<Option<ChannelRealmMapping>> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            Ok(dsl::channel_realm_mappings
                .filter(dsl::arkret_realm_id.eq(realm_id))
                .first::<ChannelRealmMapping>(&mut conn)
                .await
                .optional()?)
        })
    }

    // The generation fences delayed completions. Only an explicit retry
    // disposition lets another consumer acquire this event for a new send.
    pub(crate) async fn claim_outbound(
        &self,
        channel: &MessageChannel,
        event: &str,
        realm: &str,
        sender: &str,
    ) -> Result<Claim> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let key = (
            &channel.protocol,
            &channel.instance_id,
            &channel.location_id,
            event,
        );
        let inserted = diesel::insert_into(dsl::outbound_intents)
            .values((
                dsl::protocol.eq(&channel.protocol),
                dsl::instance_id.eq(&channel.instance_id),
                dsl::app_channel_id.eq(&channel.location_id),
                dsl::event_id.eq(event),
                dsl::created_at.eq(now_ts()),
                dsl::disposition.eq("sending"),
                dsl::origin_realm.eq(realm),
                dsl::origin_sender.eq(sender),
            ))
            .on_conflict_do_nothing()
            .execute(&mut conn)
            .await?;
        if inserted == 1 {
            return Ok(Claim::Send(1));
        }
        let (attempt, state, receipt, stored_realm, stored_sender, started) = dsl::outbound_intents
            .find(key)
            .select((
                dsl::attempt,
                dsl::disposition,
                dsl::receipt,
                dsl::origin_realm,
                dsl::origin_sender,
                dsl::created_at,
            ))
            .first::<(i64, String, Option<String>, String, String, i64)>(&mut conn)
            .await?;
        if stored_realm != realm || stored_sender != sender {
            return Err(BridgeError::Database("outbound identity conflict".into()));
        }
        match state.as_str() {
            "retry" => {
                let next = attempt
                    .checked_add(1)
                    .ok_or_else(|| BridgeError::Database("outbound generation exhausted".into()))?;
                let changed = diesel::update(
                    dsl::outbound_intents
                        .find(key)
                        .filter(dsl::attempt.eq(attempt))
                        .filter(dsl::disposition.eq("retry")),
                )
                .set((
                    dsl::attempt.eq(next),
                    dsl::disposition.eq("sending"),
                    dsl::created_at.eq(now_ts()),
                ))
                .execute(&mut conn)
                .await?;
                if changed == 1 {
                    Ok(Claim::Send(next))
                } else {
                    Err(BridgeError::Database("concurrent outbound retry".into()))
                }
            }
            "accepted" => receipt
                .map(Claim::Accepted)
                .ok_or_else(|| BridgeError::Database("missing accepted receipt".into())),
            "unmapped" => Ok(Claim::Unmapped),
            "rejected" => Ok(Claim::Rejected),
            "authentication" => Ok(Claim::Authentication),
            "sending" => {
                // A parallel consumer must not acknowledge an active attempt.
                // After a crash fence this generation and quarantine it.
                if now_ts().saturating_sub(started) <= SEND_TIMEOUT.as_secs() as i64 + 30 {
                    return Err(BridgeError::Database(
                        "outbound attempt still running".into(),
                    ));
                }
                drop(conn);
                self.complete_outbound(channel, event, attempt, "unknown", None)
                    .await?;
                Ok(Claim::Unknown)
            }
            "unknown" => Ok(Claim::Unknown),
            _ => Err(BridgeError::Database("unknown outbound disposition".into())),
        }
    }

    pub(crate) async fn complete_outbound(
        &self,
        channel: &MessageChannel,
        event: &str,
        attempt: i64,
        state: &str,
        receipt: Option<&str>,
    ) -> Result<()> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let changed = diesel::update(
            dsl::outbound_intents
                .find((
                    &channel.protocol,
                    &channel.instance_id,
                    &channel.location_id,
                    event,
                ))
                .filter(dsl::attempt.eq(attempt))
                .filter(dsl::disposition.eq("sending")),
        )
        .set((dsl::disposition.eq(state), dsl::receipt.eq(receipt)))
        .execute(&mut conn)
        .await?;
        if changed != 1 {
            return Err(BridgeError::Database("stale outbound completion".into()));
        }
        Ok(())
    }

    /// Offline only. A receipt is persisted before mapping so repeating this
    /// operation after a crash repairs the mapping without sending again.
    pub(crate) async fn reconcile(
        self: Arc<Self>,
        channel: MessageChannel,
        event: &str,
        attempt: i64,
        receipt: Option<&str>,
    ) -> Result<()> {
        use schema::outbound_intents::dsl;
        let mut conn = self.db.queries();
        let key = (
            &channel.protocol,
            &channel.instance_id,
            &channel.location_id,
            event,
        );
        let (realm, sender, state, prior) = dsl::outbound_intents
            .find(key)
            .filter(dsl::attempt.eq(attempt))
            .select((
                dsl::origin_realm,
                dsl::origin_sender,
                dsl::disposition,
                dsl::receipt,
            ))
            .first::<(String, String, String, Option<String>)>(&mut conn)
            .await?;
        if state == "unmapped" && receipt.is_none() {
            return Err(BridgeError::Config(
                "acknowledged send requires a receipt".into(),
            ));
        }

        if matches!(state.as_str(), "unknown" | "unmapped") {
            let changed = diesel::update(
                dsl::outbound_intents
                    .find(key)
                    .filter(dsl::attempt.eq(attempt))
                    .filter(dsl::disposition.eq(&state)),
            )
            .set((
                dsl::disposition.eq(if receipt.is_some() {
                    "accepted"
                } else {
                    "rejected"
                }),
                dsl::receipt.eq(receipt),
            ))
            .execute(&mut conn)
            .await?;
            if changed != 1 {
                return Err(BridgeError::Database("concurrent reconciliation".into()));
            }
        } else if state != "accepted" || receipt.is_none() || prior.as_deref() != receipt {
            return Err(BridgeError::Config(
                "intent is not reconcilable with this decision".into(),
            ));
        }
        drop(conn);
        if let Some(id) = receipt {
            self.record_message_async(channel, id.to_owned(), sender, event.to_owned(), realm)
                .await?;
        }
        Ok(())
    }

    pub fn record_message(
        &self,
        app_channel: &MessageChannel,
        app_message_id: &str,
        normalized_sender: &str,
        arkret_event_id: &str,
        realm_id: &str,
    ) -> Result<()> {
        self.db.block_on(async {
            use schema::message_mappings::dsl;

            if app_channel.location_id.is_empty() {
                return Err(BridgeError::App("app_channel must not be empty".into()));
            }
            if app_message_id.is_empty() {
                return Err(BridgeError::App("app_message_id must not be empty".into()));
            }
            if normalized_sender.is_empty() {
                return Err(BridgeError::App(
                    "normalized_sender must not be empty".into(),
                ));
            }

            let mut conn = self.db.queries();
            let inserted = diesel::insert_into(dsl::message_mappings)
                .values(NewMessageMapping {
                    protocol: &app_channel.protocol,
                    instance_id: &app_channel.instance_id,
                    app_channel_id: &app_channel.location_id,
                    app_message_id,
                    normalized_sender,
                    arkret_event_id,
                    arkret_realm_id: realm_id,
                    created_at: now_ts(),
                })
                .on_conflict_do_nothing()
                .execute(&mut conn)
                .await?;
            if inserted == 0 {
                let same = dsl::message_mappings
                    .filter(dsl::protocol.eq(&app_channel.protocol))
                    .filter(dsl::instance_id.eq(&app_channel.instance_id))
                    .filter(dsl::app_channel_id.eq(&app_channel.location_id))
                    .filter(dsl::app_message_id.eq(app_message_id))
                    .filter(dsl::normalized_sender.eq(normalized_sender))
                    .filter(dsl::arkret_event_id.eq(arkret_event_id))
                    .filter(dsl::arkret_realm_id.eq(realm_id))
                    .select(dsl::id)
                    .first::<i64>(&mut conn)
                    .await
                    .optional()?;
                if same.is_none() {
                    return Err(BridgeError::App(
                        "conflicting external message mapping".into(),
                    ));
                }
            }
            Ok(())
        })
    }

    /// Dedup lookup keyed by the §16 minimum key set: protocol, instance, channel, external event
    /// id, and normalized sender.
    pub fn event_for_channel_message(
        &self,
        app_channel: &MessageChannel,
        app_message_id: &str,
        normalized_sender: &str,
    ) -> Result<Option<String>> {
        self.db.block_on(async {
            use schema::message_mappings::dsl;

            let mut conn = self.db.queries();
            Ok(dsl::message_mappings
                .filter(dsl::protocol.eq(&app_channel.protocol))
                .filter(dsl::instance_id.eq(&app_channel.instance_id))
                .filter(dsl::app_channel_id.eq(&app_channel.location_id))
                .filter(dsl::app_message_id.eq(app_message_id))
                .filter(dsl::normalized_sender.eq(normalized_sender))
                .select(dsl::arkret_event_id)
                .first::<String>(&mut conn)
                .await
                .optional()?)
        })
    }

    /// Some platforms omit the channel on changes to a globally identified
    /// message. Never choose between multiple mappings, even across Realms.
    pub(crate) async fn channel_for_app_message(
        self: Arc<Self>,
        protocol: String,
        instance: String,
        target: String,
    ) -> Result<Option<String>> {
        run_blocking(move || {
            self.db
                .block_on(self.unique_target_channel(&protocol, &instance, &target))
        })
        .await
    }

    async fn unique_target_channel(
        &self,
        protocol: &str,
        instance: &str,
        target: &str,
    ) -> Result<Option<String>> {
        use schema::message_mappings::dsl;
        let mut conn = self.db.queries();
        let mut channels = dsl::message_mappings
            .filter(dsl::protocol.eq(protocol))
            .filter(dsl::instance_id.eq(instance))
            .filter(dsl::app_message_id.eq(target))
            .limit(2)
            .select(dsl::app_channel_id)
            .load::<String>(&mut conn)
            .await?;
        Ok(if channels.len() == 1 {
            channels.pop()
        } else {
            None
        })
    }

    /// Changes identify the acting user, who need not be the original sender.
    pub fn event_for_channel_message_target(
        &self,
        app_channel: &MessageChannel,
        realm_id: &str,
        app_message_id: &str,
    ) -> Result<Option<String>> {
        self.db.block_on(async {
            use schema::message_mappings::dsl;

            let mut conn = self.db.queries();
            let mut targets = dsl::message_mappings
                .filter(dsl::protocol.eq(&app_channel.protocol))
                .filter(dsl::instance_id.eq(&app_channel.instance_id))
                .filter(dsl::app_channel_id.eq(&app_channel.location_id))
                .filter(dsl::app_message_id.eq(app_message_id))
                .filter(dsl::arkret_realm_id.eq(realm_id))
                .limit(2)
                .select(dsl::arkret_event_id)
                .load::<String>(&mut conn)
                .await?;
            // The acting user may differ from the sender. Never guess
            // when the platform reused an ID for different senders.
            Ok(if targets.len() == 1 {
                targets.pop()
            } else {
                None
            })
        })
    }

    pub fn app_message_for_event(
        &self,
        channel: &MessageChannel,
        realm_id: &str,
        arkret_event_id: &str,
    ) -> Result<Option<MessageMapping>> {
        self.db.block_on(async {
            use schema::message_mappings::dsl;

            let mut conn = self.db.queries();
            Ok(dsl::message_mappings
                .filter(dsl::protocol.eq(&channel.protocol))
                .filter(dsl::instance_id.eq(&channel.instance_id))
                .filter(dsl::app_channel_id.eq(&channel.location_id))
                .filter(dsl::arkret_realm_id.eq(realm_id))
                .filter(dsl::arkret_event_id.eq(arkret_event_id))
                .first::<MessageMapping>(&mut conn)
                .await
                .optional()?)
        })
    }

    // The argument list mirrors the user_mappings row shape one-to-one; a
    // parameters struct would only restate the same fields.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_user(
        &self,
        applet_id: &AppletId,
        realm_id: &RealmId,
        protocol: &str,
        tenant: &str,
        external_user_id: &str,
        actor_id: &GhostActorId,
        creation_ref: &CommittedEventRef,
        display: Option<&str>,
    ) -> Result<()> {
        self.db.block_on(async {
            use schema::user_mappings::dsl;

            let ghost = actor_id.realm_ghost_id();
            if ghost.realm_id != *realm_id
                || ghost.ghost_id != GhostId::from_event_id(&creation_ref.event_id)
                || creation_ref.stream_ref
                    != (arkret::StreamRef::RealmControl {
                        realm_id: realm_id.clone(),
                    })
            {
                return Err(BridgeError::Database(
                    "Ghost mapping requires its exact Realm identity and creation".to_owned(),
                ));
            }
            let actor_key = arkret::canonical::canonical_json_string(actor_id)?;
            let mut conn = self.db.queries();
            let creation = serde_json::to_string(creation_ref)?;
            let inserted = diesel::insert_into(dsl::user_mappings)
                .values(NewUserMapping {
                    applet_id: applet_id.as_str(),
                    realm_id: realm_id.as_str(),
                    protocol,
                    tenant,
                    external_user_id,
                    arkret_actor_id: &actor_key,
                    creation_ref: &creation,
                    display_name: display,
                    created_at: now_ts(),
                })
                .on_conflict((
                    dsl::applet_id,
                    dsl::realm_id,
                    dsl::protocol,
                    dsl::tenant,
                    dsl::external_user_id,
                ))
                .do_update()
                .set(dsl::display_name.eq(display));
            let changed = diesel::query_dsl::methods::FilterDsl::filter(
                inserted,
                dsl::arkret_actor_id
                    .eq(&actor_key)
                    .and(dsl::creation_ref.eq(&creation)),
            )
            .execute(&mut conn)
            .await?;
            if changed != 1 {
                return Err(BridgeError::Database(
                    "Ghost mapping cannot replace its bound Realm identity or original creation"
                        .into(),
                ));
            }
            Ok(())
        })
    }

    pub fn ghost_actor_for_app_user(
        &self,
        applet_id: &AppletId,
        realm_id: &RealmId,
        protocol: &str,
        tenant: &str,
        external_user_id: &str,
    ) -> Result<Option<UserMapping>> {
        self.db.block_on(async {
            use schema::user_mappings::dsl;

            let mut conn = self.db.queries();
            let row = dsl::user_mappings
                .filter(dsl::applet_id.eq(applet_id.as_str()))
                .filter(dsl::realm_id.eq(realm_id.as_str()))
                .filter(dsl::protocol.eq(protocol))
                .filter(dsl::tenant.eq(tenant))
                .filter(dsl::external_user_id.eq(external_user_id))
                .first::<UserMappingRow>(&mut conn)
                .await
                .optional()?;
            row.map(typed_user_mapping).transpose()
        })
    }

    /// Reverse lookup for ghost resolution: find the user row by stable Arkret ghost identity.
    pub fn user_by_actor(&self, actor_id: &GhostActorId) -> Result<Option<UserMapping>> {
        let actor_key = arkret::canonical::canonical_json_string(actor_id)?;
        self.user_by_actor_json(&actor_key)
    }

    /// Reverse lookup by serialized actor JSON.
    pub fn user_by_actor_json(&self, actor_json: &str) -> Result<Option<UserMapping>> {
        self.db.block_on(async {
            use schema::user_mappings::dsl;

            let mut conn = self.db.queries();
            let row = dsl::user_mappings
                .filter(dsl::arkret_actor_id.eq(actor_json))
                .first::<UserMappingRow>(&mut conn)
                .await
                .optional()?;
            row.map(typed_user_mapping).transpose()
        })
    }

    /// Reverse lookup for portal resolution: find the channel mapping by arkret
    /// realm id or by portal alias.
    pub fn channel_by_realm_or_alias(&self, key: &str) -> Result<Option<ChannelRealmMapping>> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            let mut matches = dsl::channel_realm_mappings
                .filter(dsl::arkret_realm_id.eq(key).or(dsl::portal_alias.eq(key)))
                .limit(2)
                .load::<ChannelRealmMapping>(&mut conn)
                .await?;
            // A Realm may host multiple portals. Never pick an arbitrary mapping.
            Ok(if matches.len() == 1 {
                matches.pop()
            } else {
                None
            })
        })
    }
}

impl MessageStore {
    pub async fn portal_for_channel_async(
        self: Arc<Self>,
        app_channel: String,
    ) -> Result<Option<ChannelRealmMapping>> {
        run_blocking(move || self.portal_for_channel(&app_channel)).await
    }

    pub async fn set_channel_portal_strand_async(
        self: Arc<Self>,
        app_channel: String,
        realm: String,
        strand_id: String,
    ) -> Result<()> {
        run_blocking(move || self.set_channel_portal_strand(&app_channel, &realm, &strand_id)).await
    }

    pub async fn channel_for_realm_async(
        self: Arc<Self>,
        realm_id: String,
    ) -> Result<Option<ChannelRealmMapping>> {
        run_blocking(move || self.channel_for_realm(&realm_id)).await
    }

    pub async fn record_message_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        app_message_id: String,
        normalized_sender: String,
        arkret_event_id: String,
        realm_id: String,
    ) -> Result<()> {
        run_blocking(move || {
            self.record_message(
                &app_channel,
                &app_message_id,
                &normalized_sender,
                &arkret_event_id,
                &realm_id,
            )
        })
        .await
    }

    pub async fn event_for_channel_message_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        app_message_id: String,
        normalized_sender: String,
    ) -> Result<Option<String>> {
        run_blocking(move || {
            self.event_for_channel_message(&app_channel, &app_message_id, &normalized_sender)
        })
        .await
    }

    pub async fn event_for_channel_message_target_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        realm_id: String,
        app_message_id: String,
    ) -> Result<Option<String>> {
        run_blocking(move || {
            self.event_for_channel_message_target(&app_channel, &realm_id, &app_message_id)
        })
        .await
    }

    pub async fn app_message_for_event_async(
        self: Arc<Self>,
        channel: MessageChannel,
        realm_id: String,
        arkret_event_id: String,
    ) -> Result<Option<MessageMapping>> {
        run_blocking(move || self.app_message_for_event(&channel, &realm_id, &arkret_event_id))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_user_async(
        self: Arc<Self>,
        applet_id: AppletId,
        realm_id: RealmId,
        protocol: String,
        tenant: String,
        external_user_id: String,
        actor_id: GhostActorId,
        creation_ref: CommittedEventRef,
        display: Option<String>,
    ) -> Result<()> {
        run_blocking(move || {
            self.upsert_user(
                &applet_id,
                &realm_id,
                &protocol,
                &tenant,
                &external_user_id,
                &actor_id,
                &creation_ref,
                display.as_deref(),
            )
        })
        .await
    }

    pub async fn ghost_actor_for_app_user_async(
        self: Arc<Self>,
        applet_id: AppletId,
        realm_id: RealmId,
        protocol: String,
        tenant: String,
        external_user_id: String,
    ) -> Result<Option<UserMapping>> {
        run_blocking(move || {
            self.ghost_actor_for_app_user(
                &applet_id,
                &realm_id,
                &protocol,
                &tenant,
                &external_user_id,
            )
        })
        .await
    }

    pub async fn user_by_actor_async(
        self: Arc<Self>,
        actor_id: GhostActorId,
    ) -> Result<Option<UserMapping>> {
        run_blocking(move || self.user_by_actor(&actor_id)).await
    }

    pub async fn user_by_actor_json_async(
        self: Arc<Self>,
        actor_json: String,
    ) -> Result<Option<UserMapping>> {
        run_blocking(move || self.user_by_actor_json(&actor_json)).await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::sync::Arc;

    use arkret_bridge_runtime::DatabaseConfig;

    use super::*;

    fn sqlite_store(name: &str) -> Result<MessageStore> {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "arkret-bridge-messaging-{name}-{}-{}.sqlite",
            std::process::id(),
            arkret_canonical::Timestamp::now().as_nanosecond()
        ));
        let db = DatabaseManager::connect(&DatabaseConfig {
            url: format!("sqlite://{}", path.display()),
            pool_size: 1,
        })?;
        MessageStore::new(Arc::new(db))
    }

    #[test]
    fn confirmed_retry_and_receipt_survive_reopen() {
        let store = sqlite_store("delivery").unwrap();
        let channel = MessageChannel::new("teams".into(), "tenant".into(), "channel").unwrap();
        store.db.block_on(async {
            let claim = || store.claim_outbound(&channel, "event", "realm", "sender");
            assert!(matches!(claim().await.unwrap(), Claim::Send(1)));
            store
                .complete_outbound(&channel, "event", 1, "retry", None)
                .await
                .unwrap();
            assert!(matches!(claim().await.unwrap(), Claim::Send(2)));
            store
                .complete_outbound(&channel, "event", 2, "accepted", Some("receipt"))
                .await
                .unwrap();
        });
        let restored = MessageStore::new(store.db.clone()).unwrap();
        assert!(
            matches!(restored.db.block_on(restored.claim_outbound(&channel,"event","realm","sender")).unwrap(),Claim::Accepted(id) if id=="receipt")
        );
    }

    #[test]
    fn app_message_for_event_preserves_channel_and_message_id() {
        let store = sqlite_store("message-target").unwrap();
        let channel = MessageChannel::new("discord".into(), "workspace".into(), "123456").unwrap();
        let other = MessageChannel::new("discord".into(), "other".into(), "123456").unwrap();
        let event = "ak:event:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY";
        let realm = "ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO";
        for _ in 0..2 {
            store
                .record_message(&channel, "9876", "sender-1", event, realm)
                .unwrap();
        }
        let mapping = store
            .app_message_for_event(&channel, realm, event)
            .unwrap()
            .unwrap();
        assert_eq!(mapping.app_channel_id, "123456");
        assert_eq!(mapping.app_message_id, "9876");
        let target_channel = store
            .db
            .block_on(store.unique_target_channel("discord", "workspace", "9876"))
            .unwrap();
        assert_eq!(target_channel.as_deref(), Some("123456"));
        assert!(
            store
                .app_message_for_event(&other, realm, event)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .event_for_channel_message(&channel, "9876", "sender-1")
                .unwrap()
                .as_deref(),
            Some(event)
        );
    }

    #[test]
    fn portal_lookup_preserves_unique_realm_and_rejects_ambiguous_alias() {
        let store = sqlite_store("portal-lookup-ambiguity").unwrap();
        let (_, realm, ..) = identity(9);
        store
            .upsert_channel_realm("a", realm.as_str(), Some("first"))
            .unwrap();
        assert_eq!(
            store
                .channel_by_realm_or_alias(realm.as_str())
                .unwrap()
                .unwrap()
                .app_channel_id,
            "a"
        );
        assert!(
            store
                .upsert_channel_realm("b", realm.as_str(), Some("second"))
                .is_err()
        );
        let (_, other_realm, ..) = identity(10);
        store
            .upsert_channel_realm("b", other_realm.as_str(), Some("second"))
            .unwrap();
        assert_eq!(
            store
                .channel_by_realm_or_alias("second")
                .unwrap()
                .unwrap()
                .app_channel_id,
            "b"
        );
        store
            .upsert_channel_realm("b", other_realm.as_str(), Some("first"))
            .unwrap();
        assert!(store.channel_by_realm_or_alias("first").unwrap().is_none());
    }

    #[test]
    fn ghost_provision_preparation_preserves_first_signed_bytes() {
        let store = sqlite_store("ghost-provision").unwrap();
        assert_eq!(store.prepared_ghost_provision("tuple-1").unwrap(), None);
        assert_eq!(
            store
                .prepare_ghost_provision("tuple-1", "{\"event\":\"first\"}")
                .unwrap(),
            "{\"event\":\"first\"}"
        );
        assert_eq!(
            store
                .prepare_ghost_provision("tuple-1", "{\"event\":\"different\"}")
                .unwrap(),
            "{\"event\":\"first\"}"
        );
        assert_eq!(
            store
                .prepared_ghost_provision("tuple-1")
                .unwrap()
                .as_deref(),
            Some("{\"event\":\"first\"}")
        );
    }

    fn identity(seed: u8) -> (AppletId, RealmId, GhostActorId, CommittedEventRef) {
        let applet = AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001").unwrap();
        let realm = RealmId::from_event_id(&arkret::EventId::from_digest(
            arkret::DigestSuite::Sha256,
            [seed; 32],
        ));
        let creation = CommittedEventRef {
            event_id: arkret::EventId::from_digest(
                arkret::DigestSuite::Sha256,
                [seed.wrapping_add(10); 32],
            ),
            commit_id: arkret::StreamCommitId::from_digest([4; 32]),
            stream_ref: arkret::StreamRef::RealmControl {
                realm_id: realm.clone(),
            },
            stream_position: 0,
        };
        use arkret_wire::RealmGhostId;
        let actor = GhostActorId::new(RealmGhostId::from_creation(
            realm.clone(),
            &creation.event_id,
        ));
        (applet, realm, actor, creation)
    }

    #[test]
    fn ghost_mapping_is_realm_scoped_and_immutable() {
        let store = Arc::new(sqlite_store("ghost-realm-isolation").unwrap());
        for seed in [1, 2] {
            let (applet, realm, actor, creation) = identity(seed);
            store
                .upsert_user(
                    &applet,
                    &realm,
                    "p",
                    "t",
                    "same-user",
                    &actor,
                    &creation,
                    None,
                )
                .unwrap();
            store
                .upsert_user(
                    &applet,
                    &realm,
                    "p",
                    "t",
                    "same-user",
                    &actor,
                    &creation,
                    Some("new name"),
                )
                .unwrap();
            let mut changed = creation.clone();
            changed.stream_position += 1;
            assert!(
                store
                    .upsert_user(
                        &applet,
                        &realm,
                        "p",
                        "t",
                        "same-user",
                        &actor,
                        &changed,
                        None
                    )
                    .is_err()
            );
            let other = AppletId::new("ak:applet:01904100-0000-7000-8000-000000000002").unwrap();
            assert!(
                store
                    .ghost_actor_for_app_user(&other, &realm, "p", "t", "same-user")
                    .unwrap()
                    .is_none()
            );
            assert!(
                store
                    .upsert_user(
                        &other,
                        &realm,
                        "p",
                        "t",
                        "same-user",
                        &actor,
                        &creation,
                        None
                    )
                    .is_err()
            );
            let (_other_app, other_realm, _other_actor, other_creation) = identity(seed + 10);
            assert!(
                store
                    .upsert_user(
                        &applet,
                        &other_realm,
                        "p",
                        "t",
                        "same-user",
                        &actor,
                        &other_creation,
                        None
                    )
                    .is_err()
            );
            let reopened = Arc::new(MessageStore::new(store.db.clone()).unwrap());
            let mapping = reopened
                .ghost_actor_for_app_user(&applet, &realm, "p", "t", "same-user")
                .unwrap()
                .unwrap();
            assert_eq!(mapping.arkret_actor_id, actor);
            assert_eq!(mapping.creation_ref, creation);
            assert_eq!(
                reopened
                    .user_by_actor(&actor)
                    .unwrap()
                    .unwrap()
                    .arkret_actor_id,
                actor
            );
            let resolver = MessageResolver { store: reopened };
            let actor_json = arkret::canonical::canonical_json_string(&actor).unwrap();
            assert!(resolver.resolve_actor(&actor_json).is_none());
        }
    }

    #[test]
    fn persisted_creation_cannot_change_realms() {
        let store = sqlite_store("ghost-invalid-creation").unwrap();
        let (applet, realm, actor, creation) = identity(1);
        store
            .upsert_user(&applet, &realm, "p", "t", "user", &actor, &creation, None)
            .unwrap();
        store.db.block_on(async {
            let mut conn = store.db.queries();
            diesel::update(schema::user_mappings::table)
                .set(
                    schema::user_mappings::creation_ref
                        .eq(serde_json::to_string(&identity(2).3).unwrap()),
                )
                .execute(&mut conn)
                .await
                .unwrap();
            drop(conn);
        });
        assert!(
            store
                .ghost_actor_for_app_user(&applet, &realm, "p", "t", "user")
                .is_err()
        );
    }
}

/// DB-backed [`AppletResolver`] answering the arkret server's actor/realm probes
/// from the messaging mapping tables.
pub(crate) struct MessageResolver {
    pub(crate) store: Arc<MessageStore>,
}

impl AppletResolver for MessageResolver {
    fn resolve_actor(&self, _actor_id: &str) -> Option<ResolvedActor> {
        // Keyless Ghosts use `GhostActorId` (`ak.realm.ghost.create`); runtime
        // `resolve_actor` probes only carry `ActorId` and fall back in `web.rs`.
        None
    }

    fn resolve_realm(&self, realm_id_or_alias: &str) -> Option<ResolvedRealm> {
        let row = self
            .store
            .channel_by_realm_or_alias(realm_id_or_alias)
            .ok()
            .flatten()?;
        Some(ResolvedRealm {
            realm_id: row.arkret_realm_id,
            title: row.portal_alias,
            external_ref: Some(arkret::ExternalRef {
                protocol: "messaging".to_owned(),
                external_id: row.app_channel_id,
                instance_id: None,
                display_name: None,
                url: None,
            }),
        })
    }
}

fn typed_user_mapping(row: UserMappingRow) -> Result<UserMapping> {
    row.try_into()
}
