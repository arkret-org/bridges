//! Channel/message/user mapping store and the DB-backed [`AppletResolver`].
//!
//! Owns the messaging mapping tables (`channel_realm_mappings`,
//! `message_mappings`, `user_mappings`) per applet-integration §10.1 / §16,
//! and answers the arkret server's actor/realm probes from them.

use std::sync::Arc;

use arkret::{CommittedEventRef, GhostActorId, RealmId};
use arkret_bridge_runtime::app::{AppletResolver, ResolvedActor, ResolvedRealm};
use arkret_bridge_runtime::db::DatabaseManager;
use arkret_bridge_runtime::{BridgeError, Result};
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
    protocol: String,
    instance_id: String,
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

    pub fn new(db: Arc<DatabaseManager>, protocol: String, instance_id: String) -> Result<Self> {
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
        Ok(Self {
            db,
            protocol,
            instance_id,
        })
    }

    #[cfg(test)]
    fn prepared_ghost_provision(&self, provision_key: &str) -> Result<Option<String>> {
        self.db
            .block_on(self.prepared_ghost_provision_query(provision_key))
    }

    async fn prepared_ghost_provision_query(&self, provision_key: &str) -> Result<Option<String>> {
        use schema::prepared_ghost_provisions::dsl;

        let mut conn = self.db.queries();
        Ok(dsl::prepared_ghost_provisions
            .filter(dsl::provision_key.eq(provision_key))
            .select(dsl::request_json)
            .first::<String>(&mut conn)
            .await
            .optional()?)
    }

    pub async fn prepared_ghost_provision_async(
        self: Arc<Self>,
        provision_key: String,
    ) -> Result<Option<String>> {
        self.prepared_ghost_provision_query(&provision_key).await
    }

    /// Persist the exact signed Ghost provisioning request before transport.
    /// A concurrent writer for the same tuple wins; all callers return the
    /// same durable bytes.
    #[cfg(test)]
    fn prepare_ghost_provision(&self, provision_key: &str, request_json: &str) -> Result<String> {
        self.db
            .block_on(self.prepare_ghost_provision_query(provision_key, request_json))
    }

    async fn prepare_ghost_provision_query(
        &self,
        provision_key: &str,
        request_json: &str,
    ) -> Result<String> {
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
    }

    pub async fn prepare_ghost_provision_async(
        self: Arc<Self>,
        provision_key: String,
        request_json: String,
    ) -> Result<String> {
        self.prepare_ghost_provision_query(&provision_key, &request_json)
            .await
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
                    protocol: &self.protocol,
                    instance_id: &self.instance_id,
                    app_channel_id: app_channel,
                    arkret_realm_id: realm_id,
                    portal_alias: alias,
                    portal_strand_id: None,
                    created_at: now_ts(),
                })
                .on_conflict((dsl::protocol, dsl::instance_id, dsl::app_channel_id))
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
        self.db.block_on(self.portal_for_channel_query(app_channel))
    }

    async fn portal_for_channel_query(
        &self,
        app_channel: &str,
    ) -> Result<Option<ChannelRealmMapping>> {
        use schema::channel_realm_mappings::dsl;

        let mut conn = self.db.queries();
        Ok(dsl::channel_realm_mappings
            .filter(dsl::protocol.eq(&self.protocol))
            .filter(dsl::instance_id.eq(&self.instance_id))
            .filter(dsl::app_channel_id.eq(app_channel))
            .first::<ChannelRealmMapping>(&mut conn)
            .await
            .optional()?)
    }

    /// Persist the resolved portal strand for an app channel (§10.1 step 1 cache).
    #[cfg(test)]
    fn set_channel_portal_strand(
        &self,
        app_channel: &str,
        realm: &str,
        strand_id: &str,
    ) -> Result<()> {
        self.db
            .block_on(self.set_channel_portal_strand_query(app_channel, realm, strand_id))
    }

    async fn set_channel_portal_strand_query(
        &self,
        app_channel: &str,
        realm: &str,
        strand_id: &str,
    ) -> Result<()> {
        use schema::channel_realm_mappings::dsl;

        let mut conn = self.db.queries();
        let changed = diesel::update(
            dsl::channel_realm_mappings
                .filter(dsl::protocol.eq(&self.protocol))
                .filter(dsl::instance_id.eq(&self.instance_id))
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
    }

    pub fn channels_for_realm(&self, realm_id: &str) -> Result<Vec<ChannelRealmMapping>> {
        self.db.block_on(self.channels_for_realm_query(realm_id))
    }

    async fn channels_for_realm_query(&self, realm_id: &str) -> Result<Vec<ChannelRealmMapping>> {
        use schema::channel_realm_mappings::dsl;

        let mut conn = self.db.queries();
        Ok(dsl::channel_realm_mappings
            .filter(dsl::protocol.eq(&self.protocol))
            .filter(dsl::instance_id.eq(&self.instance_id))
            .filter(dsl::arkret_realm_id.eq(realm_id))
            .load::<ChannelRealmMapping>(&mut conn)
            .await?)
    }

    #[cfg(test)]
    fn record_message(
        &self,
        app_channel: &MessageChannel,
        receipt: &crate::AppMessageRef,
        normalized_sender: &str,
        arkret_event_id: &str,
        realm_id: &str,
        reply_to_id: Option<&str>,
    ) -> Result<()> {
        self.db.block_on(self.record_message_query(
            app_channel,
            receipt,
            normalized_sender,
            arkret_event_id,
            realm_id,
            reply_to_id,
        ))
    }

    async fn record_message_query(
        &self,
        app_channel: &MessageChannel,
        receipt: &crate::AppMessageRef,
        normalized_sender: &str,
        arkret_event_id: &str,
        realm_id: &str,
        reply_to_id: Option<&str>,
    ) -> Result<()> {
        use schema::message_mappings::dsl;

        if app_channel.external_location_id.is_empty() {
            return Err(BridgeError::App("app_channel must not be empty".into()));
        }
        if !receipt.valid() {
            return Err(BridgeError::App("app_message_id must not be empty".into()));
        }
        if normalized_sender.is_empty() {
            return Err(BridgeError::App(
                "normalized_sender must not be empty".into(),
            ));
        }

        let mut conn = self.db.queries();
        // Every member is a reply target. Publish the entire mapping atomically.
        let result = conn
            .transaction(async |conn| {
                for (index, app_message_id) in receipt.ids().iter().enumerate() {
                    let part_index = index as i32;
                    let media_caption = matches!(receipt, crate::AppMessageRef::Media(_));
                    let inserted = diesel::insert_into(dsl::message_mappings)
                        .values(NewMessageMapping {
                            protocol: &app_channel.protocol,
                            instance_id: &app_channel.external_instance_id,
                            app_channel_id: &app_channel.external_location_id,
                            app_message_id,
                            part_index,
                            media_caption,
                            reply_to_id,
                            normalized_sender,
                            arkret_event_id,
                            arkret_realm_id: realm_id,
                            created_at: now_ts(),
                        })
                        .on_conflict_do_nothing()
                        .execute(conn)
                        .await?;
                    if inserted == 0 {
                        let same = dsl::message_mappings
                            .filter(dsl::protocol.eq(&app_channel.protocol))
                            .filter(dsl::instance_id.eq(&app_channel.external_instance_id))
                            .filter(dsl::app_channel_id.eq(&app_channel.external_location_id))
                            .filter(dsl::part_index.eq(part_index))
                            .filter(dsl::media_caption.eq(media_caption))
                            .filter(dsl::app_message_id.eq(app_message_id))
                            .filter(dsl::normalized_sender.eq(normalized_sender))
                            .filter(dsl::arkret_event_id.eq(arkret_event_id))
                            .filter(dsl::arkret_realm_id.eq(realm_id))
                            .select(dsl::id)
                            .first::<i64>(conn)
                            .await
                            .optional()?;
                        if same.is_none() {
                            return Err(horme::Error::Query(
                                diesel::result::Error::RollbackTransaction,
                            ));
                        }
                    }
                }
                Ok(())
            })
            .await;
        if matches!(
            &result,
            Err(horme::Error::Query(
                diesel::result::Error::RollbackTransaction
            ))
        ) {
            return Err(BridgeError::App(
                "conflicting external message mapping".into(),
            ));
        }
        result?;
        Ok(())
    }

    /// Dedup lookup keyed by the §16 minimum key set: protocol, instance, channel, external event
    /// id, and normalized sender.
    #[cfg(test)]
    fn event_for_channel_message(
        &self,
        app_channel: &MessageChannel,
        app_message_id: &str,
        normalized_sender: &str,
    ) -> Result<Option<String>> {
        self.db.block_on(self.event_for_channel_message_query(
            app_channel,
            app_message_id,
            normalized_sender,
        ))
    }

    async fn event_for_channel_message_query(
        &self,
        app_channel: &MessageChannel,
        app_message_id: &str,
        normalized_sender: &str,
    ) -> Result<Option<String>> {
        use schema::message_mappings::dsl;

        let mut conn = self.db.queries();
        Ok(dsl::message_mappings
            .filter(dsl::protocol.eq(&app_channel.protocol))
            .filter(dsl::instance_id.eq(&app_channel.external_instance_id))
            .filter(dsl::app_channel_id.eq(&app_channel.external_location_id))
            .filter(dsl::app_message_id.eq(app_message_id))
            .filter(dsl::normalized_sender.eq(normalized_sender))
            .select(dsl::arkret_event_id)
            .first::<String>(&mut conn)
            .await
            .optional()?)
    }

    /// Some platforms omit the channel on changes to a globally identified
    /// message. Never choose between multiple mappings, even across Realms.
    pub(crate) async fn channel_for_app_message(
        self: Arc<Self>,
        protocol: String,
        instance: String,
        target: String,
    ) -> Result<Option<String>> {
        self.unique_target_channel(&protocol, &instance, &target)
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
    #[cfg(test)]
    fn event_for_channel_message_target(
        &self,
        app_channel: &MessageChannel,
        realm_id: &str,
        app_message_id: &str,
    ) -> Result<Option<String>> {
        self.db
            .block_on(self.event_for_channel_message_target_query(
                app_channel,
                realm_id,
                app_message_id,
            ))
    }

    async fn event_for_channel_message_target_query(
        &self,
        app_channel: &MessageChannel,
        realm_id: &str,
        app_message_id: &str,
    ) -> Result<Option<String>> {
        use schema::message_mappings::dsl;

        let mut conn = self.db.queries();
        let mut targets = dsl::message_mappings
            .filter(dsl::protocol.eq(&app_channel.protocol))
            .filter(dsl::instance_id.eq(&app_channel.external_instance_id))
            .filter(dsl::app_channel_id.eq(&app_channel.external_location_id))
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
    }

    /// A mutation carries a target Event, not a new Strand. Resolve the
    /// original mapping within the currently configured portal set.
    pub(crate) async fn mutation_target(
        &self,
        realm: &str,
        target: &str,
    ) -> Result<Vec<MessageMapping>> {
        use schema::{channel_realm_mappings as c, message_mappings as m};
        let mut conn = self.db.queries();
        let rows = m::table
            .filter(m::protocol.eq(&self.protocol))
            .filter(m::instance_id.eq(&self.instance_id))
            .filter(m::arkret_realm_id.eq(realm))
            .filter(m::arkret_event_id.eq(target))
            .filter(
                m::app_channel_id.eq_any(
                    c::table
                        .filter(c::protocol.eq(&self.protocol))
                        .filter(c::instance_id.eq(&self.instance_id))
                        .filter(c::arkret_realm_id.eq(realm))
                        .select(c::app_channel_id),
                ),
            )
            .order(m::part_index.asc())
            .load::<MessageMapping>(&mut conn)
            .await?;
        if rows.iter().enumerate().any(|(i, row)| {
            row.part_index as usize != i
                || row.app_channel_id != rows[0].app_channel_id
                || row.media_caption != rows[0].media_caption
        }) {
            return Err(BridgeError::Database("ambiguous portal target".into()));
        }
        Ok(rows)
    }

    #[cfg(test)]
    fn app_message_for_event(
        &self,
        channel: &MessageChannel,
        realm_id: &str,
        arkret_event_id: &str,
    ) -> Result<Option<MessageMapping>> {
        self.db
            .block_on(self.app_message_for_event_query(channel, realm_id, arkret_event_id))
    }

    async fn app_message_for_event_query(
        &self,
        channel: &MessageChannel,
        realm_id: &str,
        arkret_event_id: &str,
    ) -> Result<Option<MessageMapping>> {
        use schema::message_mappings::dsl;

        let mut conn = self.db.queries();
        Ok(dsl::message_mappings
            .filter(dsl::protocol.eq(&channel.protocol))
            .filter(dsl::instance_id.eq(&channel.external_instance_id))
            .filter(dsl::app_channel_id.eq(&channel.external_location_id))
            .filter(dsl::arkret_realm_id.eq(realm_id))
            .filter(dsl::arkret_event_id.eq(arkret_event_id))
            .filter(dsl::part_index.eq(0))
            .first::<MessageMapping>(&mut conn)
            .await
            .optional()?)
    }

    // The argument list mirrors the user_mappings row shape one-to-one; a
    // parameters struct would only restate the same fields.
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    fn upsert_user(
        &self,
        realm_id: &RealmId,
        protocol: &str,
        instance_id: &str,
        external_user_id: &str,
        actor_id: &GhostActorId,
        creation_ref: Option<&CommittedEventRef>,
        display: Option<&str>,
    ) -> Result<()> {
        self.db.block_on(self.upsert_user_query(
            realm_id,
            protocol,
            instance_id,
            external_user_id,
            actor_id,
            creation_ref,
            display,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn upsert_user_query(
        &self,
        realm_id: &RealmId,
        protocol: &str,
        instance_id: &str,
        external_user_id: &str,
        actor_id: &GhostActorId,
        creation_ref: Option<&CommittedEventRef>,
        display: Option<&str>,
    ) -> Result<()> {
        use schema::user_mappings::dsl;

        let ghost = actor_id.realm_ghost_id();
        if ghost.realm_id != *realm_id
            || creation_ref.is_some_and(|creation_ref| {
                ghost.ghost_id != GhostId::from_event_id(&creation_ref.event_id)
                    || creation_ref.stream_ref
                        != (arkret::StreamRef::RealmControl {
                            realm_id: realm_id.clone(),
                        })
            })
        {
            return Err(BridgeError::Database(
                "Ghost mapping requires its exact Realm identity and creation".to_owned(),
            ));
        }
        let actor_key = arkret::canonical::canonical_json_string(actor_id)?;
        let mut conn = self.db.queries();
        let creation = creation_ref.map(serde_json::to_string).transpose()?;
        let inserted = diesel::insert_into(dsl::user_mappings)
            .values(NewUserMapping {
                realm_id: realm_id.as_str(),
                protocol,
                instance_id,
                external_user_id,
                arkret_actor_id: &actor_key,
                creation_ref: creation.as_deref(),
                display_name: display,
                created_at: now_ts(),
            })
            .on_conflict((
                dsl::realm_id,
                dsl::protocol,
                dsl::instance_id,
                dsl::external_user_id,
            ))
            .do_update()
            .set(dsl::display_name.eq(display));
        let changed = diesel::query_dsl::methods::FilterDsl::filter(
            inserted,
            dsl::arkret_actor_id.eq(&actor_key),
        )
        .execute(&mut conn)
        .await?;
        if changed != 1 {
            return Err(BridgeError::Database(
                "Ghost mapping cannot replace its bound Realm identity or original creation".into(),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn ghost_actor_for_app_user(
        &self,
        realm_id: &RealmId,
        protocol: &str,
        instance_id: &str,
        external_user_id: &str,
    ) -> Result<Option<UserMapping>> {
        self.db.block_on(self.ghost_actor_for_app_user_query(
            realm_id,
            protocol,
            instance_id,
            external_user_id,
        ))
    }

    async fn ghost_actor_for_app_user_query(
        &self,
        realm_id: &RealmId,
        protocol: &str,
        instance_id: &str,
        external_user_id: &str,
    ) -> Result<Option<UserMapping>> {
        use schema::user_mappings::dsl;

        let mut conn = self.db.queries();
        let row = dsl::user_mappings
            .filter(dsl::realm_id.eq(realm_id.as_str()))
            .filter(dsl::protocol.eq(protocol))
            .filter(dsl::instance_id.eq(instance_id))
            .filter(dsl::external_user_id.eq(external_user_id))
            .first::<UserMappingRow>(&mut conn)
            .await
            .optional()?;
        row.map(typed_user_mapping).transpose()
    }

    /// Reverse lookup by serialized actor JSON.
    async fn user_by_actor_json_query(&self, actor_json: &str) -> Result<Option<UserMapping>> {
        use schema::user_mappings::dsl;

        let mut conn = self.db.queries();
        let row = dsl::user_mappings
            .filter(dsl::arkret_actor_id.eq(actor_json))
            .first::<UserMappingRow>(&mut conn)
            .await
            .optional()?;
        row.map(typed_user_mapping).transpose()
    }

    /// Reverse lookup for portal resolution: find the channel mapping by arkret
    /// realm id or by portal alias.
    pub fn channel_by_realm_or_alias(&self, key: &str) -> Result<Option<ChannelRealmMapping>> {
        self.db.block_on(async {
            use schema::channel_realm_mappings::dsl;

            let mut conn = self.db.queries();
            let mut matches = dsl::channel_realm_mappings
                .filter(dsl::protocol.eq(&self.protocol))
                .filter(dsl::instance_id.eq(&self.instance_id))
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
        self.portal_for_channel_query(&app_channel).await
    }

    pub async fn set_channel_portal_strand_async(
        self: Arc<Self>,
        app_channel: String,
        realm: String,
        strand_id: String,
    ) -> Result<()> {
        self.set_channel_portal_strand_query(&app_channel, &realm, &strand_id)
            .await
    }

    pub async fn channels_for_realm_async(
        self: Arc<Self>,
        realm_id: String,
    ) -> Result<Vec<ChannelRealmMapping>> {
        self.channels_for_realm_query(&realm_id).await
    }

    pub async fn record_message_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        receipt: crate::AppMessageRef,
        normalized_sender: String,
        arkret_event_id: String,
        realm_id: String,
        reply_to_id: Option<String>,
    ) -> Result<()> {
        self.record_message_query(
            &app_channel,
            &receipt,
            &normalized_sender,
            &arkret_event_id,
            &realm_id,
            reply_to_id.as_deref(),
        )
        .await
    }

    pub async fn event_for_channel_message_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        app_message_id: String,
        normalized_sender: String,
    ) -> Result<Option<String>> {
        self.event_for_channel_message_query(&app_channel, &app_message_id, &normalized_sender)
            .await
    }

    pub async fn event_for_channel_message_target_async(
        self: Arc<Self>,
        app_channel: MessageChannel,
        realm_id: String,
        app_message_id: String,
    ) -> Result<Option<String>> {
        self.event_for_channel_message_target_query(&app_channel, &realm_id, &app_message_id)
            .await
    }

    pub async fn app_message_for_event_async(
        self: Arc<Self>,
        channel: MessageChannel,
        realm_id: String,
        arkret_event_id: String,
    ) -> Result<Option<MessageMapping>> {
        self.app_message_for_event_query(&channel, &realm_id, &arkret_event_id)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_user_async(
        self: Arc<Self>,
        realm_id: RealmId,
        protocol: String,
        instance_id: String,
        external_user_id: String,
        actor_id: GhostActorId,
        creation_ref: Option<CommittedEventRef>,
        display: Option<String>,
    ) -> Result<()> {
        self.upsert_user_query(
            &realm_id,
            &protocol,
            &instance_id,
            &external_user_id,
            &actor_id,
            creation_ref.as_ref(),
            display.as_deref(),
        )
        .await
    }

    pub async fn ghost_actor_for_app_user_async(
        self: Arc<Self>,
        realm_id: RealmId,
        protocol: String,
        instance_id: String,
        external_user_id: String,
    ) -> Result<Option<UserMapping>> {
        self.ghost_actor_for_app_user_query(&realm_id, &protocol, &instance_id, &external_user_id)
            .await
    }

    pub async fn user_by_actor_json_async(
        self: Arc<Self>,
        actor_json: String,
    ) -> Result<Option<UserMapping>> {
        self.user_by_actor_json_query(&actor_json).await
    }
}

#[cfg(test)]
mod tests;

mod resolver;
pub(crate) use resolver::MessageResolver;
mod outbound;

fn typed_user_mapping(row: UserMappingRow) -> Result<UserMapping> {
    row.try_into()
}
