//! Diesel row models for the messaging helper layer.

use arkret::{AppletId, CommittedEventRef, RealmId};
use arkret_wire::{GhostActorId, GhostId, RealmGhostId};
use diesel::prelude::*;
use serde::{Deserialize, Serialize};

use super::schema::{channel_realm_mappings, message_mappings, user_mappings};

#[derive(Debug, Clone, Queryable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = channel_realm_mappings)]
pub struct ChannelRealmMapping {
    pub id: i64,
    pub app_channel_id: String,
    pub arkret_realm_id: String,
    pub portal_alias: Option<String>,
    /// The portal strand this external location maps to (applet-integration
    /// §10.1: mapping unit is `(realm_id, strand_id)`); resolved lazily.
    pub portal_strand_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = channel_realm_mappings)]
pub struct NewChannelRealmMapping<'a> {
    pub app_channel_id: &'a str,
    pub arkret_realm_id: &'a str,
    pub portal_alias: Option<&'a str>,
    pub portal_strand_id: Option<&'a str>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Queryable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = message_mappings)]
pub struct MessageMapping {
    pub id: i64,
    pub protocol: String,
    pub instance_id: String,
    pub app_channel_id: String,
    pub app_message_id: String,
    /// Normalized external sender; part of the §16 dedup key.
    pub normalized_sender: String,
    pub arkret_event_id: String,
    pub arkret_realm_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = message_mappings)]
pub struct NewMessageMapping<'a> {
    pub protocol: &'a str,
    pub instance_id: &'a str,
    pub app_channel_id: &'a str,
    pub app_message_id: &'a str,
    pub normalized_sender: &'a str,
    pub arkret_event_id: &'a str,
    pub arkret_realm_id: &'a str,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserMapping {
    pub id: i64,
    pub applet_id: AppletId,
    pub realm_id: RealmId,
    pub protocol: String,
    pub tenant: String,
    pub external_user_id: String,
    pub arkret_actor_id: GhostActorId,
    pub creation_ref: CommittedEventRef,
    pub display_name: Option<String>,
    pub created_at: i64,
}

impl UserMapping {
    pub fn realm_ghost_id(&self) -> &RealmGhostId {
        self.arkret_actor_id.realm_ghost_id()
    }
}

/// Raw persistence boundary. Ghost identity and creation coordinates are
/// validated into [`UserMapping`] immediately after Diesel reads the row.
#[derive(Debug, Clone, Queryable, Selectable)]
#[diesel(table_name = user_mappings)]
pub(crate) struct UserMappingRow {
    id: i64,
    applet_id: String,
    realm_id: String,
    protocol: String,
    tenant: String,
    external_user_id: String,
    arkret_actor_id: String,
    creation_ref: String,
    display_name: Option<String>,
    created_at: i64,
}

impl TryFrom<UserMappingRow> for UserMapping {
    type Error = arkret_bridge_runtime::BridgeError;

    fn try_from(row: UserMappingRow) -> Result<Self, Self::Error> {
        let ghost_actor_id: GhostActorId = serde_json::from_str(&row.arkret_actor_id)?;
        let applet_id = AppletId::new(row.applet_id)?;
        let realm_id = RealmId::new(row.realm_id)?;
        let creation_ref: CommittedEventRef = serde_json::from_str(&row.creation_ref)?;
        let ghost = ghost_actor_id.realm_ghost_id();
        if ghost.realm_id != realm_id
            || ghost.ghost_id != GhostId::from_event_id(&creation_ref.event_id)
            || creation_ref.stream_ref
                != (arkret::StreamRef::RealmControl {
                    realm_id: realm_id.clone(),
                })
        {
            return Err(arkret_bridge_runtime::BridgeError::Database(
                "stored Ghost identity or creation belongs to another Realm or Event".to_owned(),
            ));
        }
        Ok(Self {
            id: row.id,
            applet_id,
            realm_id,
            protocol: row.protocol,
            tenant: row.tenant,
            external_user_id: row.external_user_id,
            arkret_actor_id: ghost_actor_id,
            creation_ref,
            display_name: row.display_name,
            created_at: row.created_at,
        })
    }
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = user_mappings)]
pub struct NewUserMapping<'a> {
    pub applet_id: &'a str,
    pub realm_id: &'a str,
    pub protocol: &'a str,
    pub tenant: &'a str,
    pub external_user_id: &'a str,
    pub arkret_actor_id: &'a str,
    pub creation_ref: &'a str,
    pub display_name: Option<&'a str>,
    pub created_at: i64,
}
