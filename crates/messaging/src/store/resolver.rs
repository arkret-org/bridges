use super::*;

/// DB-backed [`AppletResolver`] answering the arkret server's actor/realm probes
/// from the messaging mapping tables.
pub(crate) struct MessageResolver {
    pub(crate) store: Arc<MessageStore>,
    protocol: String,
    instance_id: String,
    rate_limit: String,
    native_attachments: bool,
}

impl MessageResolver {
    pub(crate) fn new(
        store: Arc<MessageStore>,
        config: &crate::runtime::Config,
        native_attachments: bool,
    ) -> Self {
        let limits = &config.bridge.webhook_rate_limit;
        let rate_limit = if limits.enabled {
            format!(
                "Webhook ingress per IP: {} requests per {} seconds. Vendor quotas apply independently.",
                limits.max_request_count, limits.window_secs
            )
        } else {
            "Webhook ingress has no local per-IP quota. Vendor quotas apply independently.".into()
        };
        Self {
            store,
            protocol: crate::ghost::bridge_protocol(config),
            instance_id: crate::ghost::bridge_tenant(config),
            rate_limit,
            native_attachments,
        }
    }
}

impl AppletResolver for MessageResolver {
    fn resolve_actor(&self, _actor_id: &str) -> Option<ResolvedActor> {
        // Keyless Ghosts use `GhostActorId` (`ak.realm.ghost.create`); runtime
        // `resolve_actor` probes only carry `ActorId` and fall back in `web.rs`.
        None
    }

    fn resolve_protocol(
        &self,
        protocol: &str,
    ) -> Option<arkret_models_applet::AppletProtocolMetadata> {
        use arkret_models_applet::{AppletProtocolMetadata, FieldDefinition, ProtocolInstance};
        if protocol != self.protocol {
            return None;
        }
        let media = if self.native_attachments {
            "Text and native file attachments, subject to platform size and type limits."
        } else {
            "Text. Outbound attachments are represented by a text notice."
        };
        let field_definitions = [
            ("instance_id", "External installation or workspace.", true),
            (
                "location_id",
                "External channel bound to the portal strand.",
                true,
            ),
            (
                "identity_mapping",
                "Each external user maps to a Realm Ghost within the protocol and instance.",
                false,
            ),
            (
                "permission_mapping",
                "The Service and gateway require active grants for the action and channel.",
                false,
            ),
            (
                "e2ee_boundary",
                "The managed gateway Device decrypts Realm content before forwarding it to the external service.",
                false,
            ),
            ("rate_limit", self.rate_limit.as_str(), false),
            ("supported_media_types", media, false),
        ];
        let field_definitions = field_definitions
            .into_iter()
            .map(|(name, description, required)| {
                (
                    name.into(),
                    FieldDefinition {
                        description: Some(description.into()),
                        field_required: Some(required),
                        value_kind: "string".into(),
                        enum_values: None,
                    },
                )
            })
            .collect();
        Some(AppletProtocolMetadata {
            protocol: self.protocol.clone(),
            display_name: self.protocol.clone(),
            icon_blob_ref: None,
            field_definitions,
            instances: vec![ProtocolInstance {
                instance_id: self.instance_id.clone(),
                display_name: self.instance_id.clone(),
                external_ref: None,
            }],
        })
    }

    fn resolve_realm(&self, realm_id_or_alias: &str) -> Option<ResolvedRealm> {
        let row = self
            .store
            .channel_by_realm_or_alias(realm_id_or_alias)
            .ok()
            .flatten()?;
        Some(self.portal_view(row))
    }

    fn resolve_location(
        &self,
        protocol: &str,
        instance: Option<&str>,
        external: &str,
    ) -> Result<Option<crate::runtime::ResolvedLocation>> {
        if protocol != self.protocol || instance.is_some_and(|id| id != self.instance_id) {
            return Ok(None);
        }
        Ok(self.store.portal_for_channel(external)?.and_then(|row| {
            let alias = row.portal_alias.clone().filter(|name| !name.is_empty())?;
            Some(crate::runtime::ResolvedLocation {
                alias,
                portal: self.portal_view(row),
            })
        }))
    }
}

impl MessageResolver {
    fn portal_view(&self, row: ChannelRealmMapping) -> ResolvedRealm {
        ResolvedRealm {
            realm_id: row.arkret_realm_id,
            title: row.portal_alias,
            external_ref: Some(arkret::ExternalRef {
                protocol: self.protocol.clone(),
                external_id: row.app_channel_id,
                instance_id: Some(self.instance_id.clone()),
                display_name: None,
                url: None,
            }),
        }
    }
}
