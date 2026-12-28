use super::*;

/// DB-backed [`AppletResolver`] answering the arkret server's actor/realm probes
/// from the messaging mapping tables.
pub(crate) struct MessageResolver {
    pub(crate) store: Arc<MessageStore>,
    protocol: String,
    instance_id: String,
    rate_limit: String,
    native_attachments: bool,
    gateway_realms: Vec<String>,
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
            gateway_realms: config
                .arkret
                .managed_actor_authoring
                .gateway_actors
                .iter()
                .map(|gateway| gateway.realm_id.to_string())
                .collect(),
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
            (
                "external_instance_id",
                "External installation or workspace.",
                true,
            ),
            (
                "external_location_id",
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
                external_instance_id: self.instance_id.clone(),
                display_name: self.instance_id.clone(),
                external_ref: None,
            }]
            .into(),
        })
    }

    fn resolve_realm(&self, realm_id_or_alias: &str) -> Option<ResolvedRealm> {
        if arkret::RealmId::new(realm_id_or_alias).is_ok() {
            let mut channels = self.store.channels_for_realm(realm_id_or_alias).ok()?;
            return match channels.len() {
                0 if !self
                    .gateway_realms
                    .iter()
                    .any(|realm| realm == realm_id_or_alias) =>
                {
                    None
                }
                1 => channels.pop().map(|row| self.portal_view(row)),
                _ => Some(ResolvedRealm {
                    realm_id: realm_id_or_alias.into(),
                    title: None,
                    external_ref: None,
                }),
            };
        }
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
        Ok(self.store.portal_for_channel(external)?.map(|row| {
            let alias = row
                .portal_alias
                .clone()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| row.arkret_realm_id.clone());
            crate::runtime::ResolvedLocation {
                alias,
                portal: self.portal_view(row),
            }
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
                external_instance_id: Some(self.instance_id.clone()),
                display_name: None,
                url: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_realm_returns_only_unique_coordinates() {
        let (_database, store) = super::super::tests::test_store("portal-resolution");
        let store = Arc::new(store);
        let realm = arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
            arkret::DigestSuite::Sha256,
            [33; 32],
        ))
        .to_string();
        let resolver = MessageResolver {
            store: store.clone(),
            protocol: "teams".into(),
            instance_id: "tenant".into(),
            rate_limit: String::new(),
            native_attachments: false,
            gateway_realms: vec![realm.clone()],
        };
        assert!(
            resolver
                .resolve_realm(&realm)
                .unwrap()
                .external_ref
                .is_none()
        );
        for (channel, alias) in [("A", "first"), ("B", "second")] {
            store
                .upsert_channel_realm(channel, &realm, Some(alias))
                .unwrap();
            let view = resolver.resolve_realm(alias).unwrap();
            let origin = view.external_ref.unwrap();
            assert_eq!(origin.external_id, channel);
            assert_eq!(origin.external_instance_id.as_deref(), Some("tenant"));
            let location = resolver
                .resolve_location("teams", Some("tenant"), channel)
                .unwrap()
                .unwrap();
            assert_eq!(location.portal.external_ref.unwrap(), origin);
            assert!(
                resolver
                    .resolve_location("teams", Some("other"), channel)
                    .unwrap()
                    .is_none()
            );
            let by_id = resolver.resolve_realm(&realm).unwrap();
            assert_eq!(by_id.external_ref.is_some(), channel == "A");
        }
    }
}
