//! Only vendor-supplied structured mentions and verified Ghost nodes can
//! cause an alert. Never interpret the body, a label or a display name.
use super::*;
use runtime::managed_device::{NativeContent, NativeContentRecipient};

impl MessageContext {
    fn mentions_enabled(&self, realm: &RealmId) -> Result<bool> {
        let config = messaging_bridge_config(&self.inner.config)?;
        Ok(config.forward_ghost_mentions && !config.ghost_creation_only_realms.contains(realm))
    }

    async fn mentioned_actor(
        &self,
        realm: &RealmId,
        user: &str,
    ) -> Result<Option<arkret_wire::GhostActorId>> {
        let config = &self.inner.config;
        let query = arkret_models_applet::AppletGhostLookupQuery {
            applet_id: AppletId::new(config.arkret.applet_id.clone())?,
            realm_id: realm.clone(),
            protocol: bridge_protocol(config),
            instance_id: bridge_tenant(config),
            external_id: user.to_owned(),
        };
        self.inner.edge.resolve_ghost(&query).await
    }

    pub(super) async fn attach_mentions(
        &self,
        realm: &RealmId,
        msg: &InboundAppMessage,
        block: ContentBlock,
    ) -> Result<ContentBlock> {
        if msg.mentioned_users.is_empty() || !self.mentions_enabled(realm)? {
            return Ok(block);
        }
        let mut targets = Vec::new();
        for user in msg
            .mentioned_users
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
        {
            // Mentioning a stranger never creates an identity or grants access.
            if let Ok(Some(actor)) = self.mentioned_actor(realm, user).await {
                targets.push(actor);
            }
        }
        NativeContent::with_ghost_mentions(block, targets)
    }

    pub(super) async fn authorized_mentions(
        &self,
        recipient: &NativeContentRecipient,
        native: &NativeContent,
        channel: &MessageChannel,
        strand: &arkret::StrandId,
    ) -> Result<Vec<String>> {
        let realm = recipient.scope().require_realm_id()?;
        let mut users = Vec::new();
        if !self.mentions_enabled(realm)? {
            return Ok(users);
        }
        for actor in native.ghost_mentions()? {
            if &actor.realm_ghost_id().realm_id != realm {
                continue;
            }
            let key = arkret::canonical::canonical_json_string(&actor)?;
            let Some(row) = self.store.clone().user_by_actor_json_async(key).await? else {
                continue;
            };
            if row.protocol != channel.protocol
                || row.instance_id != channel.instance_id
                || &row.realm_id != realm
            {
                continue;
            }
            if let Ok(Some(current)) = self.mentioned_actor(realm, &row.external_user_id).await
                && current == actor
            {
                users.push(row.external_user_id);
            }
        }
        if !users.is_empty()
            && !self
                .managed_devices
                .can_forward_ghost_mention(
                    recipient,
                    &channel.protocol,
                    &channel.instance_id,
                    &channel.location_id,
                    strand,
                )
                .await?
        {
            users.clear();
        }
        Ok(users)
    }
}
