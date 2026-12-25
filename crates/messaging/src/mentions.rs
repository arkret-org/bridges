//! Only vendor-supplied structured mentions and verified Ghost nodes can
//! cause an alert. Never interpret the body, a label or a display name.
use runtime::managed_device::{NativeContent, NativeContentRecipient};

use super::*;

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
            external_instance_id: bridge_tenant(config),
            external_id: user.to_owned(),
        };
        // A revoked or unavailable identity must not become a ping or
        // suppress the entire message. Recover transient lookup failures.
        match self.inner.edge.resolve_ghost(&query).await {
            Err(error) if !error.is_retriable() => Ok(None),
            result => result,
        }
    }

    pub(super) async fn attach_mentions(
        &self,
        realm: &RealmId,
        mentioned_users: &[String],
        block: ContentBlock,
    ) -> Result<ContentBlock> {
        if mentioned_users.is_empty() || !self.mentions_enabled(realm)? {
            return Ok(block);
        }
        let mut targets = Vec::new();
        for user in mentioned_users
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
        {
            // Mentioning a stranger never creates an identity or grants access.
            if let Some(actor) = self.mentioned_actor(realm, user).await?
                && &actor.realm_ghost_id().realm_id == realm
                && !targets.contains(&actor)
            {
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
            if native.original().event.actor_id.as_realm_ghost_id() == Some(actor.realm_ghost_id())
            {
                continue;
            }
            if &actor.realm_ghost_id().realm_id != realm {
                continue;
            }
            let key = arkret::canonical::canonical_json_string(&actor)?;
            let Some(row) = self.store.clone().user_by_actor_json_async(key).await? else {
                continue;
            };
            if row.protocol != channel.protocol
                || row.instance_id != channel.external_instance_id
                || &row.realm_id != realm
            {
                continue;
            }
            if let Some(current) = self.mentioned_actor(realm, &row.external_user_id).await?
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
                    &channel.external_instance_id,
                    &channel.external_location_id,
                    strand,
                )
                .await?
        {
            users.clear();
        }
        Ok(users)
    }
}
