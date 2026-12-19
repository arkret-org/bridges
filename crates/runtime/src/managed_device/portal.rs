//! Portal discovery uses currently admitted originals, never a Service read.
use arkret::{CurrentSelector, CurrentState, StrandId, StreamRef};
use serde_json::Value;

use super::*;

impl ManagedDeviceRuntime {
    /// Resolve the configured gateway only from accepted local custody.
    pub async fn gateway_for_realm(&self, realm: &arkret::RealmId) -> Result<ActorId> {
        let config = self.edge.config();
        let mut candidates = config
            .arkret
            .managed_actor_authoring
            .gateway_actors
            .iter()
            .filter(|id| &id.realm_id == realm);
        let gateway = candidates.next().ok_or_else(|| {
            BridgeError::Config(format!(
                "managed_actor_authoring.gateway_actors has no gateway for {realm}"
            ))
        })?;
        if candidates.next().is_some() {
            return Err(BridgeError::Config(format!(
                "multiple gateways configured for {realm}"
            )));
        }
        let actor = ActorId::realm(gateway.clone());
        if !self.authoring.managed_actor_ids().await?.contains(&actor) {
            return Err(invalid("configured gateway is not under local management"));
        }
        let original = self.authoring.managed_creation(&actor).await?;
        if &crate::managed_authoring::creation_payload(&original.event)?.applet_id
            != self.edge.applet_identifier()
        {
            return Err(invalid("gateway was provisioned for another Applet"));
        }
        Ok(actor)
    }

    /// Find the earliest accepted create with this exact signed location.
    /// Incomplete or withheld history cannot establish that no portal exists.
    pub async fn find_portal_strand(
        &self,
        actor: &ActorId,
        realm: &arkret::RealmId,
        location: &Value,
    ) -> Result<Option<StrandId>> {
        for key in ["protocol", "network_id", "location_id"] {
            if !location
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(invalid(
                    "portal location must contain all three nonempty identifiers",
                ));
            }
        }
        let device = self.device_for_actor(actor).await?;
        let scope = &device.effective_scope;
        if scope.require_realm_id()? != realm || !matches!(scope, ScopeRef::Realm { .. }) {
            return Err(invalid(
                "portal discovery requires this exact Realm Device scope",
            ));
        }
        self.ensure_realm_membership(&device).await?;
        let reader = self.open_reader(&device).await?;
        let response = reader
            .client()
            .snapshot_head(&arkret::StreamRef::from_scope(
                &device.effective_scope,
                None,
            )?)
            .await?;
        let current = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(|e| invalid(e.to_string()))?;
        let stream = StreamRef::from_scope(scope, None)?;
        let cap = current
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream)
            .ok_or_else(|| invalid("portal current omits the Realm stream"))?;
        // Discover the current objects rather than requiring unrelated history
        // below a since-join floor. The signed create still supplies provenance;
        // inaccessible create originals cannot be treated as a negative match.
        let mut earliest: Option<(u64, StrandId)> = None;
        for row in &current.current_state_entries {
            let CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                ..
            } = row
            else {
                continue;
            };
            let event_id = arkret::EventId::from_token_bytes(strand_id.token_bytes())?;
            let original = garth::own_station_results::consume_own_station_device_event(
                reader.client(),
                &event_id,
                reader.client().committed_event_get(&event_id).await?,
            )
            .await
            .map_err(|e| invalid(e.to_string()))?;
            let full = original.full().map_err(|e| invalid(e.to_string()))?;
            if full.event.kind != arkret::EventKind::StrandCreate
                || full.commit.stream_ref != stream
                || full.commit.stream_position > cap.stream_position
                || (full.commit.stream_position == cap.stream_position
                    && full.commit.commit_id != cap.commit_id)
            {
                return Err(invalid(
                    "portal create differs from its admitted projection",
                ));
            }
            if full.event.external_ref.as_ref().is_some_and(|external| {
                ["protocol", "network_id", "location_id"]
                    .iter()
                    .all(|key| external.get(*key) == location.get(*key))
            }) && earliest
                .as_ref()
                .is_none_or(|(position, _)| full.commit.stream_position < *position)
            {
                earliest = Some((full.commit.stream_position, strand_id.clone()));
            }
        }
        response.value()?;
        reader.check_device(&device)?;
        Ok(earliest.map(|(_, id)| id))
    }
}
