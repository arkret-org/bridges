//! Gateway publication keeps the represented author out of Device custody.
use arkret::EventPayloadExt as _;
use arkret_wire::GhostActorId;

use super::*;

pub(super) fn gateway_binding(
    external: &serde_json::Map<String, serde_json::Value>,
    strand_id: arkret::StrandId,
) -> Result<GhostChannelBinding> {
    if external.keys().any(|k| {
        !matches!(
            k.as_str(),
            "protocol" | "instance_id" | "location_id" | "event_id"
        )
    }) {
        return Err(invalid("unregistered Ghost provenance field"));
    }
    let field = |key: &str| {
        external
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with("ak:"))
            .map(str::to_owned)
            .ok_or_else(|| invalid("missing or invalid Ghost provenance"))
    };
    if external.contains_key("event_id") {
        field("event_id")?;
    }
    let binding = GhostChannelBinding {
        protocol: field("protocol")?,
        instance_id: field("instance_id")?,
        location_id: field("location_id")?,
        strand_id,
    };
    binding.validate()?;
    Ok(binding)
}

impl ManagedDeviceRuntime {
    pub(super) fn matches_producer(
        &self,
        event: &arkret::Event,
        producer: &ActorId,
        scope: &ScopeRef,
    ) -> bool {
        if &event.scope_ref != scope || event.actual_signer() != producer {
            return false;
        }
        if event.actor_id.as_realm_ghost_id().is_none() {
            return event.executed_by.is_none();
        }
        event.ghost_gateway() == Some(producer)
            && event.applet_id.as_ref() == Some(self.edge.applet_identifier())
    }

    pub async fn submit_ghost_message<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageCreatePayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        Self::validate_message(scope, payload.content.as_ref())?;
        self.submit_content::<event_spec::MessageCreate, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    pub async fn submit_ghost_redaction<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageRedactPayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        self.submit_content::<event_spec::MessageRedact, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    pub async fn submit_ghost_revision<E: Serialize>(
        &self,
        gateway: &ActorId,
        ghost: &GhostActorId,
        scope: &ScopeRef,
        payload: MessageRevisePayload,
        external: E,
        delivery_id: &str,
    ) -> Result<String> {
        Self::validate_message(scope, payload.content.as_ref())?;
        self.submit_content::<event_spec::MessageRevise, _>(
            gateway,
            scope,
            payload,
            external,
            Some((ghost, delivery_id)),
        )
        .await
    }

    /// Only the committed create establishes the channel and strand.
    /// The editor or redactor must also be the original author.
    pub(super) async fn ghost_target_binding(
        &self,
        device: &ManagedDevice,
        required_author: Option<&ActorId>,
        target: &arkret::EventId,
        external: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<GhostChannelBinding> {
        let reader = self.open_reader(device).await?;
        let original = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            target,
            reader.client().committed_event_get(target).await?,
        )
        .await
        .map_err(|e| invalid(e.to_string()))?;
        let full = original.full().map_err(|e| invalid(e.to_string()))?;
        let event = &full.event;
        if event.kind != arkret::EventKind::MessageCreate
            || event.scope_ref != device.effective_scope
            || required_author.is_some_and(|author| &event.actor_id != author)
            || !event.external_ref.as_ref().is_some_and(|origin| {
                ["protocol", "instance_id", "location_id"]
                    .iter()
                    .all(|key| origin.get(*key) == external.get(*key))
            })
        {
            return Err(invalid(
                "Ghost message target differs from its author, Realm or channel",
            ));
        }
        reader.check_device(device)?;
        gateway_binding(external, event.as_message_create()?.strand_id.clone())
    }
}
