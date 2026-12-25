//! Portal discovery uses currently admitted originals, never a Service read.
use arkret::{CurrentSelector, CurrentState, StrandId, StreamRef};
use serde_json::Value;

use super::*;

/// The v1 Message contract admits discussion only. Disabling the track
/// freezes new writes without revoking access to admitted history.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortalAccess {
    Read,
    Write,
}

fn configured_gateway(
    gateways: &[arkret_wire::RealmActorId],
    realm: &arkret::RealmId,
) -> Result<ActorId> {
    let mut candidates = gateways.iter().filter(|id| &id.realm_id == realm);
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
    Ok(ActorId::realm(gateway.clone()))
}

impl ManagedDeviceRuntime {
    /// Resolve the configured gateway only from accepted local custody.
    pub async fn gateway_for_realm(&self, realm: &arkret::RealmId) -> Result<ActorId> {
        let actor = configured_gateway(self.edge.gateways(), realm)?;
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
        bound: Option<&str>,
        access: PortalAccess,
    ) -> Result<Option<StrandId>> {
        if !valid_location(location) {
            return Err(invalid(
                "portal location requires exactly protocol, external_instance_id and external_location_id",
            ));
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
        let mut earliest: Option<(u64, StrandId, &Value)> = None;
        for row in &current.current_state_entries {
            let CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                value,
                ..
            } = row
            else {
                continue;
            };
            if bound.is_some_and(|id| id != strand_id.as_str()) {
                continue;
            }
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
            if full
                .event
                .external_ref
                .as_ref()
                .is_some_and(|external| location_matches(external, location))
                && earliest
                    .as_ref()
                    .is_none_or(|(position, ..)| full.commit.stream_position < *position)
            {
                earliest = Some((full.commit.stream_position, strand_id.clone(), value));
            }
        }
        response.value()?;
        reader.check_device(&device)?;
        let Some((_, id, strand)) = earliest else {
            return if bound.is_some() {
                Err(invalid(
                    "bound portal is no longer visible at this signed location",
                ))
            } else {
                Ok(None)
            };
        };
        // Check the earliest binding after selection. A frozen discussion
        // cannot redirect traffic to a duplicate or cause a fresh create.
        require_portal_access(strand, access)?;
        Ok(Some(id))
    }
}

fn location_matches(
    external: &std::collections::BTreeMap<String, Value>,
    location: &Value,
) -> bool {
    external.len() == 3
        && ["protocol", "external_instance_id", "external_location_id"]
            .iter()
            .all(|key| external.get(*key) == location.get(*key))
}

fn valid_location(location: &Value) -> bool {
    location.as_object().is_some_and(|map| map.len() == 3)
        && location["protocol"]
            .as_str()
            .is_some_and(arkret_wire::valid_ghost_protocol)
        && ["external_instance_id", "external_location_id"]
            .iter()
            .all(|key| {
                location[*key].as_str().is_some_and(|s| {
                    arkret_wire::validate_bounded_non_typed_identifier(s, 256).is_ok()
                })
            })
}

fn require_portal_access(strand: &Value, access: PortalAccess) -> Result<()> {
    if access == PortalAccess::Read {
        return Ok(());
    }
    if strand["state"] != "active" {
        return Err(BridgeError::Rejected("strand_not_active".into()));
    }
    if !strand
        .pointer("/tracks/discussion")
        .and_then(Value::as_object)
        .is_some_and(|track| track.get("enabled").is_none_or(|v| v == true))
    {
        return Err(BridgeError::Rejected("discussion_track_disabled".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    #[test]
    fn multiple_gateways_in_one_realm_are_ambiguous() {
        let realm = |seed| {
            arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [seed; 32],
            ))
        };
        let gateway = |realm, seed: u8| {
            arkret_wire::RealmActorId::from_creation(
                realm,
                &arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [seed; 32],
                ),
            )
        };
        let one = gateway(realm(1), 3);
        let other = gateway(realm(2), 4);
        let conflicting = gateway(realm(1), 5);
        assert!(configured_gateway(&[], &realm(1)).is_err());
        assert_eq!(
            configured_gateway(&[one.clone(), other], &realm(1)).unwrap(),
            ActorId::realm(one.clone())
        );
        assert!(configured_gateway(&[one, conflicting], &realm(1)).is_err());
    }

    #[test]
    fn signed_portal_roundtrip_requires_exact_instance_and_location() {
        let location =
            json!({"protocol":"teams","external_instance_id":"A","external_location_id":"C"});
        assert!(valid_location(&location));
        let signed = serde_json::from_value(location.clone()).unwrap();
        assert!(location_matches(&signed, &location));
        for key in ["external_instance_id", "external_location_id"] {
            let mut different = location.clone();
            different[key] = json!("other");
            assert!(!location_matches(&signed, &different));
        }
        let mut extra = location;
        extra["external_id"] = json!("C");
        assert!(!valid_location(&extra));
    }
    #[test]
    fn portal_rejects_unregistered_message_tracks() {
        use arkret_models_collaboration::events_payloads::MessageCreatePayload;
        let mut payload = json!({
            "strand_id":"ak:strand:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH",
            "track_name":"discussion",
            "content":{"kind":"ak.content.text","body":"valid track"}
        });
        assert!(serde_json::from_value::<MessageCreatePayload>(payload.clone()).is_ok());
        for name in ["synthesis", "primary", "external-topic"] {
            payload["track_name"] = json!(name);
            assert!(serde_json::from_value::<MessageCreatePayload>(payload.clone()).is_err());
        }
    }

    #[test]
    fn portal_discussion_freeze_preserves_history() {
        for (strand, reason) in [
            (
                json!({"state":"active","tracks":{"synthesis":{}}}),
                "discussion_track_disabled",
            ),
            (
                json!({"state":"active","tracks":{"discussion":{"enabled":false}}}),
                "discussion_track_disabled",
            ),
            (json!({"state":"archived","tracks":{}}), "strand_not_active"),
        ] {
            assert!(require_portal_access(&strand, PortalAccess::Read).is_ok());
            assert!(
                matches!(require_portal_access(&strand, PortalAccess::Write), Err(BridgeError::Rejected(e)) if e == reason)
            );
        }
        assert!(
            require_portal_access(
                &json!({"state":"active","tracks":{"discussion":{}}}),
                PortalAccess::Write
            )
            .is_ok()
        );
    }
}
