//! A per-user review has no standing publication. A crash can only replay
//! the private request with its original Service signature.
use arkret_models_collaboration::events_payloads::realm::RealmGhostCreatePayload;
use arkret_models_integration::{
    ManagementReviewRequestBody, ManagementReviewResponseBody, ManagementReviewTarget,
};
use arkret_wire::{ManagementOperation, RequestId, event_spec};

use super::*;

impl ArkretEdge {
    /// Open a private review. The approving client submits the approved Event.
    pub async fn request_ghost_review(
        &self,
        realm: &RealmId,
        request_id: &RequestId,
        payload: RealmGhostCreatePayload,
    ) -> Result<ManagementReviewResponseBody> {
        let request = self.freeze_ghost_review(realm, request_id, payload).await?;
        let route = self.realm_route(realm).await?;
        let outcome = route.client.management_review_request(&request).await?;
        super::check_creation_review(&request, &outcome)?;
        Ok(outcome)
    }

    pub(super) async fn freeze_ghost_review(
        &self,
        realm: &RealmId,
        request_id: &RequestId,
        payload: RealmGhostCreatePayload,
    ) -> Result<ManagementReviewRequestBody> {
        if payload.applet_id != self.applet_id {
            return Err(BridgeError::App(
                "Ghost review targets another Applet".into(),
            ));
        }
        let grant = payload.authorization_ref.clone();
        let intent = self
            .service_intent::<event_spec::RealmGhostCreate>(realm, payload)?
            .with_authorization_ref(grant.into());
        let at = arkret::canonical::normalize_timestamp_canonical(intent.created_at());
        let intent = intent.with_created_at(at);
        let key = format!(
            "ghost-review/{}/{}/{}/{}",
            self.service_actor_id, self.applet_id, realm, request_id
        );
        let retained = {
            let store = self.journal.store.clone();
            let key = key.clone();
            crate::run_blocking(move || store.load(&key)).await?
        };
        let event: arkret_wire::Event = if let Some(raw) = retained {
            serde_json::from_str(&raw)?
        } else {
            let mut signed = intent
                .clone()
                .author_with_digest_suite(PRODUCER_DIGEST_SUITE)?;
            self.sign_as_service(&mut signed)?;
            let store = self.journal.store.clone();
            crate::run_blocking(move || {
                let encoded = serde_json::to_string(signed.event())?;
                if store.compare_exchange_batch(
                    &[(key.clone(), None)],
                    &[(key.clone(), Some(encoded))],
                )? {
                    return Ok(signed.into_event());
                }
                let raw = store.load(&key)?.ok_or_else(|| {
                    BridgeError::Database("Missing frozen Ghost candidate".into())
                })?;
                Ok(serde_json::from_str(&raw)?)
            })
            .await?
        };
        if !intent
            .with_created_at(event.created_at)
            .matches_authored_event(&event)
        {
            return Err(BridgeError::App(
                "Review request is bound to another candidate".into(),
            ));
        }
        let request = ManagementReviewRequestBody {
            request_id: request_id.to_string(),
            effective_scope: ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            management_operation: ManagementOperation::MapGhost,
            requester_actor_id: ActorId::service(self.service_actor_id.clone()),
            target: ManagementReviewTarget::Event {
                event: Box::new(event),
            },
            configuration_ref: None,
        };
        request.validate()?;
        Ok(request)
    }
}
