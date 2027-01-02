use std::collections::BTreeMap;
use std::sync::Mutex;

use arkret_wire::{
    Base64UrlString, DetachedObjectSignature, StreamCommit, StreamCommitAuthorityRef, StreamRef,
    event_spec,
};

use super::*;

#[cfg(all(
    feature = "runtime",
    feature = "managed-authoring",
    any(feature = "sqlite", feature = "postgres")
))]
pub(crate) mod lifecycle;
#[cfg(all(
    feature = "runtime",
    feature = "managed-authoring",
    any(feature = "sqlite", feature = "postgres")
))]
pub(crate) use lifecycle::lifecycle_config;
mod slow_station;

fn test_config() -> Config {
    serde_json::from_value(json!({
        "bridge": {"bridge_id": "test"},
        "arkret": {
            "server_url": "https://station.example", "applet_base_url":"https://bridge.example", "service_did": "did:webvh:z6mkbridge:bridge.example",
            "trust_domain": "ak:trust_domain:example.net", "applet_id": "ak:applet:01904100-0000-7000-8000-000000000001",
            "signing_key_seed_hex": "11".repeat(32),
            "verification_method_fragment": "#key-1",
            "trusted_server_did": "did:webvh:z6mkstation:station.example",
            "applet_namespaces": {"realms":[],"handles":[]},
            "managed_actor_authoring": {"key_encryption_key_hex":"22".repeat(32)}
        }
    })).unwrap()
}

fn test_edge(store: Arc<dyn AuthoringStore>) -> ArkretEdge {
    ArkretEdge::new(Arc::new(test_config()), store).unwrap()
}

fn accepted_applet(event: &AuthoredEvent, position: u64) -> arkret::AppletTransactionResponseBody {
    arkret::AppletTransactionResponseBody::Accepted {
        committed_event_refs: vec![arkret::CommittedEventRef {
            event_id: event.event_id().clone(),
            commit_id: arkret::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                event.event_id().as_str().as_bytes(),
            )),
            stream_ref: StreamRef::from_scope(&event.scope_ref, None).unwrap(),
            stream_position: position,
        }],
        retry_after_ms: None,
    }
}

#[derive(Default)]
struct MemoryAuthoringStore(Mutex<BTreeMap<String, String>>);
impl AuthoringStore for MemoryAuthoringStore {
    fn load(&self, key: &str) -> Result<Option<String>> {
        Ok(self.0.lock().expect("store lock").get(key).cloned())
    }
    fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool> {
        let mut entries = self.0.lock().expect("store lock");
        for (key, value) in expected {
            if entries.get(key) != value.as_ref() {
                return Ok(false);
            }
        }
        for (key, value) in writes {
            match value {
                Some(value) => {
                    entries.insert(key.clone(), value.clone());
                }
                None => {
                    entries.remove(key);
                }
            }
        }
        Ok(true)
    }
    fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let entries = self.0.lock().expect("store lock");
        let mut selected: Vec<(String, String)> = entries
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        selected.sort();
        Ok(selected)
    }
}

#[cfg(feature = "web")]
#[test]
fn development_descriptor_does_not_claim_unimplemented_applet_profile() {
    let mut edge = test_edge(Arc::new(MemoryAuthoringStore::default()));
    let mut config = (*edge.config).clone();
    config.arkret.development_mode = true;
    edge.config = Arc::new(config);
    let handler = BridgeAppletHandler::new(
        &edge,
        None,
        Arc::new(DidAuthority::new(edge.config.arkret.trust_domain.clone()).unwrap()),
    )
    .unwrap();
    let description = arkret::AppletHandler::describe(&handler).unwrap();
    description.validate().unwrap();
    assert!(description.development_mode);
    assert!(description.supported_profiles.is_empty());
    assert_eq!(description.service_kind, arkret::ServiceKind::AppletService);
}

#[cfg(feature = "web")]
#[test]
fn production_descriptor_requires_service_resolution() {
    let edge = test_edge(Arc::new(MemoryAuthoringStore::default()));
    let handler = BridgeAppletHandler::new(
        &edge,
        None,
        Arc::new(DidAuthority::new(edge.config.arkret.trust_domain.clone()).unwrap()),
    )
    .unwrap();
    let error = arkret::AppletHandler::describe(&handler)
        .unwrap_err()
        .to_string();
    assert!(error.contains("service_resolution"), "{error}");
}

#[cfg(feature = "managed-authoring")]
#[test]
fn native_device_transport_accepts_bound_key_and_rejects_service_key_and_other_realm() {
    let edge = test_edge(Arc::new(MemoryAuthoringStore::default()));
    let metadata: arkret_models_applet::AppletManagedDeviceMetadata = serde_json::from_value(json!({
        "actor_id": {"kind":"realm", "realm_actor_id": {"bot_id":"ak:bot:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "realm_id":"ak:realm:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
        "device_id":"ak:device:01904100-0000-7000-8000-000000000003",
        "authorization_event_id":"ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "applet_id":edge.applet_id,
        "effective_scope":{"kind":"realm","realm_id":"ak:realm:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
    })).unwrap();
    crate::managed_device::validate_transport_identity(
        &edge,
        &metadata,
        &ed25519_dalek::SigningKey::from_bytes(&[0x23; 32]),
    )
    .expect("a bound native Device key must be accepted");
    assert!(
        crate::managed_device::validate_transport_identity(
            &edge,
            &metadata,
            &ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]),
        )
        .is_err()
    );
    let mut wrong = metadata;
    wrong.effective_scope = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&arkret::EventId::from_digest(
            DigestSuite::Sha256,
            [99; 32],
        )),
    };
    assert!(
        crate::managed_device::validate_transport_identity(
            &edge,
            &wrong,
            &ed25519_dalek::SigningKey::from_bytes(&[0x23; 32]),
        )
        .is_err()
    );
}

#[cfg(feature = "web")]
#[tokio::test]
async fn management_endpoint_never_subscribes_to_group_events_or_signals() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let handler = BridgeAppletHandler::new(
        &edge,
        None,
        Arc::new(DidAuthority::new(edge.config.arkret.trust_domain.clone()).unwrap()),
    )
    .unwrap();
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let authored = edge
        .author_and_sign(
            &realm,
            "group-content",
            message_intent(&edge, &realm, "private group content"),
        )
        .await
        .unwrap();
    let request = arkret::AppletEventTransactionRequestBody {
        applet_id: edge.applet_id.clone(),
        source_id: edge.station_id.clone(),
        events: vec![authored.into_event()],
        signals: Vec::new(),
    };
    request.validate().unwrap();
    let before = store.0.lock().unwrap().clone();
    assert!(
        arkret::AppletHandler::handle_transaction(
            &handler,
            "group-subscription",
            AppletTransactionRequestBody::Events(request)
        )
        .is_err()
    );
    assert_eq!(*store.0.lock().unwrap(), before);
}

fn ghost_payload(
    edge: &ArkretEdge,
) -> arkret_models_kernel::events_payloads::realm::RealmGhostCreatePayload {
    use arkret_models_kernel::events_payloads::realm::{GhostExternalRef, RealmGhostCreatePayload};
    let grant = arkret::GrantId::from_event_id(
        &arkret::EventId::new("ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
    );
    RealmGhostCreatePayload {
        applet_id: edge.applet_id.clone(),
        authorization_ref: grant,
        external_ref: GhostExternalRef {
            protocol: "slack".into(),
            external_instance_id: "T123".into(),
            external_user_id: "U123".into(),
        },
        display_name: "Alice".into(),
        avatar_blob_ref: None,
    }
}

#[tokio::test]
async fn standing_ghost_grant_carries_the_frozen_service_event_in_a_transaction() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let payload = ghost_payload(&edge);
    let grant = payload.authorization_ref.clone();
    let intent = edge
        .service_intent::<event_spec::RealmGhostCreate>(&realm, payload)
        .unwrap()
        .with_authorization_ref(grant.into());
    let signed = edge
        .author_and_sign(&realm, "slack/T123/U123", intent)
        .await
        .unwrap();
    let tx = edge.service_transaction(&signed).unwrap().unwrap();
    let context = edge.publication_producer_context(&signed).unwrap();
    let verified = arkret::VerifiedSubmission::verify(tx, |_| Ok(context.clone())).unwrap();
    let AppletTransactionRequestBody::Events(batch) = verified.wire() else {
        panic!("expected Event transaction")
    };
    batch.validate().unwrap();
    assert_eq!(batch.source_id, edge.service_actor_id);
    assert_eq!(
        batch.events.as_slice(),
        std::slice::from_ref(signed.event())
    );
    assert_eq!(
        batch.events[0].scope_ref,
        ScopeRef::RealmControl {
            realm_id: realm.clone()
        }
    );
    let reference = arkret::CommittedEventRef {
        event_id: signed.event_id().clone(),
        commit_id: arkret::StreamCommitId::from_digest([1; 32]),
        stream_ref: StreamRef::from_scope(&signed.scope_ref, None).unwrap(),
        stream_position: 0,
    };
    let outcome = AppletTransactionResponseBody::Accepted {
        committed_event_refs: vec![reference.clone()],
        retry_after_ms: None,
    };
    let scope = scope_key(&realm, &signed.actor_id).unwrap();
    assert!(
        edge.journal
            .record_applet_outcome(
                &scope,
                "slack/T123/U123",
                &edge.station_id,
                &outcome,
                Some(&reference)
            )
            .await
            .unwrap()
    );
    let retained = test_edge(store)
        .journal
        .load_operation(&scope, "slack/T123/U123")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.committed, Some(reference));
    assert_eq!(retained.authored.event(), signed.event());
}

fn message_intent(edge: &ArkretEdge, realm: &RealmId, text: &str) -> EventIntent {
    edge.service_intent::<event_spec::MessageCreate>(
        realm,
        arkret::MessageCreatePayload::with_content(
            arkret::StrandId::new("ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9")
                .unwrap(),
            "discussion",
            arkret::ContentBlock::text(text),
        ),
    )
    .unwrap()
    .with_authorization_ref(
        arkret::AuthorizationRef::new(
            arkret::GrantId::from_event_id(
                &arkret::EventId::new("ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                    .unwrap(),
            )
            .to_string(),
        )
        .unwrap(),
    )
}

fn commit_signature() -> DetachedObjectSignature {
    DetachedObjectSignature {
        verification_method: DidUrl::new("did:webvh:z6mkstation:station.example#key-1").unwrap(),
        created_at: "2026-09-16T00:00:00Z".parse().unwrap(),
        signature: Base64UrlString::new("c2lnbmF0dXJl").unwrap(),
    }
}

/// One accepted Realm-stream commit for `event` at `position`.
fn accepted(event: &AuthoredEvent, position: u64) -> AuthoritySubmitResponseBody {
    AuthoritySubmitResponseBody::Accepted {
        status: arkret_wire::AuthorityCommitStatus::Committed,
        commit: StreamCommit {
            commit_id: arkret::StreamCommitId::from_digest([position as u8 + 1; 32]),
            stream_ref: StreamRef::Realm {
                realm_id: event.require_realm_id().unwrap(),
            },
            stream_position: position,
            previous_commit_ref: (position > 0)
                .then(|| arkret::StreamCommitId::from_digest([position as u8; 32])),
            event_ref: event.event_id().clone(),
            governance_generation: 1,
            authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(
                arkret::EventId::from_digest(DigestSuite::Sha256, [7; 32]),
            ),
            committed_at: "2026-09-16T00:00:00Z".parse().unwrap(),
            producer_signer_fact_digest: None,
            signature: commit_signature(),
        },
    }
}

fn rejected(reason: &str) -> AuthoritySubmitResponseBody {
    AuthoritySubmitResponseBody::Rejected {
        status: AuthorityRejectionStatus::Rejected,
        reason_code: reason.to_owned(),
    }
}

fn unavailable(reason: &str) -> AuthoritySubmitResponseBody {
    AuthoritySubmitResponseBody::Rejected {
        status: AuthorityRejectionStatus::RetryableUnavailable,
        reason_code: reason.to_owned(),
    }
}

#[tokio::test]
async fn authoring_freezes_exact_bytes_and_a_restart_replays_them() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let intent = message_intent(&edge, &realm, "first");
    let first = edge
        .author_and_sign(&realm, "delivery-one", intent.clone())
        .await
        .unwrap();
    let bytes = serde_json::to_vec(&first).unwrap();

    // A producer Event carries no predecessor and no position of its own.
    let value = serde_json::to_value(first.event()).unwrap();
    for forbidden in ["prev_refs", "actor_seq", "hlc", "auth_context", "basis"] {
        assert!(value.get(forbidden).is_none(), "{forbidden} must be absent");
    }

    // A second delivery is independent: no single-slot serialization exists
    // once ordering belongs to the Station's commit stream.
    let second = edge
        .author_and_sign(
            &realm,
            "delivery-two",
            message_intent(&edge, &realm, "second"),
        )
        .await
        .unwrap();
    assert_ne!(second.event_id(), first.event_id());

    drop(edge);
    let edge = test_edge(store);
    let retry = edge
        .author_and_sign(&realm, "delivery-one", intent.clone())
        .await
        .unwrap();
    assert_eq!(serde_json::to_vec(&retry).unwrap(), bytes);
    let pending = edge.journal.pending_events().await.unwrap();
    assert_eq!(pending.len(), 2);
    assert!(
        pending
            .iter()
            .any(|event| event.event_id() == first.event_id())
    );

    // The same operation id may not be re-used for different content.
    assert!(
        edge.author_and_sign(
            &realm,
            "delivery-one",
            message_intent(&edge, &realm, "different content")
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn replay_rechecks_indices_and_observes_settlement_after_page_read() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    for text in ["accepted", "rejected", "damaged"] {
        edge.author_and_sign(&realm, text, message_intent(&edge, &realm, text))
            .await
            .unwrap();
    }
    let (page, _) = edge.journal.pending_page(None).await.unwrap();
    assert_eq!(page.len(), 3);
    for item in &page {
        let event = &item.authored;
        let frozen = edge.journal.recheck_pending(item).await.unwrap().unwrap();
        assert_eq!(frozen.authored.event(), event.event());
        if item.operation == "damaged" {
            let key = format!("event/{}", event.event_id());
            store
                .0
                .lock()
                .unwrap()
                .insert(key, serde_json::to_string(&(&item.scope, "other")).unwrap());
            assert!(edge.journal.recheck_pending(item).await.is_err());
            continue;
        }
        let result = if item.operation == "accepted" {
            accepted(event, 0)
        } else {
            rejected("actor_signature_revoked")
        };
        let reference = publication_outcome(event, &result).unwrap();
        assert!(
            edge.journal
                .record_outcome(
                    &item.scope,
                    &item.operation,
                    &edge.station_id,
                    &result,
                    reference.as_ref()
                )
                .await
                .unwrap()
        );
        assert!(edge.journal.recheck_pending(item).await.unwrap().is_none());
        edge.replay_pending(item).await.unwrap();
    }
}

#[tokio::test]
async fn recovery_limits_are_per_station_and_release_on_cancellation() {
    let edge = test_edge(Arc::new(MemoryAuthoringStore::default()));
    let journal = edge.journal.clone();
    let id = arkret::EventId::from_digest(DigestSuite::Sha256, [19; 32]);
    let owner = edge.journal.event_lock(&id).lock_owned().await;
    assert!(journal.event_lock(&id).try_lock_owned().is_err());
    drop(owner);
    assert!(journal.event_lock(&id).try_lock_owned().is_ok());
    let a = &edge.station_id;
    let b = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    let first = journal.station_permit(a).await.unwrap();
    let _second = journal.station_permit(a).await.unwrap();
    let mut delayed = std::pin::pin!(journal.station_permit(a));
    tokio::select! {
        biased;
        _ = &mut delayed => panic!("a third permit escaped the station limit"),
        permit = journal.station_permit(&b) => drop(permit.unwrap()),
    }
    drop(first);
    assert!(delayed.await.is_ok());
}

#[cfg(feature = "db")]
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a disposable, empty PostgreSQL database"
)]
async fn database_replay_pages_use_one_read_per_candidate_and_two_per_nonempty_page() {
    use std::sync::atomic::Ordering;
    #[cfg(feature = "sqlite")]
    let url = ":memory:".to_owned();
    #[cfg(feature = "postgres")]
    let url =
        std::env::var("BRIDGE_REPLAY_TEST_DATABASE_URL").expect("provide an isolated database");
    let db = Arc::new(
        crate::db::DatabaseManager::connect(&crate::config::DatabaseConfig { url, pool_size: 1 })
            .unwrap(),
    );
    let store = Arc::new(crate::authoring::DbAuthoringStore::new(db).unwrap());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let mut inserted = 0;
    for (count, expected) in [(0, 1), (1, 3), (127, 129), (128, 131), (129, 133)] {
        while inserted < count {
            let text = format!("delivery-{inserted:03}");
            edge.author_and_sign(&realm, &text, message_intent(&edge, &realm, &text))
                .await
                .unwrap();
            inserted += 1;
        }
        store.reads.store(0, Ordering::Relaxed);
        let mut cursor = None;
        let mut seen = 0;
        loop {
            let (page, next) = edge.journal.pending_page(cursor).await.unwrap();
            for item in page {
                assert!(edge.journal.recheck_pending(&item).await.unwrap().is_some());
                seen += 1;
            }
            if seen == 128 && next.is_some() {
                assert_eq!(store.reads.load(Ordering::Relaxed), 130);
            }
            if next.is_none() {
                break;
            }
            cursor = next;
        }
        assert_eq!(seen, count);
        let reads = store.reads.load(Ordering::Relaxed);
        eprintln!("pending publications={count} journal reads={reads}");
        assert_eq!(reads, expected);
    }
}

#[tokio::test]
async fn journal_scope_keeps_both_account_station_and_realm() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store);
    let realm_a = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let realm_b = RealmId::new("ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir").unwrap();
    let principal = DidCoreId::new("ak:did_core:web:holder.example").unwrap();
    let account_a = arkret::ActorId::account(arkret::AccountId::new(
        principal.clone(),
        DidCoreId::new("ak:did_core:web:a.example").unwrap(),
    ));
    let account_b = arkret::ActorId::account(arkret::AccountId::new(
        principal,
        DidCoreId::new("ak:did_core:web:b.example").unwrap(),
    ));
    let first = scope_key(&realm_a, &account_a).unwrap();
    let second = scope_key(&realm_a, &account_b).unwrap();
    let third = scope_key(&realm_b, &account_a).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, third);
    assert_ne!(second, third);
    // A partition names storage only; it never implies an order between the
    // publications inside it.
    assert!(
        edge.journal
            .load_operation(&first, "none")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn acceptance_requires_a_commit_that_names_the_exact_event() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store);
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let intent = message_intent(&edge, &realm, "hello");
    let event = edge
        .author_and_sign(&realm, "delivery", intent)
        .await
        .unwrap();

    let good = accepted(&event, 0);
    let committed = publication_outcome(&event, &good).unwrap().unwrap();
    assert_eq!(&committed.event_id, event.event_id());
    assert_eq!(committed.stream_position, 0);
    assert_eq!(
        committed.stream_ref,
        StreamRef::Realm {
            realm_id: realm.clone()
        }
    );

    let AuthoritySubmitResponseBody::Accepted { status, mut commit } = good.clone() else {
        unreachable!("fixture is an acceptance")
    };
    commit.event_ref = arkret::EventId::from_digest(DigestSuite::Sha256, [8; 32]);
    assert!(
        publication_outcome(
            &event,
            &AuthoritySubmitResponseBody::Accepted {
                status,
                commit: commit.clone()
            }
        )
        .is_err()
    );

    // A terminal rejection settles the publication; an unavailable Station
    // settles nothing and keeps the frozen bytes replayable.
    assert!(
        publication_outcome(&event, &rejected("authz_denied"))
            .unwrap()
            .is_none()
    );
    assert!(publication_outcome(&event, &unavailable("station_unavailable")).is_err());

    assert_eq!(edge.journal.pending_events().await.unwrap().len(), 1);
}

#[tokio::test]
async fn station_rejection_settles_without_rewriting_the_frozen_event() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store);
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let intent = message_intent(&edge, &realm, "identical text");
    let key = scope_key(&realm, intent.actor_id()).unwrap();
    let old = edge
        .author_and_sign(&realm, "old-key-delivery", intent)
        .await
        .unwrap();
    let old_bytes = serde_json::to_vec(&old).unwrap();

    let outcome = rejected("actor_signature_revoked");
    assert!(
        edge.journal
            .record_outcome(&key, "old-key-delivery", &edge.station_id, &outcome, None)
            .await
            .unwrap()
    );
    assert!(edge.journal.pending_events().await.unwrap().is_empty());

    // A later authored delivery of the same text has a different canonical
    // identity. Operation ids alone are not part of the Event preimage.
    let later_intent = message_intent(&edge, &realm, "identical text")
        .with_created_at(old.event().created_at + jiff::SignedDuration::from_millis(1));
    let new = edge
        .author_and_sign(&realm, "new-key-delivery", later_intent)
        .await
        .unwrap();
    assert_ne!(new.event_id(), old.event_id());
    assert_eq!(edge.journal.pending_events().await.unwrap().len(), 1);

    // The rejected publication keeps its exact signed bytes for an explicit
    // replay decision.
    assert_eq!(
        serde_json::to_vec(
            &edge
                .retained_publication(&realm, &old.actor_id, "old-key-delivery")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        old_bytes
    );

    // An accepted answer for the old delivery retains its exact committed
    // reference and must not disturb the newer frozen publication.
    assert!(edge.journal.reopen(&key, "old-key-delivery").await.unwrap());
    let accepted_outcome = accepted(&old, 4);
    let committed = publication_outcome(&old, &accepted_outcome).unwrap();
    assert!(
        edge.journal
            .record_outcome(
                &key,
                "old-key-delivery",
                &edge.station_id,
                &accepted_outcome,
                committed.as_ref(),
            )
            .await
            .unwrap()
    );
    let settled = edge
        .journal
        .load_operation(&key, "old-key-delivery")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.committed.unwrap().stream_position, 4);
    assert_eq!(edge.journal.pending_events().await.unwrap()[0], new);
}

#[tokio::test]
async fn durable_engine_failure_prevents_publication_and_restart_retains_original() {
    use crate::file_authoring_store::tests::{FaultBackend, fault_store};
    let backend = FaultBackend::default();
    let store = Arc::new(fault_store(backend.clone()));
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let intent = message_intent(&edge, &realm, "frozen before transport");
    let key = scope_key(&realm, intent.actor_id()).unwrap();
    let original = edge
        .author_and_sign(&realm, "delivery", intent)
        .await
        .unwrap();
    let original_bytes = serde_json::to_vec(&original).unwrap();

    backend.fail_sync();
    assert!(
        edge.journal
            .record_outcome(
                &key,
                "delivery",
                &edge.station_id,
                &rejected("actor_signature_revoked"),
                None
            )
            .await
            .is_err()
    );
    // This is the real public send path. The poisoned storage read returns
    // before the Station request; it never retries from visible RAM pages.
    let error = edge.submit_event(&original).await.unwrap_err();
    assert!(error.to_string().contains("poisoned"));
    assert!(
        edge.retained_publication(&realm, &original.actor_id, "delivery")
            .await
            .is_err()
    );
    drop(edge);
    drop(store);
    backend.power_loss();
    let edge = test_edge(Arc::new(fault_store(backend)));
    let recovered = edge
        .retained_publication(&realm, &original.actor_id, "delivery")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_vec(&recovered).unwrap(), original_bytes);
}

#[tokio::test]
async fn service_signer_never_consumes_another_actor_authority_or_replays_it() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let account = arkret::AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkghost").unwrap(),
        edge.station_id.clone(),
    );
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let payload = arkret::MessageCreatePayload::with_content(
        arkret::StrandId::new("ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9").unwrap(),
        "discussion",
        arkret::ContentBlock::text("forged proxy"),
    );
    let grant = "ak:grant:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    // Even an internally injected proxy cannot bypass the signer gate.
    let intent = TypedEventDraft::<event_spec::MessageCreate>::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        arkret::ActorId::account(account),
        payload,
    )
    .unwrap()
    .with_executed_by(arkret::ActorId::service(edge.service_actor_id.clone()))
    .with_authorization_ref(arkret::AuthorizationRef::new(grant).unwrap())
    .with_applet_id(edge.applet_id.clone())
    .into_intent(arkret::canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now(),
    ))
    .unwrap();
    let mut authored = intent
        .clone()
        .author_with_digest_suite(PRODUCER_DIGEST_SUITE)
        .unwrap();
    sign_event(&mut authored, &edge.signer, SignEventOptions::new()).unwrap();
    let key = scope_key(&realm, intent.actor_id()).unwrap();
    edge.journal
        .freeze(
            &key,
            "forged-proxy",
            &PublicationRecord::new(intent.clone(), authored.clone()),
        )
        .await
        .unwrap();
    let snapshot = store.0.lock().unwrap().clone();
    assert!(
        edge.author_and_sign(&realm, "forged-proxy", intent)
            .await
            .unwrap_err()
            .to_string()
            .contains("Service signer cannot consume")
    );
    assert!(
        edge.submit_event(&authored)
            .await
            .unwrap_err()
            .to_string()
            .contains("Service signer cannot consume")
    );
    assert_eq!(*store.0.lock().unwrap(), snapshot);
}

fn publication_rotation(
    store: Arc<dyn AuthoringStore>,
    reuse_method: bool,
) -> (ArkretEdge, ArkretEdge, arkret_canonical::Timestamp) {
    use arkret::signatures::webvh::{
        ServiceInceptionInput, ServiceRotationInput,
        prepare_applet_service_inception_with_did_key_seed, prepare_service_rotation,
    };
    use rand_chacha::rand_core::SeedableRng as _;
    let at: arkret_canonical::Timestamp = "2026-09-16T00:00:00.000Z".parse().unwrap();
    let endpoint = "https://bridge.example/".parse().unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([200; 32]);
    let inception = prepare_applet_service_inception_with_did_key_seed(
        &mut rng,
        &ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: at,
            did_key_fragment: Some("key-a"),
        },
        &[201; 32],
    )
    .unwrap();
    let did = Did::new(inception.did.clone()).unwrap();
    let service = project_did_to_core_id(&did).unwrap();
    let old_resolution = arkret::identity::build_authenticated_webvh_service_resolution(
        service.clone(),
        arkret::ServiceKind::AppletService.as_str().to_owned(),
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap(),
        vec![inception.log_entry.clone()],
        vec![],
        at + jiff::SignedDuration::from_secs(2),
    )
    .unwrap();
    let fragment = if reuse_method { "key-a" } else { "key-b" };
    let method = DidUrl::new(format!("{did}#{fragment}")).unwrap();
    let next_key = ed25519_dalek::SigningKey::from_bytes(&[202; 32]);
    let mut state = inception.log_entry["state"].clone();
    state["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["id"] != json!(inception.did_key_id));
    state["verificationMethod"].as_array_mut().unwrap().push(json!({
        "id":method,"controller":did,"type":"Multikey",
        "publicKeyMultibase":arkret::canonical::ed25519_pubkey_to_did_key_multibase(next_key.verifying_key().as_bytes())
    }));
    state["assertionMethod"] = json!([method]);
    state["authentication"] = json!([method]);
    let rotation = prepare_service_rotation(&ServiceRotationInput {
        did: did.as_str(),
        previous_entries: std::slice::from_ref(&inception.log_entry),
        state: &state,
        current_update_seed: &inception.next_update_key_seed,
        next_update_public_key_multibase: &arkret::canonical::ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&[203; 32])
                .verifying_key()
                .as_bytes(),
        ),
        version_created_at: at + jiff::SignedDuration::from_secs(10),
    })
    .unwrap();
    let current_resolution = arkret::identity::build_authenticated_webvh_service_resolution(
        service,
        arkret::ServiceKind::AppletService.as_str().to_owned(),
        serde_json::from_value(state).unwrap(),
        vec![inception.log_entry.clone(), rotation.log_entry.clone()],
        vec![],
        at + jiff::SignedDuration::from_secs(20),
    )
    .unwrap();
    let mut old_config = (*test_edge(store.clone()).config).clone();
    old_config.arkret.service_did = did;
    old_config.arkret.signing_key_seed_hex = "c9".repeat(32);
    old_config.arkret.verification_method_fragment = "#key-a".into();
    old_config.arkret.service_resolution = Some(old_resolution);
    let mut current_config = old_config.clone();
    current_config.arkret.signing_key_seed_hex = "ca".repeat(32);
    current_config.arkret.verification_method_fragment = format!("#{fragment}");
    current_config.arkret.service_resolution = Some(current_resolution);
    let old = ArkretEdge::new(Arc::new(old_config), store.clone()).unwrap();
    let current = ArkretEdge::new(Arc::new(current_config), store).unwrap();
    (old, current, at + jiff::SignedDuration::from_secs(1))
}

async fn freeze_publication_at(
    edge: &ArkretEdge,
    realm: &RealmId,
    operation: &str,
    at: arkret_canonical::Timestamp,
) -> AuthoredEvent {
    let intent =
        message_intent(edge, realm, "original response still unobserved").with_created_at(at);
    let mut authored = intent
        .clone()
        .author_with_digest_suite(PRODUCER_DIGEST_SUITE)
        .unwrap();
    sign_event(
        &mut authored,
        &edge.signer,
        SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let key = scope_key(realm, intent.actor_id()).unwrap();
    assert!(
        edge.journal
            .freeze(
                &key,
                operation,
                &PublicationRecord::new(intent, authored.clone())
            )
            .await
            .unwrap()
    );
    authored
}

fn verify_publication_wrappers(edge: &ArkretEdge, authored: &AuthoredEvent) {
    let context = edge.publication_producer_context(authored).unwrap();
    let request = SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
        authored.event().clone(),
    ));
    let bytes = arkret::canonical::canonical_json_bytes(&request).unwrap();
    let verified = arkret::VerifiedSubmission::verify(request, |_| Ok(context.clone())).unwrap();
    assert_eq!(
        arkret::canonical::canonical_json_bytes(verified.wire()).unwrap(),
        bytes
    );
    let request = AppletTransactionRequestBody::Events(arkret::AppletEventTransactionRequestBody {
        applet_id: edge.applet_id.clone(),
        source_id: edge.service_actor_id.clone(),
        events: vec![authored.event().clone()],

        signals: vec![],
    });
    let bytes = arkret::canonical::canonical_json_bytes(&request).unwrap();
    let verified = arkret::VerifiedSubmission::verify(request, |_| Ok(context.clone())).unwrap();
    assert_eq!(
        arkret::canonical::canonical_json_bytes(verified.wire()).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn publication_replay_keeps_original_verified_producer_after_service_key_rotation() {
    for reuse_method in [false, true] {
        let store = Arc::new(MemoryAuthoringStore::default());
        let (old_edge, current_edge, at) = publication_rotation(store, reuse_method);
        let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
        let original = freeze_publication_at(&old_edge, &realm, "response-not-observed", at).await;
        let original_bytes = serde_json::to_vec(&original).unwrap();
        let original_key = old_edge.signer.verifying_key().to_bytes();
        assert_ne!(original_key, current_edge.signer.verifying_key().to_bytes());
        let current_only = arkret::ProducerVerificationContext {
            actor: ActorId::service(current_edge.service_actor_id.clone()),
            verification_method: current_edge.service_verification_method().unwrap(),
            public_key: PublicKeyMaterial::Ed25519Raw {
                bytes: current_edge.signer.verifying_key().to_bytes().to_vec(),
            },
            digest_suite: PRODUCER_DIGEST_SUITE,
        };
        assert!(
            arkret::VerifiedProducerEvent::verify(original.event().clone(), &current_only).is_err()
        );
        drop(old_edge);
        let restored = current_edge
            .retained_publication(&realm, &original.actor_id, "response-not-observed")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(serde_json::to_vec(&restored).unwrap(), original_bytes);
        let historical = current_edge
            .publication_producer_context(&restored)
            .unwrap();
        assert_eq!(historical.public_key.ed25519_bytes().unwrap(), original_key);
        assert_eq!(
            historical.verification_method,
            original
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
        );
        verify_publication_wrappers(&current_edge, &restored);
        assert_eq!(serde_json::to_vec(&restored).unwrap(), original_bytes);
        assert_eq!(
            current_edge.journal.pending_events().await.unwrap(),
            vec![original]
        );
    }
}

#[tokio::test]
async fn publication_replay_rejects_bad_signature_and_non_assertion_method_after_rotation() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let (old_edge, current_edge, at) = publication_rotation(store, false);
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let original = freeze_publication_at(&old_edge, &realm, "unchanged-original", at).await;
    let before = serde_json::to_vec(&original).unwrap();
    let mut bad_signature = original.event().clone();
    let proof = bad_signature.producer_proof.as_mut().unwrap();
    let target = proof.signature.as_mut().expect("producer proof signature");
    let index = target.find("..").map_or(0, |pos| pos + 2);
    let changed = if target.as_bytes()[index] == b'A' {
        "B"
    } else {
        "A"
    };
    target.replace_range(index..index + 1, changed);
    let bad_signature =
        AuthoredEvent::from_verified_with_digest_suite(bad_signature, PRODUCER_DIGEST_SUITE)
            .unwrap();
    let context = current_edge
        .publication_producer_context(&bad_signature)
        .unwrap();
    let request = SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
        bad_signature.into_event(),
    ));
    assert!(arkret::VerifiedSubmission::verify(request, |_| Ok(context.clone())).is_err());
    let mut bad_method = original.event().clone();
    bad_method
        .producer_proof
        .as_mut()
        .unwrap()
        .verification_method =
        DidUrl::new(format!("{}#not-an-assertion", current_edge.service_did)).unwrap();
    let bad_method =
        AuthoredEvent::from_verified_with_digest_suite(bad_method, PRODUCER_DIGEST_SUITE).unwrap();
    assert!(
        current_edge
            .publication_producer_context(&bad_method)
            .is_err()
    );
    let restored = current_edge
        .retained_publication(&realm, &original.actor_id, "unchanged-original")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), before);
    assert_eq!(
        current_edge.journal.pending_events().await.unwrap(),
        vec![original]
    );
}

#[tokio::test]
async fn publication_replay_without_native_history_keeps_own_key_and_fails_closed_on_rotation() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let original = edge
        .author_and_sign(
            &realm,
            "no-public-history",
            message_intent(&edge, &realm, "same trusted current key"),
        )
        .await
        .unwrap();
    verify_publication_wrappers(&edge, &original);
    let mut config = (*edge.config).clone();
    config.arkret.signing_key_seed_hex = "cc".repeat(32);
    let rotated = ArkretEdge::new(Arc::new(config), store).unwrap();
    let context = rotated.publication_producer_context(&original).unwrap();
    assert!(arkret::VerifiedProducerEvent::verify(original.into_event(), &context).is_err());
}
#[tokio::test]
async fn late_rejected_transport_cannot_erase_an_accepted_publication() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = Arc::new(test_edge(store.clone()));
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "late-answer",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let frozen = arkret::canonical::canonical_json_bytes(event.event()).unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    let commit = accepted(&event, 0);
    let reference = publication_outcome(&event, &commit).unwrap().unwrap();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let delayed = {
        let edge = edge.clone();
        let scope = scope.clone();
        tokio::spawn(async move {
            entered.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), released)
                .await
                .expect("journal test release was not delivered")
                .unwrap();
            edge.journal
                .record_outcome(
                    &scope,
                    "late-answer",
                    &edge.station_id,
                    &rejected("capability_denied"),
                    None,
                )
                .await
        })
    };
    match tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await {
        Ok(Ok(())) => {}
        failure => {
            // Dropping this sole sender releases a store worker already
            // waiting in recv_timeout, including on an early test failure.
            drop(release);
            panic!("journal test did not reach its actual CAS gate: {failure:?}");
        }
    }
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "late-answer",
                &edge.station_id,
                &commit,
                Some(&reference)
            )
            .await
            .unwrap()
    );
    let durable = store.0.lock().unwrap().clone();
    release.send(()).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), delayed)
            .await
            .expect("journal test task did not terminate after its gate was released")
            .unwrap()
            .unwrap()
    );
    assert_eq!(
        *store.0.lock().unwrap(),
        durable,
        "late rejection must not rewrite the durable acceptance or replay index"
    );
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "late-answer",
                &edge.station_id,
                &commit,
                Some(&reference)
            )
            .await
            .unwrap()
    );
    assert_eq!(
        *store.0.lock().unwrap(),
        durable,
        "same exact Commit is idempotent"
    );
    let other = accepted(&event, 1);
    let other_ref = publication_outcome(&event, &other).unwrap().unwrap();
    assert_ne!(other_ref, reference);
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "late-answer",
                &edge.station_id,
                &other,
                Some(&other_ref)
            )
            .await
            .is_err()
    );
    assert_eq!(
        *store.0.lock().unwrap(),
        durable,
        "different committed coordinates must fail without writes"
    );
    let retained = edge
        .journal
        .load_operation(&scope, "late-answer")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        edge.accepted_publication_result(&scope, "late-answer", None)
            .await
            .unwrap(),
        Some(reference.clone()),
        "the late rejected caller receives the original durable business result"
    );
    assert_eq!(retained.committed, Some(reference));
    assert_eq!(
        arkret::canonical::canonical_json_bytes(retained.authored.event()).unwrap(),
        frozen
    );
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
    assert_eq!(
        edge.submit_event(&event).await.unwrap(),
        event.event_id().to_string(),
        "the real API returns its already-durable acceptance without another transport"
    );
}

struct JournalCasGateStore {
    inner: MemoryAuthoringStore,
    prefix: &'static str,
    armed: std::sync::atomic::AtomicBool,
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}
impl AuthoringStore for JournalCasGateStore {
    fn load(&self, key: &str) -> Result<Option<String>> {
        self.inner.load(key)
    }
    fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool> {
        if writes
            .iter()
            .any(|(key, value)| key.starts_with(self.prefix) && value.is_some())
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.entered
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("journal test blocking CAS gate was not released");
        }
        self.inner.compare_exchange_batch(expected, writes)
    }
    fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.inner.entries_with_prefix(prefix)
    }
}

#[tokio::test]
async fn concurrent_acceptance_fences_a_reopen_that_read_the_old_rejection() {
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let store = Arc::new(JournalCasGateStore {
        inner: MemoryAuthoringStore::default(),
        prefix: "pending/",
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(released),
    });
    let edge = Arc::new(test_edge(store.clone()));
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "reopen-race",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "reopen-race",
                &edge.station_id,
                &rejected("capability_denied"),
                None
            )
            .await
            .unwrap()
    );
    store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let reopening = {
        let edge = edge.clone();
        let scope = scope.clone();
        tokio::spawn(async move { edge.journal.reopen(&scope, "reopen-race").await })
    };
    // The writer is blocked after loading the rejected result, immediately
    // before its actual durable CAS. Acceptance can now win on the same row.
    match tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await {
        Ok(Ok(())) => {}
        failure => {
            // Dropping this sole sender releases a store worker already
            // waiting in recv_timeout, including on an early test failure.
            drop(release);
            panic!("journal test did not reach its actual CAS gate: {failure:?}");
        }
    }
    let commit = accepted(&event, 0);
    let reference = publication_outcome(&event, &commit).unwrap().unwrap();
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "reopen-race",
                &edge.station_id,
                &commit,
                Some(&reference)
            )
            .await
            .unwrap()
    );
    release.send(()).unwrap();
    assert!(
        !tokio::time::timeout(std::time::Duration::from_secs(5), reopening)
            .await
            .expect("journal test task did not terminate after its gate was released")
            .unwrap()
            .unwrap(),
        "the stale reopen must lose its actual result-row CAS"
    );
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
    let retained = edge
        .journal
        .load_operation(&scope, "reopen-race")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.committed, Some(reference));
    assert_eq!(retained.authored.event(), event.event());
}

#[tokio::test]
async fn different_commit_is_refused_after_losing_its_initial_answer_cas() {
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let store = Arc::new(JournalCasGateStore {
        inner: MemoryAuthoringStore::default(),
        prefix: "result/",
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(released),
    });
    let edge = Arc::new(test_edge(store.clone()));
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "answer-cas-race",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    let original = accepted(&event, 0);
    let original_ref = publication_outcome(&event, &original).unwrap().unwrap();
    let conflicting = accepted(&event, 1);
    let conflicting_ref = publication_outcome(&event, &conflicting).unwrap().unwrap();
    store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let delayed = {
        let edge = edge.clone();
        let scope = scope.clone();
        let conflicting_ref = conflicting_ref.clone();
        tokio::spawn(async move {
            edge.journal
                .record_outcome(
                    &scope,
                    "answer-cas-race",
                    &edge.station_id,
                    &conflicting,
                    Some(&conflicting_ref),
                )
                .await
        })
    };
    // Both calls really read pending. The C' writer is stopped at its
    // actual store CAS while the C writer atomically wins that same row.
    match tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await {
        Ok(Ok(())) => {}
        failure => {
            // Dropping this sole sender releases a store worker already
            // waiting in recv_timeout, including on an early test failure.
            drop(release);
            panic!("journal test did not reach its actual CAS gate: {failure:?}");
        }
    }
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "answer-cas-race",
                &edge.station_id,
                &original,
                Some(&original_ref)
            )
            .await
            .unwrap()
    );
    release.send(()).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), delayed)
            .await
            .expect("journal test task did not terminate after its gate was released")
            .unwrap()
            .is_err()
    );
    assert!(
        edge.accepted_publication_result(&scope, "answer-cas-race", Some(&conflicting_ref))
            .await
            .is_err(),
        "CAS failure cannot turn a different C' into success"
    );
    assert_eq!(
        edge.accepted_publication_result(&scope, "answer-cas-race", Some(&original_ref))
            .await
            .unwrap(),
        Some(original_ref.clone())
    );
    assert_eq!(
        edge.accepted_publication_result(&scope, "answer-cas-race", None)
            .await
            .unwrap(),
        Some(original_ref)
    );
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
    assert_eq!(
        edge.journal
            .load_operation(&scope, "answer-cas-race")
            .await
            .unwrap()
            .unwrap()
            .authored
            .event(),
        event.event()
    );
}

#[tokio::test]
async fn verified_acceptance_retries_its_cas_after_a_late_rejection_wins() {
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let store = Arc::new(JournalCasGateStore {
        inner: MemoryAuthoringStore::default(),
        prefix: "result/",
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(released),
    });
    let edge = Arc::new(test_edge(store.clone()));
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "acceptance-cas-race",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    let commit = accepted(&event, 0);
    let reference = publication_outcome(&event, &commit).unwrap().unwrap();
    store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let accepting = {
        let edge = edge.clone();
        let scope = scope.clone();
        let reference = reference.clone();
        tokio::spawn(async move {
            edge.journal
                .record_outcome(
                    &scope,
                    "acceptance-cas-race",
                    &edge.station_id,
                    &commit,
                    Some(&reference),
                )
                .await
        })
    };
    match tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await {
        Ok(Ok(())) => {}
        failure => {
            // Dropping this sole sender releases a store worker already
            // waiting in recv_timeout, including on an early test failure.
            drop(release);
            panic!("journal test did not reach its actual CAS gate: {failure:?}");
        }
    }
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "acceptance-cas-race",
                &edge.station_id,
                &rejected("capability_denied"),
                None
            )
            .await
            .unwrap()
    );
    release.send(()).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), accepting)
            .await
            .expect("journal test task did not terminate after its gate was released")
            .unwrap()
            .unwrap(),
        "the actual failed C CAS must retry and durably merge C"
    );
    let retained = edge
        .journal
        .load_operation(&scope, "acceptance-cas-race")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.committed, Some(reference));
    assert_eq!(
        retained.observation_count, 2,
        "only the two successful CAS observations are durable"
    );
    assert_eq!(store.entries_with_prefix("observation/").unwrap().len(), 2);
    assert_eq!(retained.authored.event(), event.event());
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
}

#[tokio::test]
async fn late_rejection_loses_its_cas_and_acknowledges_the_durable_acceptance() {
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let store = Arc::new(JournalCasGateStore {
        inner: MemoryAuthoringStore::default(),
        prefix: "result/",
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(released),
    });
    let edge = Arc::new(test_edge(store.clone()));
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "rejection-cas-race",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let rejecting = {
        let edge = edge.clone();
        let scope = scope.clone();
        tokio::spawn(async move {
            edge.journal
                .record_outcome(
                    &scope,
                    "rejection-cas-race",
                    &edge.station_id,
                    &rejected("capability_denied"),
                    None,
                )
                .await
        })
    };
    match tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await {
        Ok(Ok(())) => {}
        failure => {
            // Dropping this sole sender releases a store worker already
            // waiting in recv_timeout, including on an early test failure.
            drop(release);
            panic!("journal test did not reach its actual CAS gate: {failure:?}");
        }
    }
    let commit = accepted(&event, 0);
    let reference = publication_outcome(&event, &commit).unwrap().unwrap();
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "rejection-cas-race",
                &edge.station_id,
                &commit,
                Some(&reference)
            )
            .await
            .unwrap()
    );
    release.send(()).unwrap();
    assert!(
        !tokio::time::timeout(std::time::Duration::from_secs(5), rejecting)
            .await
            .expect("journal test task did not terminate after its gate was released")
            .unwrap()
            .unwrap(),
        "None never retries to overwrite a concurrent acceptance"
    );
    assert_eq!(
        edge.accepted_publication_result(&scope, "rejection-cas-race", None)
            .await
            .unwrap(),
        Some(reference)
    );
    assert_eq!(store.entries_with_prefix("observation/").unwrap().len(), 1);
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
}

#[tokio::test]
async fn explicit_reopen_clears_only_the_terminal_answer_and_restores_restart_pending() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
    let event = edge
        .author_and_sign(
            &realm,
            "reopen-after-loss",
            message_intent(&edge, &realm, "immutable"),
        )
        .await
        .unwrap();
    let scope = scope_key(&realm, &event.actor_id).unwrap();
    assert!(
        edge.journal
            .record_outcome(
                &scope,
                "reopen-after-loss",
                &edge.station_id,
                &rejected("capability_denied"),
                None
            )
            .await
            .unwrap()
    );
    let rejected = edge
        .journal
        .load_operation(&scope, "reopen-after-loss")
        .await
        .unwrap()
        .unwrap();
    let old_observations = store.entries_with_prefix("observation/").unwrap();
    assert!(
        edge.journal
            .reopen(&scope, "reopen-after-loss")
            .await
            .unwrap()
    );
    drop(edge);
    let restored = test_edge(store.clone());
    let pending = restored
        .journal
        .load_operation(&scope, "reopen-after-loss")
        .await
        .unwrap()
        .unwrap();
    assert!(pending.outcome.is_none());
    assert!(pending.committed.is_none());
    assert_eq!(pending.observation_count, rejected.observation_count);
    assert_eq!(
        store.entries_with_prefix("observation/").unwrap(),
        old_observations
    );
    assert_eq!(pending.authored.event(), event.event());
    let recovered = restored.journal.pending_events().await.unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].event(), event.event());
}
