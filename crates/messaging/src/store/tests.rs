use std::sync::Arc;

use arkret::AppletId;
use arkret_bridge_runtime::DatabaseConfig;

use super::*;

pub(super) fn sqlite_store(name: &str) -> Result<MessageStore> {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "arkret-bridge-messaging-{name}-{}-{}.sqlite",
        std::process::id(),
        arkret_canonical::Timestamp::now().as_nanosecond()
    ));
    let db = DatabaseManager::connect(&DatabaseConfig {
        url: format!("sqlite://{}", path.display()),
        pool_size: 1,
    })?;
    MessageStore::new(Arc::new(db), "teams".into(), "tenant".into())
}

#[test]
fn confirmed_retry_and_receipt_survive_reopen() {
    let store = sqlite_store("delivery").unwrap();
    let channel = MessageChannel::new("teams".into(), "tenant".into(), "channel").unwrap();
    store.db.block_on(async {
        let claim = || store.claim_outbound(&channel, "event", "realm", "sender", None);
        assert!(matches!(claim().await.unwrap(), Claim::Send(1)));
        store
            .complete_outbound(&channel, "event", 1, "retry", None)
            .await
            .unwrap();
        assert!(matches!(claim().await.unwrap(), Claim::Send(2)));
        store
            .complete_outbound(&channel, "event", 2, "accepted", Some("receipt"))
            .await
            .unwrap();
    });
    let restored = MessageStore::new(
        store.db.clone(),
        store.protocol.clone(),
        store.instance_id.clone(),
    )
    .unwrap();
    assert!(
        matches!(restored.db.block_on(restored.claim_outbound(&channel,"event","realm","sender",None)).unwrap(),Claim::Accepted(id) if id=="receipt")
    );
}

#[test]
fn app_message_for_event_preserves_channel_and_message_id() {
    let store = sqlite_store("message-target").unwrap();
    let channel = MessageChannel::new("discord".into(), "workspace".into(), "123456").unwrap();
    let other = MessageChannel::new("discord".into(), "other".into(), "123456").unwrap();
    let event = "ak:event:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY";
    let realm = "ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO";
    for _ in 0..2 {
        store
            .record_message(
                &channel,
                &crate::AppMessageRef::Single("9876".into()),
                "sender-1",
                event,
                realm,
                None,
            )
            .unwrap();
    }
    let mapping = store
        .app_message_for_event(&channel, realm, event)
        .unwrap()
        .unwrap();
    assert_eq!(mapping.app_channel_id, "123456");
    assert_eq!(mapping.app_message_id, "9876");
    let target_channel = store
        .db
        .block_on(store.unique_target_channel("discord", "workspace", "9876"))
        .unwrap();
    assert_eq!(target_channel.as_deref(), Some("123456"));
    assert!(
        store
            .app_message_for_event(&other, realm, event)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .event_for_channel_message(&channel, "9876", "sender-1")
            .unwrap()
            .as_deref(),
        Some(event)
    );
}

#[test]
fn separate_channels_share_a_realm_and_route_by_strand() {
    let store = sqlite_store("multiple-portals").unwrap();
    let (_, realm, ..) = identity(9);
    for (channel, strand) in [("a", "one"), ("b", "two")] {
        store
            .upsert_channel_realm(channel, realm.as_str(), Some(channel))
            .unwrap();
        store
            .set_channel_portal_strand(channel, realm.as_str(), strand)
            .unwrap();
        assert_eq!(
            store
                .channel_by_realm_or_alias(channel)
                .unwrap()
                .unwrap()
                .portal_strand_id
                .as_deref(),
            Some(strand)
        );
    }
    assert_eq!(store.channels_for_realm(realm.as_str()).unwrap().len(), 2);
    assert!(
        store
            .channel_by_realm_or_alias(realm.as_str())
            .unwrap()
            .is_none()
    );
}

#[test]
fn ghost_provision_preparation_preserves_first_signed_bytes() {
    let store = sqlite_store("ghost-provision").unwrap();
    assert_eq!(store.prepared_ghost_provision("tuple-1").unwrap(), None);
    assert_eq!(
        store
            .prepare_ghost_provision("tuple-1", "{\"event\":\"first\"}")
            .unwrap(),
        "{\"event\":\"first\"}"
    );
    assert_eq!(
        store
            .prepare_ghost_provision("tuple-1", "{\"event\":\"different\"}")
            .unwrap(),
        "{\"event\":\"first\"}"
    );
    assert_eq!(
        store
            .prepared_ghost_provision("tuple-1")
            .unwrap()
            .as_deref(),
        Some("{\"event\":\"first\"}")
    );
}

fn identity(seed: u8) -> (AppletId, RealmId, GhostActorId, CommittedEventRef) {
    let applet = AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001").unwrap();
    let realm = RealmId::from_event_id(&arkret::EventId::from_digest(
        arkret::DigestSuite::Sha256,
        [seed; 32],
    ));
    let creation = CommittedEventRef {
        event_id: arkret::EventId::from_digest(
            arkret::DigestSuite::Sha256,
            [seed.wrapping_add(10); 32],
        ),
        commit_id: arkret::StreamCommitId::from_digest([4; 32]),
        stream_ref: arkret::StreamRef::RealmControl {
            realm_id: realm.clone(),
        },
        stream_position: 0,
    };
    use arkret_wire::RealmGhostId;
    let actor = GhostActorId::new(RealmGhostId::from_creation(
        realm.clone(),
        &creation.event_id,
    ));
    (applet, realm, actor, creation)
}

#[test]
fn ghost_mapping_is_realm_scoped_and_can_be_restored_from_lookup() {
    let store = sqlite_store("ghost-realm-isolation").unwrap();
    for seed in [1, 2] {
        let (_, realm, actor, creation) = identity(seed);
        let known = (seed == 1).then_some(&creation);
        store
            .upsert_user(&realm, "p", "t", "same-user", &actor, known, Some("name"))
            .unwrap();
        let reopened = MessageStore::new(
            store.db.clone(),
            store.protocol.clone(),
            store.instance_id.clone(),
        )
        .unwrap();
        let mapping = reopened
            .ghost_actor_for_app_user(&realm, "p", "t", "same-user")
            .unwrap()
            .unwrap();
        assert_eq!(mapping.arkret_actor_id, actor);
        assert_eq!(mapping.creation_ref.as_ref(), known);
    }
}

#[test]
fn persisted_creation_cannot_change_realms() {
    let store = sqlite_store("ghost-invalid-creation").unwrap();
    let (_, realm, actor, creation) = identity(1);
    store
        .upsert_user(&realm, "p", "t", "user", &actor, Some(&creation), None)
        .unwrap();
    store.db.block_on(async {
        let mut conn = store.db.queries();
        diesel::update(schema::user_mappings::table)
            .set(
                schema::user_mappings::creation_ref
                    .eq(serde_json::to_string(&identity(2).3).unwrap()),
            )
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
    });
    assert!(
        store
            .ghost_actor_for_app_user(&realm, "p", "t", "user")
            .is_err()
    );
}

#[test]
fn album_replay_preserves_order_and_each_reply_target() {
    let db = sqlite_store("album").unwrap().db;
    let store = MessageStore::new(db, "telegram".into(), "tenant".into()).unwrap();
    let channel = MessageChannel::new("telegram".into(), "tenant".into(), "123").unwrap();
    let (_, realm, ..) = identity(9);
    let realm = realm.as_str();
    let event = "ak:event:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY";
    store.upsert_channel_realm("123", realm, None).unwrap();
    let album = crate::AppMessageRef::Media(vec!["91".into(), "82".into()]);
    for _ in 0..2 {
        store
            .record_message(&channel, &album, "sender", event, realm, None)
            .unwrap();
    }
    let rows = store
        .db
        .block_on(store.mutation_target(realm, event))
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.app_message_id.as_str())
            .collect::<Vec<_>>(),
        ["91", "82"]
    );
    for row in rows {
        assert!(row.media_caption);
        assert_eq!(
            store
                .event_for_channel_message_target(&channel, realm, &row.app_message_id)
                .unwrap()
                .as_deref(),
            Some(event)
        );
    }
}
