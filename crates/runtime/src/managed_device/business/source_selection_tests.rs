use arkret::WireResourceSelector;

use super::*;

#[test]
fn terminal_parent_requires_one_exact_registered_scope_resource() {
    let realm = arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [61; 32],
    ));
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let other = arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [63; 32],
    ));
    let fixture: CapabilityGrant = serde_json::from_value(serde_json::json!({
        "id":arkret::GrantId::from_event_id(&arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[64;32])),
        "schema":"ak.schema.capability.v1", "realm_id":realm,
        "issuer_actor_id":ActorId::service("ak:did_core:web:applet.example".parse().unwrap()),
        "subject":ActorId::service("ak:did_core:web:applet.example".parse().unwrap()),
        "actions":["ak.message.create"], "resources":[WireResourceSelector::realm(other.clone())],
        "constraints":[], "issued_at":"2026-10-21T01:00:00.000Z", "status":"active",
        "authority_depth":1,
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":realm,"authority_generation":"0",
            "authority_event_id":arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[66;32])}],
        "authority_root_ref":{"kind":"realm_root","realm_id":realm,"authority_generation":"0",
            "authority_event_id":arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[66;32])},
    })).unwrap();
    assert!(!parent_scope_candidate(&fixture, &scope));
    let mut grants = [fixture.clone(), fixture.clone()];
    grants[1].resources = vec![WireResourceSelector::realm(realm.clone())];
    assert!(std::ptr::eq(
        grants
            .iter()
            .find(|grant| parent_scope_candidate(grant, &scope))
            .unwrap(),
        &grants[1]
    ));
    let mut narrowed = fixture.clone();
    narrowed.resources = vec![WireResourceSelector::strand(
        realm.clone(),
        arkret::StrandId::from_event_id(&arkret::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [65; 32],
        )),
    )];
    assert!(
        !parent_scope_candidate(&narrowed, &scope),
        "the finite terminal-child profile requires a canonical scope, not object ancestry"
    );
    narrowed.resources = vec![WireResourceSelector::realm(realm.clone())];
    assert!(parent_scope_candidate(&narrowed, &scope));
    narrowed.resources[0] = WireResourceSelector::all_spaces(realm.clone());
    assert!(
        serde_json::from_value::<WireResourceSelector>(
            serde_json::json!({"kind":"realm","realm_id":realm,"match_scope":"realm_wide"})
        )
        .is_err()
    );
    assert!(!parent_scope_candidate(&narrowed, &scope));
    let realm_scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    narrowed.resources = vec![WireResourceSelector::realm(realm.clone())];
    assert!(parent_scope_candidate(&narrowed, &realm_scope));
    narrowed
        .resources
        .push(WireResourceSelector::realm(realm.clone()));
    assert!(!parent_scope_candidate(&narrowed, &realm_scope));
    assert!(!parent_scope_candidate(&fixture, &realm_scope));
}

#[test]
fn realm_self_join_payload_binds_realm_id_and_rejects_mismatched_scope() {
    let realm = arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [71; 32],
    ));
    let other_realm = arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [72; 32],
    ));
    let did = arkret::Did::new("did:webvh:zRealmActorFixture:realm.example").unwrap();
    let principal = arkret::project_did_to_core_id(&did).unwrap();
    let device = arkret::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000007").unwrap();
    let method = arkret::DidUrl::new(format!("{did}#{device}")).unwrap();
    let actor = ActorId::realm(arkret::RealmActorId::new(realm.clone(), principal).unwrap());
    let payload = arkret::MembershipPayload::join_realm(realm.clone(), actor.clone());
    let draft = TypedEventDraft::<event_spec::MemberState>::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        actor.clone(),
        payload.clone(),
    )
    .unwrap();
    let mut authored = draft
        .author_with_digest_suite(
            arkret_canonical::Timestamp::now(),
            crate::PRODUCER_DIGEST_SUITE,
        )
        .unwrap();
    let signer = arkret::signatures::Ed25519PayloadSigner::new(
        ed25519_dalek::SigningKey::from_bytes(&[73; 32]),
        did,
        method,
    );
    let created_at = authored.created_at;
    arkret::signatures::sign_event(
        &mut authored,
        &signer,
        arkret::signatures::SignEventOptions::new().with_created_at(created_at),
    )
    .unwrap();
    arkret_event_draft::validate_event_for_submit(authored.event()).unwrap();
    assert_eq!(
        authored.event().payload.get("realm_id"),
        Some(&serde_json::json!(realm))
    );

    // Non-Realm scopes and cross-Realm actors are rejected before signing.
    assert!(
        TypedEventDraft::<event_spec::MemberState>::new(
            ScopeRef::RealmControl {
                realm_id: realm.clone(),
            },
            actor.clone(),
            payload.clone(),
        )
        .is_err()
    );
    assert!(
        TypedEventDraft::<event_spec::MemberState>::new(
            ScopeRef::Realm {
                realm_id: other_realm,
            },
            actor.clone(),
            payload,
        )
        .is_err()
    );

    // Even a freshly signed raw legacy event missing `realm_id` fails `validate_event_for_submit`.
    let mut legacy_raw = authored.event().clone();
    legacy_raw.producer_proof = None;
    legacy_raw.payload.remove("realm_id");
    let mut legacy_authored =
        arkret::AuthoredEvent::finalize_with_digest_suite(legacy_raw, crate::PRODUCER_DIGEST_SUITE)
            .unwrap();
    arkret::signatures::sign_event(
        &mut legacy_authored,
        &signer,
        arkret::signatures::SignEventOptions::new().with_created_at(created_at),
    )
    .unwrap();
    assert!(arkret_event_draft::validate_event_for_submit(legacy_authored.event()).is_err());
}
