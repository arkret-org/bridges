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
    let creation = arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [73; 32]);
    let public = ed25519_dalek::SigningKey::from_bytes(&[73; 32]).verifying_key();
    let fingerprint = arkret::ed25519_pubkey_to_did_key_multibase(public.as_bytes());
    let did = arkret::Did::new(format!("did:key:{fingerprint}")).unwrap();
    let method = arkret::DidUrl::new(format!("{did}#{fingerprint}")).unwrap();
    let actor = ActorId::realm(arkret::RealmActorId::from_creation(
        realm.clone(),
        &creation,
    ));
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let join = RealmJoin::new(&actor, &scope).unwrap();
    let payload = join.body.clone();
    let other_scope = ScopeRef::Realm {
        realm_id: other_realm.clone(),
    };
    assert!(RealmJoin::new(&actor, &other_scope).is_err());
    assert!(
        RealmJoin::new(
            &actor,
            &ScopeRef::RealmControl {
                realm_id: realm.clone()
            }
        )
        .is_err()
    );
    let other_actor = ActorId::realm(arkret::RealmActorId::from_creation(
        other_realm.clone(),
        &creation,
    ));
    assert_ne!(
        join.digest,
        RealmJoin::new(&other_actor, &other_scope).unwrap().digest
    );
    assert_eq!(
        join.digest,
        canonical_sha256(&(&actor, &realm, "realm-self-join")).unwrap()
    );
    let applet = arkret::AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap();
    let draft = TypedEventDraft::<event_spec::MemberState>::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        actor.clone(),
        payload.clone(),
    )
    .unwrap()
    .with_applet_id(applet.clone())
    .with_authorization_ref(
        arkret::GrantId::from_event_id(&arkret::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [74; 32],
        ))
        .into(),
    );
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
    assert!(join.matches(authored.event(), &applet));
    let mut wrong_member = authored.event().clone();
    wrong_member
        .payload
        .insert("member_actor_id".into(), serde_json::json!(other_actor));
    assert!(!join.matches(&wrong_member, &applet));
    let mut wrong_kind = authored.event().clone();
    wrong_kind.kind = arkret::EventKind::MessageCreate;
    assert!(!join.matches(&wrong_kind, &applet));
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
    assert!(!join.matches(legacy_authored.event(), &applet));
}

#[test]
fn gateway_requires_current_executor_and_explicit_channel_and_strand() {
    let applet = arkret::AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap();
    let event =
        |seed| arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let realm = arkret::RealmId::from_event_id(&event(31));
    let gateway = ActorId::realm(arkret::RealmActorId::from_creation(realm, &event(32)));
    let service = ActorId::service("ak:did_core:web:applet.example".parse().unwrap());
    let channel = GhostChannelBinding {
        protocol: "slack".into(),
        external_instance_id: "team".into(),
        external_location_id: "channel".into(),
        strand_id: arkret::StrandId::from_event_id(&event(32)),
    };
    let mut grant = GrantConstraint::new(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    );
    grant.constraint_subkind = Some(GrantConstraintSubkind::AppletAuthority);
    grant.applet_id = Some(applet.clone());
    grant.executed_by = Some(gateway.clone());
    grant.registration_epoch = Some(format!("sha256:{}", "4".repeat(64)).parse().unwrap());
    let permitted = |grant: &GrantConstraint, actor: &ActorId, binding: &GhostChannelBinding| {
        applet_authority_permits(grant, &applet, actor, "ak.message.create", Some(binding))
    };
    assert!(!permitted(&grant, &gateway, &channel));
    grant.allowed_channel_bindings = Some(vec![channel.clone()]);
    assert!(permitted(&grant, &gateway, &channel));
    assert!(!permitted(&grant, &service, &channel));
    let mut other = channel.clone();
    other.external_location_id = "other".into();
    assert!(!permitted(&grant, &gateway, &other));
    other = channel.clone();
    other.strand_id = arkret::StrandId::from_event_id(&event(33));
    assert!(!permitted(&grant, &gateway, &other));
    grant.registration_epoch = None;
    assert!(!permitted(&grant, &gateway, &channel));
}
