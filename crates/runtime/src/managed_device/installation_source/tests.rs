//! Typed source selection/cut regressions; live installation admission remains
//! covered by the Coland HTTPS runtime drivers, not by this local fixture.
use arkret_models_applet::exact_current_state::{
    CapabilityGrantExactCurrentSelector, CapabilityGrantExactCurrentSelectorKind,
    CurrentCapabilityGrant,
};
use arkret_models_applet::{AppletInstallEffectiveStatus, AppletRegistrationEpochEvidence};
use arkret_models_kernel::governance::grant_constraint::GrantConstraint;
use arkret_test_kit::SignedEventFixtureBuilder;
use arkret_test_kit::authority_objects::signed_commit;
use serde_json::json;

use super::*;

fn fixture() -> (InstallationHint, AppletAuthorityMaterialResponseBody) {
    let now: Timestamp = "2026-10-21T01:00:00.000Z".parse().unwrap();
    let applet: arkret::AppletId = "ak:applet:01964137-0000-7000-8000-000000000081"
        .parse()
        .unwrap();
    let root = arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [31; 32]);
    let realm = arkret::RealmId::from_event_id(&root);
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let signer = arkret_test_kit::seeded_signer(
        "did:web:applet.example".parse().unwrap(),
        arkret::DidUrl::new("did:web:applet.example#admin").unwrap(),
    );
    let service = ActorId::service("ak:did_core:web:applet.example".parse().unwrap());
    let key = SigningKey::from_bytes(&[37; 32]);
    let method = arkret::DidUrl::new("did:web:station.example#authority").unwrap();
    let document = arkret::W3cDidDocument::new(
        "did:key:z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT"
            .parse()
            .unwrap(),
        "key-1",
        "z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT",
    );
    let evidence = AppletRegistrationEpochEvidence::from_did_document(
        &document,
        arkret_models_applet::AppletDidMethodVersionEvidence::versioned(
            "did:key",
            Some("immutable".into()),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let epoch: arkret::Hash = format!("sha256:{}", "4".repeat(64)).parse().unwrap();
    let payload = AppletRegistrationPayload {
        applet_id: applet.clone(),
        service_id: service.signing_principal_id().unwrap().clone(),
        expected_commit_id: None,
        controller_principal_id: service.signing_principal_id().unwrap().clone(),
        base_url: "https://applet.example".into(),
        claimed_profiles: vec![],
        protocols: vec!["slack".into()],
        namespaces: Default::default(),
        receive_events: false,
        receive_signals: false,
        rate_limited: false,
        requested_scopes: vec![],
        registration_epoch: epoch.clone(),
        webhook_signature_policy:
            arkret_models_applet::WebhookSignaturePolicy::http_message_signature(
                arkret::DidUrl::new("did:web:applet.example#admin").unwrap(),
                vec![arkret_models_applet::HttpMessageSignatureAlgorithm::Ed25519],
            ),
        manifest: arkret_models_applet::AppletRegistrationManifest {
            claimed_profiles: vec![],
            limits: Default::default(),
            ghost_policy: Default::default(),
            delegation_policy: Default::default(),
            e2ee_policy: Default::default(),
            widget: None,
            command_catalog: None,
            registration_epoch_evidence: evidence,
        },
        proof: arkret_models_applet::DetachedProof {
            verification_method: arkret::DidUrl::new("did:web:applet.example#admin").unwrap(),
            created_at: now,
            domain: None,
            audience: None,
            signature: arkret_canonical::base64url_encode([1u8; 64]),
        },
    };
    let registration = SignedEventFixtureBuilder::new(
        "ak.applet.registration",
        scope.clone(),
        service.clone(),
        serde_json::to_value(payload).unwrap(),
    )
    .with_created_at(now)
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let registration_commit =
        signed_commit(&method, &key, &registration, 0, None, root.clone(), None).unwrap();
    // The source is a real typed installation grant, not a fabricated join action.
    let body = json!({
        "schema":"ak.schema.capability.v1", "realm_id":realm, "issuer_actor_id":service, "subject":service,
        "actions":["ak.applet.bot.provision"], "resources":[{"kind":"realm","realm_id":realm}],
        "constraints":[GrantConstraint::applet_authority(applet.clone(), service.clone(), epoch.clone())],
        "issued_at":arkret_canonical::format_timestamp_canonical(now),
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":realm,"authority_event_id":root,"authority_generation":"0"}],
    });
    let grant = SignedEventFixtureBuilder::new(
        "ak.capability.grant",
        scope.clone(),
        service,
        json!({"grant":body}),
    )
    .with_created_at(now)
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let commit = signed_commit(
        &method,
        &key,
        &grant,
        1,
        Some(registration_commit.commit_id.clone()),
        root,
        None,
    )
    .unwrap();
    let id = arkret::GrantId::from_event_id(&grant.event_id);
    let mut value = body;
    value["id"] = json!(id);
    value["status"] = json!("active");
    value["authority_depth"] = json!(1);
    value["authority_root_ref"] = value["issuer_authority_refs"][0].clone();
    let row = ExactCurrentStateReadResponseBody::Present {
        carrier_event_ref: None,
        attribution: None,
        governance_generation: 0,
        effective_stream_head: arkret::CommitStreamHead {
            stream_ref: commit.stream_ref.clone(),
            stream_position: 1,
            commit_id: commit.commit_id.clone(),
        },
        current_state: ExactCurrentState::CapabilityGrant(CurrentCapabilityGrant {
            selector: CapabilityGrantExactCurrentSelector {
                kind: CapabilityGrantExactCurrentSelectorKind::CapabilityGrant,
                grant_id: id.clone(),
            },
            revision: arkret::CurrentRevision {
                commit_id: commit.commit_id.clone(),
                stream_position: 1,
            },
            value: serde_json::from_value(value).unwrap(),
        }),
    };
    let hint = InstallationHint {
        effective_scope: scope.clone(),
        outcome: AppletInstallResponseBody {
            install_handle: "actual-install-result".into(),
            applet_id: applet.clone(),
            service_id: "ak:did_core:web:applet.example".parse().unwrap(),
            registration_event_ref: registration.event_id.clone(),
            registration_epoch: epoch.clone(),
            capability_grant_refs: vec![id],
            effective_status: AppletInstallEffectiveStatus::Installed,
        },
    };
    let material = AppletAuthorityMaterialResponseBody {
        applet_id: applet,
        service_id: "ak:did_core:web:applet.example".parse().unwrap(),
        effective_scope: scope,
        current_binding: AppletInstallationCurrentBinding::Active {
            registration_ref: arkret::CommittedEventRef {
                event_id: registration.event_id.clone(),
                commit_id: registration_commit.commit_id.clone(),
                stream_ref: registration_commit.stream_ref.clone(),
                stream_position: 0,
            },
            registration_epoch: epoch,
            service_id: "ak:did_core:web:applet.example".parse().unwrap(),
        },
        registration: Some(
            arkret_models_applet::applet_installation_authority::AppletCommittedEvent {
                event: registration,
                commit: registration_commit,
                producer_device_evidence: None,

                producer_signer_fact: None,
            },
        ),
        grant_events: vec![
            arkret_models_applet::applet_installation_authority::AppletCommittedEvent {
                event: grant,
                commit,
                producer_device_evidence: None,

                producer_signer_fact: None,
            },
        ],
        current_states: vec![row],
    };
    (hint, material)
}

#[test]
fn same_scope_source_ignores_a_business_parent_that_sorts_first() {
    let (hint, material) = fixture();
    let source = &hint.outcome.capability_grant_refs[0];
    let competing = (0..=255)
        .map(|byte| {
            arkret::GrantId::from_event_id(&arkret::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [byte; 32],
            ))
        })
        .find(|candidate| candidate < source)
        .unwrap();
    let mut effective_ids = [source.clone(), competing.clone()];
    effective_ids.sort();
    assert_eq!(
        effective_ids[0], competing,
        "the former first-match path chooses a non-install parent"
    );
    for _ in 0..2 {
        let (request, registration) = source_request(
            hint.outcome.applet_id.as_str(),
            &hint.effective_scope,
            &hint.effective_scope,
            Some(source),
            None,
        )
        .unwrap();
        assert_eq!(request.grant_ids, vec![source.clone()]);
        assert!(registration.is_none());
        assert_eq!(
            source_grants(
                &hint.outcome.applet_id,
                &"ak:did_core:web:applet.example".parse().unwrap(),
                &request,
                &material,
                None
            )
            .unwrap()[0]
                .id,
            *source
        );
        effective_ids.reverse();
    }
}

#[test]
fn installation_hint_is_bound_to_the_actors_realm_and_registration() {
    let (mut hint, _) = fixture();
    let creation_scope = ScopeRef::Realm {
        realm_id: arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [51; 32],
        )),
    };
    let source = hint.outcome.capability_grant_refs[0].clone();
    let applet = hint.outcome.applet_id.clone();
    assert!(
        source_request(
            applet.as_str(),
            &hint.effective_scope,
            &creation_scope,
            Some(&source),
            None
        )
        .is_err()
    );
    assert!(
        source_request(
            applet.as_str(),
            &hint.effective_scope,
            &creation_scope,
            Some(&source),
            Some(&hint)
        )
        .is_err()
    );
    let scope = hint.effective_scope.clone();
    let (request, registration) =
        source_request(applet.as_str(), &scope, &scope, Some(&source), Some(&hint)).unwrap();
    assert_eq!(request.grant_ids, hint.outcome.capability_grant_refs);
    assert_eq!(
        registration,
        Some((
            hint.outcome.registration_event_ref.clone(),
            hint.outcome.registration_epoch.clone()
        ))
    );
    hint.effective_scope = creation_scope;
    assert!(source_request(applet.as_str(), &scope, &scope, Some(&source), Some(&hint)).is_err());
    hint.effective_scope = scope.clone();
    hint.outcome.capability_grant_refs.clear();
    assert!(source_request(applet.as_str(), &scope, &scope, Some(&source), Some(&hint)).is_err());
}

#[test]
fn inactive_missing_wrong_scope_epoch_or_service_material_fails_closed() {
    let (hint, material) = fixture();
    let request = AppletAuthorityMaterialRequestBody {
        effective_scope: hint.effective_scope.clone(),
        grant_ids: hint.outcome.capability_grant_refs.clone(),
    };
    let service = "ak:did_core:web:applet.example".parse().unwrap();
    let verify = |candidate: &AppletAuthorityMaterialResponseBody, epoch: &arkret::Hash| {
        source_grants(
            &hint.outcome.applet_id,
            &service,
            &request,
            candidate,
            Some((&hint.outcome.registration_event_ref, epoch)),
        )
    };
    assert!(verify(&material, &hint.outcome.registration_epoch).is_ok());
    let wrong_epoch = format!("sha256:{}", "5".repeat(64)).parse().unwrap();
    assert!(verify(&material, &wrong_epoch).is_err());
    for mutation in 0..5 {
        let mut changed = material.clone();
        match mutation {
            0 => changed.current_binding = AppletInstallationCurrentBinding::Inactive,
            1 => changed.grant_events.clear(),
            2 => changed.current_states.clear(),
            3 => {
                changed.effective_scope = ScopeRef::Realm {
                    realm_id: arkret::RealmId::from_event_id(&arkret::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [52; 32],
                    )),
                }
            }
            _ => {
                if let AppletInstallationCurrentBinding::Active { service_id, .. } =
                    &mut changed.current_binding
                {
                    *service_id = "ak:did_core:web:foreign.example".parse().unwrap();
                }
            }
        }
        assert!(
            verify(&changed, &hint.outcome.registration_epoch).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn replacement_service_never_reuses_the_creation_services_installation_source() {
    let (hint, _) = fixture();
    assert!(
        source_request(
            hint.outcome.applet_id.as_str(),
            &hint.effective_scope,
            &hint.effective_scope,
            None,
            None
        )
        .is_err()
    );
    let (request, registration) = source_request(
        hint.outcome.applet_id.as_str(),
        &hint.effective_scope,
        &hint.effective_scope,
        None,
        Some(&hint),
    )
    .unwrap();
    assert_eq!(request.grant_ids, hint.outcome.capability_grant_refs);
    assert_eq!(registration.unwrap().0, hint.outcome.registration_event_ref);
    let other = "ak:did_core:web:other-service.example".parse().unwrap();
    assert_ne!(
        hint_key(
            hint.outcome.applet_id.as_str(),
            &hint.outcome.service_id,
            &hint.effective_scope
        )
        .unwrap(),
        hint_key(
            hint.outcome.applet_id.as_str(),
            &other,
            &hint.effective_scope
        )
        .unwrap()
    );
}

#[test]
fn service_authoring_requires_complete_unique_current_installation_grants() {
    use arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus;
    let (hint, mut material) = fixture();
    let outcome = &hint.outcome;
    let mut request = AppletAuthorityMaterialRequestBody {
        effective_scope: hint.effective_scope,
        grant_ids: outcome.capability_grant_refs.clone(),
    };
    let verify = |query: &AppletAuthorityMaterialRequestBody,
                  evidence: &AppletAuthorityMaterialResponseBody| {
        source_grants(
            &outcome.applet_id,
            &outcome.service_id,
            query,
            evidence,
            Some((&outcome.registration_event_ref, &outcome.registration_epoch)),
        )
    };
    let grants = verify(&request, &material).unwrap();
    assert_eq!(grants[0].id, outcome.capability_grant_refs[0]);
    request.grant_ids.push(grants[0].id.clone());
    assert!(verify(&request, &material).is_err());
    request.grant_ids[1] = arkret::GrantId::from_event_id(&arkret::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [56; 32],
    ));
    assert!(verify(&request, &material).is_err());
    request.grant_ids.pop();
    for status in [
        CapabilityGrantStatus::Revoked,
        CapabilityGrantStatus::Relinquished,
    ] {
        let ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::CapabilityGrant(row),
            ..
        } = &mut material.current_states[0]
        else {
            unreachable!()
        };
        row.value.status = status;
        assert!(verify(&request, &material).is_err());
    }
}

#[test]
fn service_candidates_observe_the_inclusive_start_and_exclusive_expiry() {
    use arkret_models_kernel::governance::grant_constraint::{
        GrantConstraintEffect, GrantConstraintKind,
    };
    let (_, material) = fixture();
    let ExactCurrentStateReadResponseBody::Present {
        current_state: ExactCurrentState::CapabilityGrant(row),
        ..
    } = &material.current_states[0]
    else {
        unreachable!()
    };
    let mut grant = row.value.clone();
    let mut window =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    let start: Timestamp = "2026-10-21T01:00:00.000Z".parse().unwrap();
    let end: Timestamp = "2026-10-21T02:00:00.000Z".parse().unwrap();
    window.not_before = Some(start);
    window.expires_at = Some(end);
    grant.constraints.as_option_mut().unwrap().push(window);
    assert!(!crate::installation_grant::active_at(
        &grant,
        "2026-10-21T00:59:59.999Z".parse().unwrap()
    ));
    assert!(crate::installation_grant::active_at(&grant, start));
    assert!(!crate::installation_grant::active_at(&grant, end));
}
