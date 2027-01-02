//! Local reader fixture. Only the shutdown boundary is exercised here.
//! No Station admission or real recipient queue is inferred from the fixture.
use arkret::identity::{
    RealmAuthorityFreshness, RealmAuthorityKeyMap, verify_realm_authority_bundle,
};
use arkret_models_discovery::{ServiceDescribe, TransportBinding};
use arkret_models_kernel::events_payloads::realm::{
    RealmCreatePayload, RealmGenesis, RealmPurpose,
};
use arkret_test_kit::authority_objects::signed_commit;
use arkret_test_kit::service_identity::ServiceIdentityFixture;
use arkret_test_kit::{SignedEventFixtureBuilder, seeded_signer, subjects};
use arkret_wire::{
    Base64UrlString, CommitStreamHead, RealmAuthorityBundle, RealmAuthorityCurrentAssertion,
};
use jiff::SignedDuration;

use super::*;

impl ManagedDeviceReader {
    pub(in crate::managed_device) fn lifecycle_fixture() -> (ManagedDevice, Self) {
        let base = url::Url::parse("https://station.example/").unwrap();
        let now = Timestamp::now();
        let before = now - SignedDuration::from_mins(1);
        let station =
            ServiceIdentityFixture::webvh(&base, 743, [43; 32], "signing-1", before, now).unwrap();
        let domain = arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap();
        let genesis = RealmGenesis::new(
            RealmPurpose::Collaboration,
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            domain.clone(),
            arkret_wire::SecurityClass::Standard,
            station.service_id.clone(),
            arkret_wire::JoinRule::Invite,
            arkret_wire::HistoryAccess::SinceJoin,
            arkret_wire::Discoverability::Listed,
            None,
            None,
        )
        .unwrap();
        let event = SignedEventFixtureBuilder::new(
            arkret_wire::EventKind::RealmCreate.as_str(),
            ScopeRef::RealmGenesis,
            ActorId::account(subjects::alice_account_id()),
            RealmCreatePayload::new(genesis).to_value().unwrap(),
        )
        .with_created_at(now)
        .sign_verifiable(&seeded_signer(
            subjects::alice_did(),
            subjects::alice_verification_method(),
        ))
        .unwrap()
        .expect_verifiable();
        let commit = signed_commit(
            &station.verification_method,
            &station.signing_key,
            &event,
            0,
            None,
            event.event_id.clone(),
            None,
        )
        .unwrap();
        let realm = event.require_realm_id().unwrap();
        let nonce = Base64UrlString::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let mut assertion = RealmAuthorityCurrentAssertion {
            realm_id: realm.clone(),
            current_generation: 0,
            current_service_id: station.service_id.clone(),
            last_handoff_ref: None,
            realm_stream_head: CommitStreamHead {
                stream_ref: commit.stream_ref.clone(),
                stream_position: 0,
                commit_id: commit.commit_id.clone(),
            },
            nonce: nonce.clone(),
            expires_at: now + SignedDuration::from_secs(60),
            signature: commit.signature.clone(),
        };
        assertion.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::unsigned_value(&assertion, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            station.verification_method.clone(),
            now,
            &station.signing_key,
        )
        .unwrap();
        let actor_id = ActorId::realm(
            arkret_wire::RealmActorId::new(
                realm.clone(),
                arkret_wire::BotId::from_event_id(&event.event_id),
            )
            .unwrap(),
        );
        let bundle = RealmAuthorityBundle {
            genesis_event: event,
            genesis_commit: commit.clone(),
            producer_signer_fact: None,
            authority_transitions: vec![],
            current_route_record: station.resolution.clone(),
            current_assertion: assertion,
        };
        let keys = RealmAuthorityKeyMap::new().with_key(
            &station.verification_method,
            PublicKeyMaterial::Ed25519Raw {
                bytes: station.signing_key.verifying_key().to_bytes().to_vec(),
            },
        );
        let authority = verify_realm_authority_bundle(
            &bundle,
            &RealmAuthorityFreshness::new(now, nonce),
            &keys,
        )
        .unwrap();
        let mut description = ServiceDescribe::development(
            station
                .resolution
                .normalized_did_document
                .to_w3c()
                .unwrap()
                .id,
            domain,
            arkret_wire::ServiceKind::Station,
            vec![],
            vec![TransportBinding::HttpJson {
                base_url: base.to_string(),
                extension_profile_required: (),
            }],
        );
        let projection = station.resolution.projection().unwrap();
        description.service_resolution.method_history_head = projection.method_history_head;
        description.service_resolution.version_id = projection.version_id;
        let binding = OwnStationDeviceBinding::from_description(&base, &description).unwrap();
        let key = SigningKey::from_bytes(&[123; 32]);
        let metadata = AppletManagedDeviceMetadata {
            actor_id,
            device_id: subjects::alice_device_id(),
            authorization_event_id: commit.event_ref.clone(),
            applet_id: arkret_wire::AppletId::new("ak:applet:01964137-0000-7000-8000-000000000123")
                .unwrap(),
            effective_scope: ScopeRef::Realm { realm_id: realm },
        };
        let context = OwnStationDeviceSnapshot::new(
            binding,
            &authority,
            &metadata,
            key.verifying_key().to_bytes(),
            before,
            now + SignedDuration::from_mins(5),
            0,
            OwnStationDeviceInstance::default(),
        )
        .unwrap();
        let fingerprint =
            arkret::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
        let did = Did::new(format!("did:key:{fingerprint}")).unwrap();
        let method = arkret::DidUrl::new(format!("{did}#{fingerprint}")).unwrap();
        let client = Client::new(base)
            .unwrap()
            .with_managed_device_http_signer(
                metadata.clone(),
                station.service_id.clone(),
                arkret::http_client::HttpMessageSigner::new(method.to_string(), key.clone()),
            )
            .unwrap();
        let route = crate::realm_governance::RealmRoute {
            authority,
            keys,
            client: client.clone(),
            resolution: station.resolution,
            bundle,
        };
        let device = ManagedDevice {
            actor_id: metadata.actor_id,
            device_id: metadata.device_id,
            authorization_event_id: metadata.authorization_event_id,
            authorization_commit: commit,
            governance_generation: 0,
            governance_station: station.service_id,
            consume_route: route.into(),
            client: client.clone(),
            signer: Ed25519PayloadSigner::new(key, did, method),
            operation_id: "reader-restart".into(),
            effective_scope: metadata.effective_scope,
        };
        let source = Arc::new(DeviceReadSource {
            context,
            active: AtomicBool::new(true),
        });
        let client = OwnStationDeviceClient::new(client, source.clone()).unwrap();
        (device, Self { client, source })
    }
}
