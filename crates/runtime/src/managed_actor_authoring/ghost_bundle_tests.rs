use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret::canonical::DigestSuite;
use arkret::webvh::{RealmActorInceptionInput, prepare_realm_actor_inception};
use arkret::{AppletDidMethodVersionEvidence, AppletRegistrationEpochEvidence, W3cDidDocument};
use arkret_canonical::Timestamp;
use arkret_signatures::Ed25519PayloadSigner;
use arkret_wire::{DidUrl, EventId, GrantId, RealmId, TrustDomainId};

use super::*;
use crate::AuthoringStore as _;

#[derive(Default)]
pub(super) struct RecordingAuthoringStore(Mutex<BTreeMap<String, String>>);

impl runtime::AuthoringStore for RecordingAuthoringStore {
    fn load(&self, key: &str) -> Result<Option<String>> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }

    fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool> {
        let mut rows = self.0.lock().unwrap();
        if expected
            .iter()
            .any(|(key, value)| rows.get(key) != value.as_ref())
        {
            return Ok(false);
        }
        for (key, value) in writes {
            if let Some(value) = value {
                rows.insert(key.clone(), value.clone());
            } else {
                rows.remove(key);
            }
        }
        Ok(true)
    }

    fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }
}

const STATION_DID: &str = "did:webvh:zstationscid:station.example";
const SERVICE_DID: &str = "did:webvh:zservicescid:applet.example";

fn issued_at() -> Timestamp {
    arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 17, 0, 0, 0).unwrap()
}

fn did(value: &str) -> Did {
    Did::new(value.to_owned()).unwrap()
}

fn core_id(value: &str) -> DidCoreId {
    project_did_to_core_id(&did(value)).unwrap()
}

fn signer(seed: u8, subject: &str) -> Ed25519PayloadSigner {
    Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[seed; 32]),
        did(subject),
        DidUrl::new(format!("{subject}#key-1")).unwrap(),
    )
}

fn event_id(byte: u8) -> EventId {
    EventId::from_digest(DigestSuite::Sha256, [byte; 32])
}

fn realm_id() -> RealmId {
    RealmId::from_event_id(&event_id(0x21))
}

fn registration_ref() -> EventId {
    event_id(0x44)
}

fn trust_domain() -> TrustDomainId {
    TrustDomainId::new("ak:trust_domain:station.example").unwrap()
}

pub(super) fn edge(store: Arc<dyn runtime::AuthoringStore>) -> runtime::ArkretEdge {
    let config: runtime::Config = serde_json::from_value(json!({
        "bridge": {"bridge_id": "ghost-preparation-test"},
        "arkret": {
            "server_url": "https://station.example",
            "service_did": SERVICE_DID,
            "trust_domain": trust_domain(),
            "applet_id": "ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb",

            "signing_key_seed_hex": "22".repeat(32),
            "verification_method_fragment": "#key-1",
            "trusted_server_did": STATION_DID,
            "applet_namespaces": {"realms": [], "handles": []},
            "managed_actor_authoring": {
                "principal_endpoint": "https://applet.example/actors/slack",
                "key_encryption_key_hex": "33".repeat(32)
            }
        }
    }))
    .unwrap();
    runtime::ArkretEdge::new(Arc::new(config), store).unwrap()
}

/// A real WebVH inception, prepared exactly the way `generate_identity`
/// prepares one, so what is authored against here is the identity shape the
/// running bridge stores rather than a hand-written stand-in.
fn identity() -> ManagedActorIdentity {
    let next_key = arkret::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&[0x52; 32])
            .verifying_key()
            .as_bytes(),
    );
    let inception = prepare_realm_actor_inception(&RealmActorInceptionInput {
        principal_endpoint: &url::Url::parse("https://applet.example/actors/slack").unwrap(),
        local_id: "u123",
        controller_public_key: &SigningKey::from_bytes(&[0x55; 32])
            .verifying_key()
            .to_bytes(),
        content_backup_public_key: &arkret::crypto::hpke::x25519_public_key(&[0x56; 32]).unwrap(),
        version_created_at: issued_at(),
        root_seed: &[0x51; 32],
        next_root_public_key_multibase: &next_key,
    })
    .unwrap();
    let did_value = Did::new(inception.did.clone()).unwrap();
    let root_verification_method = DidUrl::new(inception.root_verification_method.clone()).unwrap();
    let root_public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: SigningKey::from_bytes(&[0x51; 32])
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let method_history_head = canonical_sha256(&inception.log_entry).unwrap();
    let document: arkret::W3cDidDocument =
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap();
    let document_digest = arkret::identity::document_canonical_digest(&document).unwrap();
    let witness_records = Vec::<Value>::new();
    let witness_proofs_digest = Hash::new(canonical_sha256(&witness_records).unwrap()).unwrap();
    let content_backup_recipient =
        arkret::identity::realm_actor_content_backup_recipient_from_document(
            &document,
            &DidUrl::new(format!("{did_value}#content-backup")).unwrap(),
        )
        .unwrap();
    ManagedActorIdentity {
        actor_id: project_did_to_core_id(&did_value).unwrap(),
        initial_resolution: ResolutionCommitment {
            did: did_value,
            method_history_head: method_history_head.clone(),
            version_id: inception.version_id.clone(),
        },
        method_history_evidence: ResolutionMethodHistoryEvidence::WebvhLog {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: method_history_head.clone(),
                from_version_id: inception.version_id.clone(),
                to_method_history_head: method_history_head.clone(),
                to_version_id: inception.version_id,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".to_owned(),
                document_digest,
                method_proofs: vec![DidBindingMethodProof {
                    kind: arkret::DidBindingMethodProofKind::WebvhLog,
                    history_head: method_history_head,
                    witnesses: Vec::new(),
                    witness_proofs_digest,
                }],
            },
            log_entries: vec![inception.log_entry],
            witness_records,
        },
        root_verification_method,
        root_public_key,
        content_backup_recipient,
    }
}

#[test]
fn persisted_root_material_must_match_the_verified_webvh_inception() {
    let identity = identity();
    let material = ManagedActorKeyMaterial {
        root_seed: arkret::base64url_encode([0x51; 32]),
        next_root_seed: arkret::base64url_encode([0x52; 32]),
    };
    let verified = verify_managed_actor_root(
        &identity.initial_resolution.did,
        &identity.method_history_evidence,
        &material,
    )
    .unwrap();
    assert_eq!(
        verified.verification_method,
        identity.root_verification_method
    );
    assert_eq!(
        verified.public_key.ed25519_bytes().unwrap(),
        identity.root_public_key.ed25519_bytes().unwrap()
    );

    let wrong_root = ManagedActorKeyMaterial {
        root_seed: arkret::base64url_encode([0x53; 32]),
        next_root_seed: material.next_root_seed.clone(),
    };
    assert!(
        verify_managed_actor_root(
            &identity.initial_resolution.did,
            &identity.method_history_evidence,
            &wrong_root,
        )
        .is_err()
    );
    let wrong_next_root = ManagedActorKeyMaterial {
        root_seed: material.root_seed.clone(),
        next_root_seed: arkret::base64url_encode([0x54; 32]),
    };
    assert!(
        verify_managed_actor_root(
            &identity.initial_resolution.did,
            &identity.method_history_evidence,
            &wrong_next_root,
        )
        .is_err()
    );
}

fn bot_request(request_id: &str) -> AppletManagedActorAuthoringRequest {
    let document = W3cDidDocument::new(
        did(SERVICE_DID),
        "key-1",
        "z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT",
    );
    AppletManagedActorAuthoringRequest::sign_bot(
        arkret::AppletBotAuthoringRequestBasis {
            schema: arkret::AppletBotAuthoringRequestBasis::SCHEMA.into(),
            purpose: AppletManagedActorPurpose::ProvisionBot,
            target_station_id: core_id(STATION_DID),
            applet_id: AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap(),
            service_id: core_id(SERVICE_DID),
            display_name: Some("Service Bot".into()),
            registration_event_ref: registration_ref(),
            authorization_ref: GrantId::from_event_id(&event_id(0x33)),
            registration_epoch_evidence: AppletRegistrationEpochEvidence::from_did_document(
                &document,
                AppletDidMethodVersionEvidence::versioned(
                    "did:webvh",
                    Some("1-applet-service-registration".to_owned()),
                    None,
                )
                .unwrap(),
            )
            .unwrap(),
            package_digest: Hash::new(format!("sha256:{}", "77".repeat(32))).unwrap(),
            effective_scope: arkret::ScopeRef::Realm {
                realm_id: realm_id(),
            },
            request_id: request_id.parse().unwrap(),
        },
        core_id(STATION_DID),
        issued_at(),
        issued_at() + jiff::SignedDuration::from_mins(2),
        &signer(0x11, STATION_DID),
    )
    .unwrap()
}

#[tokio::test]
async fn realm_creation_preserves_independent_native_custody_and_exact_preparation() {
    let store = Arc::new(RecordingAuthoringStore::default());
    let edge = Arc::new(edge(store.clone()));
    let service = ManagedActorAuthoringService::new(edge.clone()).unwrap();
    let archive_public = arkret::crypto::hpke::x25519_public_key(&[0x56; 32]).unwrap();
    for request in [bot_request(
        "ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa",
    )] {
        let subject = managed_actor_subject_key(&request).unwrap();
        let identity = service
            .identity_for(&subject, &request, &archive_public)
            .await
            .unwrap();
        let event = service
            .build_creation_event(&request, &identity, &archive_public)
            .await
            .unwrap();
        let payload = crate::managed_authoring::creation_payload(&event).unwrap();
        assert_eq!(
            payload.actor_id.as_realm_actor_id().unwrap().realm_id,
            realm_id()
        );
        assert_eq!(
            event.scope_ref,
            arkret::ScopeRef::RealmControl {
                realm_id: realm_id()
            }
        );
        assert_ne!(
            payload.actor_id.signing_principal_id(),
            Some(edge.service_actor_id())
        );
        assert_eq!(payload.initial_resolution, identity.initial_resolution);
        arkret::identity::verify_realm_actor_initial_resolution(&payload, event.created_at)
            .unwrap();
        crate::managed_authoring::verify_creation_service(
            &event,
            &edge.service_verification_method().unwrap(),
            &PublicKeyMaterial::Ed25519Raw {
                bytes: edge.signer().verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        service
            .freeze_creation(&request, &event, &identity)
            .unwrap();
        service
            .freeze_creation(&request, &event, &identity)
            .unwrap();
        let mut changed = event.clone();
        changed.created_at += jiff::SignedDuration::from_secs(1);
        assert!(
            service
                .freeze_creation(&request, &changed, &identity)
                .is_err()
        );
        let reopened =
            ManagedActorAuthoringService::new(Arc::new(edge_from_store(store.clone()))).unwrap();
        let retained = reopened
            .identity_for(&subject, &request, &archive_public)
            .await
            .unwrap();
        assert_eq!(identity.initial_resolution, retained.initial_resolution);
        assert_eq!(
            identity.root_verification_method,
            retained.root_verification_method
        );
        let record = service
            .store
            .clone()
            .managed_actor_identity_async(subject.clone())
            .await
            .unwrap()
            .unwrap();
        let mut wrong = reopened;
        wrong.key_encryption_key = [99; 32];
        assert!(wrong.decode_identity(&subject, record.clone()).is_err());
        assert!(service.decode_identity("another-subject", record).is_err());
        let local_id = subject
            .strip_prefix("sha256:")
            .unwrap()
            .chars()
            .take(32)
            .collect::<String>();
        let (document, history) = service
            .published_principal(&local_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(document.id, payload.initial_resolution.did);
        assert_eq!(history.len(), 1);
        let state = serde_json::to_value(document).unwrap();
        assert!(
            state.get("arkret").is_none(),
            "Realm actors must not acquire Account/PCR bindings"
        );
        let mut record = service
            .store
            .clone()
            .managed_actor_identity_async(subject.clone())
            .await
            .unwrap()
            .unwrap();
        service
            .decode_original_controller(&subject, &record, &identity)
            .unwrap();
        let native_ciphertext = record.encrypted_key_material.clone();
        let original_daily = record.encrypted_controller_material.clone();
        record.encrypted_controller_material = Some(
            service
                .encrypt_key_material(
                    &format!("managed-controller/v1/{subject}"),
                    &arkret::base64url_encode([0x66; 32]),
                )
                .unwrap(),
        );
        assert!(
            service
                .decode_original_controller(&subject, &record, &identity)
                .is_err()
        );
        assert!(service.decode_identity(&subject, record.clone()).is_ok());
        record.encrypted_controller_material = original_daily;
        let storage_key = format!("managed-identity/v1/{subject}");
        let before = store.load(&storage_key).unwrap();
        record.encrypted_controller_material = None;
        assert!(
            store
                .compare_exchange_batch(
                    &[(storage_key.clone(), before)],
                    &[(storage_key, Some(serde_json::to_string(&record).unwrap()))],
                )
                .unwrap()
        );
        assert_eq!(record.encrypted_key_material, native_ciphertext);
        assert!(
            service
                .decode_original_controller(&subject, &record, &identity)
                .is_err()
        );
        assert!(service.decode_identity(&subject, record).is_ok());
        let (_, still_public) = service
            .published_principal(&local_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            still_public, history,
            "losing the daily key must not disable native publication"
        );
    }
}

fn edge_from_store(store: Arc<dyn runtime::AuthoringStore>) -> runtime::ArkretEdge {
    edge(store)
}

#[test]
fn custody_uses_realm_applet_and_subject_across_governor_changes() {
    let bot = bot_request("ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa");
    let original_key = managed_actor_subject_key(&bot).unwrap();
    let mut moved = bot.clone();
    let arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) = &mut moved.basis;
    basis.target_station_id = core_id("did:webvh:znewstation:new.example");
    basis.service_id = core_id("did:webvh:zother:other.example");
    assert_eq!(original_key, managed_actor_subject_key(&moved).unwrap());
    let arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) = &mut moved.basis;
    basis.effective_scope = arkret::ScopeRef::Realm {
        realm_id: arkret::RealmId::from_event_id(&event_id(67)),
    };
    assert_ne!(original_key, managed_actor_subject_key(&moved).unwrap());
    let mut different = bot.clone();
    let arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) = &mut different.basis;
    basis.applet_id = AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbc").unwrap();
    assert_ne!(original_key, managed_actor_subject_key(&different).unwrap());
    let other_bot = bot_request("ak:request:01904100-0000-7000-8000-aaaaaaaaaaab");
    assert_ne!(
        managed_actor_subject_key(&bot).unwrap(),
        managed_actor_subject_key(&other_bot).unwrap()
    );
}

#[tokio::test]
async fn authoring_rejects_other_applet_before_governance_lookup() {
    let service = ManagedActorAuthoringService::new(Arc::new(edge(Arc::new(
        RecordingAuthoringStore::default(),
    ))))
    .unwrap();
    let mut request = bot_request("ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa");
    let arkret::AppletManagedActorAuthoringBasis::ProvisionBot(basis) = &mut request.basis;
    basis.applet_id = AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbc").unwrap();
    assert!(
        service
            .author_with_archive_key(
                &request,
                &arkret::crypto::hpke::x25519_public_key(&[0x56; 32]).unwrap()
            )
            .await
            .is_err()
    );
    assert!(
        service
            .store
            .clone()
            .managed_actor_identity_async(managed_actor_subject_key(&request).unwrap())
            .await
            .unwrap()
            .is_none()
    );
}
