use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret::canonical::DigestSuite;
use arkret::{
    AppletDidMethodVersionEvidence, AppletRegistrationEpochEvidence, Did, DidCoreId, Hash,
    W3cDidDocument,
};
use arkret_canonical::Timestamp;
use arkret_signatures::Ed25519PayloadSigner;
use arkret_wire::{DidUrl, EventId, GrantId, RealmId, TrustDomainId};

use super::*;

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
    arkret::project_did_to_core_id(&did(value)).unwrap()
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
                "key_encryption_key_hex": "33".repeat(32)
            }
        }
    }))
    .unwrap();
    runtime::ArkretEdge::new(Arc::new(config), store).unwrap()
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
async fn bot_endpoint_keys_survive_restart_and_bind_the_service_signed_creation() {
    let store = Arc::new(RecordingAuthoringStore::default());
    let first = ManagedActorAuthoringService::new(Arc::new(edge(store.clone()))).unwrap();
    let request = bot_request("ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa");
    let subject = managed_actor_subject_key(&request).unwrap();
    let identity = first.identity_for(&subject).await.unwrap();
    let event = first
        .build_creation_event(&request, &identity)
        .await
        .unwrap();
    let mut payload = crate::managed_authoring::creation_payload(&event).unwrap();
    assert_eq!(
        payload.active_endpoint_keys[0].device_id,
        identity.device_id
    );
    assert_eq!(payload.profile.display_name, "Service Bot");
    assert_eq!(
        crate::managed_authoring::creation_actor(&event).unwrap(),
        arkret::ActorId::realm(arkret::RealmActorId::from_creation(
            realm_id(),
            &event.event_id
        ))
    );
    first.freeze_creation(&request, &event, &identity).unwrap();
    let reopened = ManagedActorAuthoringService::new(Arc::new(edge(store))).unwrap();
    let restored = reopened.identity_for(&subject).await.unwrap();
    assert_eq!(identity.seed, restored.seed);
    assert_eq!(identity.hpke, restored.hpke);
    reopened
        .freeze_creation(&request, &event, &restored)
        .unwrap();
    payload.profile.display_name = "Another Bot".into();
    assert!(
        arkret::identity::verify_realm_actor_creation_identity(
            &payload,
            event.created_at,
            event.created_at
        )
        .is_err()
    );
    let other = reopened.identity_for("other-subject").await.unwrap();
    assert!(reopened.freeze_creation(&request, &event, &other).is_err());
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
    assert!(service.author_candidate(&request).await.is_err());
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
