use arkret::TrustDomainId;
use arkret::signatures::Ed25519PayloadSigner;
use arkret_canonical::Timestamp;

use super::*;

fn signer(seed: u8, actor: &Did, verification_method: &DidUrl) -> Ed25519PayloadSigner {
    Ed25519PayloadSigner::from_did_key_seed([seed; 32], actor.clone(), verification_method.clone())
}

fn public_key_bytes(seed: u8) -> [u8; 32] {
    signer(seed, &actor_did(), &actor_verification_method())
        .verifying_key()
        .to_bytes()
}

fn trust_domain() -> TrustDomainId {
    TrustDomainId::new("ak:trust_domain:bridge.example".to_owned()).expect("trust domain")
}

fn actor_did() -> Did {
    Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).expect("actor did")
}

fn actor_verification_method() -> DidUrl {
    DidUrl::new(format!("{}#key-1", actor_did())).expect("did url")
}

fn server_did() -> Did {
    Did::new("did:webvh:z6mkfixture:server.example".to_owned()).expect("server did")
}

fn server_verification_method() -> DidUrl {
    DidUrl::new(format!("{}#tx-1", server_did())).expect("did url")
}

fn authority() -> DidAuthority {
    DidAuthority::new(trust_domain()).expect("authority")
}

fn seed_source_service(authority: &DidAuthority, seed: u8, now: Timestamp) {
    authority
        .accept_configured_source_service_key(
            &server_verification_method(),
            &arkret::ed25519_pubkey_to_did_key_multibase(&public_key_bytes(seed)),
            now,
        )
        .expect("source service binding");
}

// ========================================================================
// Event proofs are validated structurally, never resolved.
// ========================================================================

#[test]
fn the_configured_anchor_answers_the_http_signature_lookup() {
    let authority = authority();
    let now = arkret_canonical::Timestamp::now();
    seed_source_service(&authority, 7, now);

    let accepted = authority
        .bindings()
        .source_service(&server_did(), &server_verification_method(), now)
        .expect("source service binding");
    assert_eq!(
        public_key_material_from_binding(&accepted, &server_verification_method())
            .expect("material")
            .ed25519_bytes()
            .expect("bytes"),
        public_key_bytes(7)
    );
}

#[test]
fn an_unconfigured_verification_method_has_no_binding_to_fall_back_on() {
    let authority = authority();
    let now = arkret_canonical::Timestamp::now();
    assert_eq!(
        authority
            .bindings()
            .source_service(&actor_did(), &actor_verification_method(), now),
        Err(BindingLookupError::Missing)
    );
    assert!(
        authority
            .service_verification_method(&actor_verification_method(), now)
            .is_err(),
        "a bridge has no resolver to reach for an unconfigured method"
    );
}

#[test]
fn rotating_the_source_service_key_replaces_the_http_signature_material() {
    let authority = authority();
    let now = arkret_canonical::Timestamp::now();

    seed_source_service(&authority, 7, now);
    // Operator rotates the configured anchor.
    seed_source_service(&authority, 8, now);

    let after = authority
        .bindings()
        .source_service(&server_did(), &server_verification_method(), now)
        .expect("binding");
    assert_eq!(
        public_key_material_from_binding(&after, &server_verification_method())
            .expect("material")
            .ed25519_bytes()
            .expect("bytes"),
        public_key_bytes(8),
        "the rotated key must replace, not shadow, the previous one"
    );
}

// ========================================================================
// The operator invalidation endpoint is a real runtime trigger for §5.6.
// These go through the mounted route and HTTP body parsing, not the
// `invalidate_did` method in isolation.
// ========================================================================

use salvo::test::{ResponseExt, TestClient};

#[tokio::test]
async fn removed_applet_paths_do_not_select_or_dispatch() {
    let service = salvo::Service::new(applet_routes());
    for path in [
        "third-party/users",
        "third_party/users",
        "third_party/locations",
    ] {
        let response = TestClient::get(format!(
            "https://applet.example/_arkret/edge/applets/{path}"
        ))
        .send(&service)
        .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND), "{path}");
    }
}

const INVALIDATE_URL: &str = "http://127.0.0.1/admin/did-bindings/invalidate";

fn admin_service(authority: Arc<DidAuthority>) -> salvo::Service {
    salvo::Service::new(Router::new().push(admin_did_bindings_router(AdminWebState {
        did_authority: authority,
    })))
}

#[tokio::test]
async fn the_admin_endpoint_invalidates_the_accepted_binding() {
    let authority = Arc::new(authority());
    let now = arkret_canonical::Timestamp::now();
    seed_source_service(&authority, 7, now);
    assert!(
        authority
            .bindings()
            .source_service(&server_did(), &server_verification_method(), now)
            .is_ok(),
        "precondition: the seeded binding answers lookups"
    );
    let service = admin_service(authority.clone());

    let mut response = TestClient::post(INVALIDATE_URL)
        .json(&json!({ "did": server_did().to_string() }))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let body: Value = response.take_json().await.expect("json body");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["invalidated_bindings"], json!(1));

    assert_eq!(
        authority
            .bindings()
            .source_service(&server_did(), &server_verification_method(), now),
        Err(crate::did_binding::BindingLookupError::Missing),
        "the trigger must drop the acceptance immediately"
    );
}

#[tokio::test]
async fn a_matching_trust_domain_guard_still_sweeps() {
    let authority = Arc::new(authority());
    let now = arkret_canonical::Timestamp::now();
    seed_source_service(&authority, 7, now);
    let service = admin_service(authority.clone());

    let mut response = TestClient::post(INVALIDATE_URL)
        .json(&json!({
            "did": server_did().to_string(),
            "trust_domain": trust_domain().as_str(),
        }))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let body: Value = response.take_json().await.expect("json body");
    assert_eq!(body["invalidated_bindings"], json!(1));
}

#[tokio::test]
async fn a_foreign_trust_domain_is_refused_and_the_binding_survives() {
    let authority = Arc::new(authority());
    let now = arkret_canonical::Timestamp::now();
    seed_source_service(&authority, 7, now);
    let service = admin_service(authority.clone());

    let response = TestClient::post(INVALIDATE_URL)
        .json(&json!({
            "did": server_did().to_string(),
            "trust_domain": "ak:trust_domain:other.example",
        }))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::CONFLICT));
    assert!(
        authority
            .bindings()
            .source_service(&server_did(), &server_verification_method(), now)
            .is_ok(),
        "a refused sweep must not touch the store"
    );
}

#[tokio::test]
async fn an_invalid_did_is_rejected_without_touching_the_store() {
    let authority = Arc::new(authority());
    let now = arkret_canonical::Timestamp::now();
    seed_source_service(&authority, 7, now);
    let service = admin_service(authority.clone());

    let response = TestClient::post(INVALIDATE_URL)
        .json(&json!({ "did": "not-a-did" }))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
    assert!(
        authority
            .bindings()
            .source_service(&server_did(), &server_verification_method(), now)
            .is_ok()
    );
}

#[tokio::test]
async fn sweeping_a_did_with_no_acceptance_is_an_idempotent_success() {
    let authority = Arc::new(authority());
    let service = admin_service(authority);

    let mut response = TestClient::post(INVALIDATE_URL)
        .json(&json!({ "did": actor_did().to_string() }))
        .send(&service)
        .await;
    assert_eq!(
        response.status_code,
        Some(StatusCode::OK),
        "an operator retrying a revocation must not read the retry as a failure"
    );
    let body: Value = response.take_json().await.expect("json body");
    assert_eq!(body["invalidated_bindings"], json!(0));
}

#[tokio::test]
async fn service_describe_validates_service_kind_and_advertises_applet_bundle() {
    let now = arkret_canonical::Timestamp::now();
    let identity = arkret_test_kit::service_identity::ServiceIdentityFixture::webvh_applet_service(
        &"https://applet.example/".parse().unwrap(),
        802,
        [0x22; 32],
        "key-1",
        now - jiff::SignedDuration::from_mins(1),
        now,
    )
    .unwrap();
    let mut config: Config = serde_json::from_value(json!({
        "bridge": {"bridge_id": "web-describe-test"},
        "arkret": {
            "server_url": "https://station.example",
            "applet_base_url": "https://applet.example",
            "development_mode": false,
            "service_did": identity.resolution.normalized_did_document.id,
            "trust_domain": "ak:trust_domain:station.example",
            "applet_id": "ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb",
            "signing_key_seed_hex": "22".repeat(32),
            "verification_method_fragment": "#key-1",
            "trusted_server_did": "did:webvh:zstationscid:station.example",
            "applet_namespaces": {"realms": [], "handles": []},
            "managed_actor_authoring": {
                "principal_endpoint": "https://applet.example/actors/test",
                "key_encryption_key_hex": "33".repeat(32)
            }
        }
    }))
    .unwrap();
    config.arkret.service_resolution = Some(identity.resolution);
    let db_path =
        std::env::temp_dir().join(format!("arkret-web-describe-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let store: Arc<dyn crate::AuthoringStore> =
        Arc::new(crate::FileAuthoringStore::new(db_path).unwrap());
    let edge = crate::ArkretEdge::new(Arc::new(config), store).unwrap();
    let router = service_description_router(&edge, true).unwrap();
    let service = salvo::Service::new(router);

    let mut ok_res =
        TestClient::get("http://127.0.0.1/_arkret/describe?service_kind=applet_service")
            .send(&service)
            .await;
    assert_eq!(ok_res.status_code, Some(StatusCode::OK));
    let ok_body: Value = ok_res.take_json().await.unwrap();
    assert!(
        ok_body["supported_operation_bundles"]
            .as_array()
            .unwrap()
            .contains(&json!(
                arkret_wire::OperationBundleDescriptor::APPLET_SERVICE_APPLET_CURRENT_V1
            ))
    );

    let mut bad_res = TestClient::get("http://127.0.0.1/_arkret/describe?service_kind=station")
        .send(&service)
        .await;
    assert_eq!(bad_res.status_code, Some(StatusCode::BAD_REQUEST));
    let content_type = bad_res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        content_type.contains("application/problem+json"),
        "{content_type}"
    );
    let bad_body: Value = bad_res.take_json().await.unwrap();
    assert_eq!(
        bad_body["type"],
        json!("https://arkret.org/problems/param_invalid")
    );
}
