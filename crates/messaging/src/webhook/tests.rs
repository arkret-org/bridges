#[cfg(feature = "sqlite")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc as StdArc, RwLock as StdRwLock};

use jsonwebtoken::{EncodingKey, Header, encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::jwt_fixture::{KEY_1_N, KEY_1_PEM};
use super::*;

const TEST_ISSUER: &str = "https://issuer.example.test";
const TEST_AUDIENCE: &str = "arkret-bridge-test";
const KEY_2_N: &str = "wglFEPXnew686MXlI0BpFblN0DOzxvX9lkljLJ4rSLqJbMgOvHBIvPoXOr0_YiOVw802mmuVeogYCqEuaeP8_XlZudbXPGB0xvbPecfLiihZ1KnHgE_cNGyUrTzQqCwHhnXK1hDZHvTpOaWW0RpIcgorkFWOZVghKkgESfxajyJyhEmzHAPAg9UJmjeZBW3brHlw5T5yCdG0018W6EcRZnPxMNuVaTALGR65MqDVXdNC-8lB4kgGrsW5OrZWwSo_7H46t7vv7NC-OQkFWjfI6TgeYcYJ_eG-DMve1bnjDT_ce5eQEQ5T3E2RaXXrQBT5Fc7Io3CQK3fciNVRSFqQUQ";
const KEY_2_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDCCUUQ9ed7Drzo
xeUjQGkVuU3QM7PG9f2WSWMsnitIuolsyA68cEi8+hc6vT9iI5XDzTaaa5V6iBgK
oS5p4/z9eVm51tc8YHTG9s95x8uKKFnUqceAT9w0bJStPNCoLAeGdcrWENke9Ok5
pZbRGkhyCiuQVY5lWCEqSARJ/FqPInKESbMcA8CD1QmaN5kFbduseXDlPnIJ0bTT
XxboRxFmc/Ew25VpMAsZHrkyoNVd00L7yUHiSAauxbk6tlbBKj/sfjq3u+/s0L45
CQVaN8jpOB5hxgn94b4My97VueMNP9x7l5ARDlPcTZFpdetAFPkVzsijcJArd9yI
1VFIWpBRAgMBAAECggEACIFIw1it/e88UU0sUSZffM3npuC/SHErnYDnvZLMxaY0
hB3ERJb83zismDznmHUEGWYnNq9QyONKf3vHaamOQyuEpvBPdKRrNfXnS/iZl7uT
TW6oMZv+hFc+kJXd9QMiDM8gtg+cvr5AM1BKay22X3ZJ6MyRPmi1onFv67DJpOSr
egwjk+UrzwIC0gHlwznFT75WCOPiZHjEfWTDfPGuYuOH4bUUrC6rOz26t12gtk/c
RYXXD/SVIcPnowsglEEMHhlSCCx2loA87pqNQbnaI9ch5UiVZbEdOcZrr9Zy9i7F
0gPUz0QD/OWxqvyKtCJTF2UBvT+d8XH/bE9zCbGvqQKBgQDkw3X795zgEBOORzJ5
x1XoG3l54AmC2aTOX6LCG+ZvmFsjHwS0VvjiQsLuPISlt70cxoaisVQP6ID0Kwjr
B8x7IFbGQKnJyXHrmULteKA+rB31psMJkp5B73B67EcTryb+EEgyRi56aKcYTdES
YsfPirDTgN6LtWjNrUzOXgUqKQKBgQDZI1jHQhmpMdvPEgjDTqqXHgaRdl7T3UVm
Uh2uEGRj3MlMrxFLhTaCjYf3HEQgPKS09jYJoFvVUxe3+g3bWpQ4Np8EIi/yTCgw
VW3m7mG2zWcuB4JsSCaEmhA2VsLBOxNVB9pcMNy64ZfrPWDbKnO3//aLc+zBRcBh
HlwzRsXJ6QKBgQDHyNg6ZCZyHDgn8o/ngKnK2mu9f2ZvC0p+HVGUOi+GWEWHp6hB
Iw+a8nkw/FNQMuYKwmqEnV9vwTsVgpv4Psha44RFAeYGX1KJUkD8CXPRKBnGFoyQ
yKZDqSvPfpgYXcgs6+VRWq9uogUEGbm0V+Zun44MOKii1Jyhu26vb7cM+QKBgQDW
gePHXRaKnjW+99ruTr2Z8lCczSpa9KIFtiOZ/JmgSdIXTm+wgpZaHMVwKl1m12ID
X6P8mI2ATckFuCKOS4pXiiZHaBqjq/ab4RlkZKTleT9wKnz+ybw7jRNtCwL0745m
lw5xutekSw7Qlt8jRGnzIQuHsmr2eBjYGK0O/uCQWQKBgCQUf/nL18b0g0WKU3qJ
nFPUeh5erSrh7Zx66wOdDq80k2iWifIq2uOyZFeGkT+r67DiBxs2jVaGBq90Awr+
sqI2oOQ2QiJI8XPx+cUkwk255Rlc83TXMImdWuqEJr2+4DFcqzEPKV15vwJJIpsQ
OeQdGwud4COtqrs5f1jdPtvd
-----END PRIVATE KEY-----"#;

struct JwksFixture {
    url: String,
    body: StdArc<StdRwLock<String>>,
    requests: StdArc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl JwksFixture {
    async fn start(initial: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = StdArc::new(StdRwLock::new(initial.to_string()));
        let requests = StdArc::new(AtomicUsize::new(0));
        let body_for_task = body.clone();
        let requests_for_task = requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = body_for_task.clone();
                let requests = requests_for_task.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 2048];
                    if stream.read(&mut request).await.is_err() {
                        return;
                    }
                    requests.fetch_add(1, Ordering::SeqCst);
                    let body = body.read().unwrap().clone();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            url: format!("http://{address}/jwks"),
            body,
            requests,
            task,
        }
    }

    fn replace(&self, value: Value) {
        *self.body.write().unwrap() = value.to_string();
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for JwksFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn jwks(kid: &str, modulus: &str) -> Value {
    json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": modulus,
            "e": "AQAB"
        }]
    })
}

fn verifier(url: String, policy: JwtVerificationPolicy) -> JwtVerifier {
    arkret_bridge_runtime::install_default_crypto_provider();
    JwtVerifier::new_with_policy(
        JwtAuthConfig {
            issuer: TEST_ISSUER.to_owned(),
            audience: TEST_AUDIENCE.to_owned(),
            jwks_url: url.clone(),
        },
        VendorHttp::loopback(&url).expect("local JWT fixture"),
        policy,
    )
}

#[test]
fn jwt_auth_config_rejects_unknown_keys() {
    let error = serde_json::from_value::<JwtAuthConfig>(json!({
        "issuer": TEST_ISSUER,
        "audience": TEST_AUDIENCE,
        "jwks_url": "https://issuer.example/jwks",
        "jwks_uri": "https://issuer.example/typo"
    }))
    .unwrap_err();

    assert!(error.to_string().contains("unknown field `jwks_uri`"));
}

fn signed_token(
    kid: &str,
    pem: &str,
    issuer: &str,
    audience: &str,
    not_before: i64,
    expires_at: i64,
) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    encode(
        &header,
        &json!({
            "iss": issuer,
            "aud": audience,
            "nbf": not_before,
            "exp": expires_at,
            "jti": format!("{kid}-{expires_at}")
        }),
        &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn default_test_policy() -> JwtVerificationPolicy {
    JwtVerificationPolicy {
        cache_ttl: Duration::from_secs(300),
        missing_key_refresh_min_interval: Duration::from_secs(30),
        clock_skew: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn jwt_contract_rotates_kid_by_refreshing_jwks_once() {
    let fixture = JwksFixture::start(jwks("key-1", KEY_1_N)).await;
    let verifier = verifier(fixture.url.clone(), default_test_policy());
    let now = now_unix();
    let token_1 = signed_token(
        "key-1",
        KEY_1_PEM,
        TEST_ISSUER,
        TEST_AUDIENCE,
        now - 1,
        now + 60,
    );
    verifier
        .verify_authorization(Some(&format!("Bearer {token_1}")))
        .await
        .unwrap();
    assert_eq!(fixture.request_count(), 1);

    fixture.replace(jwks("key-2", KEY_2_N));
    let token_2 = signed_token(
        "key-2",
        KEY_2_PEM,
        TEST_ISSUER,
        TEST_AUDIENCE,
        now - 1,
        now + 60,
    );
    verifier
        .verify_authorization(Some(&format!("Bearer {token_2}")))
        .await
        .unwrap();
    assert_eq!(fixture.request_count(), 2);
}

#[tokio::test]
async fn jwt_contract_unknown_kid_fails_closed_and_refresh_is_throttled() {
    let fixture = JwksFixture::start(jwks("key-1", KEY_1_N)).await;
    let verifier = verifier(fixture.url.clone(), default_test_policy());
    let now = now_unix();
    let unknown = signed_token(
        "unknown",
        KEY_2_PEM,
        TEST_ISSUER,
        TEST_AUDIENCE,
        now - 1,
        now + 60,
    );
    let authorization = format!("Bearer {unknown}");
    assert!(
        verifier
            .verify_authorization(Some(&authorization))
            .await
            .is_err()
    );
    assert_eq!(fixture.request_count(), 2);
    assert!(
        verifier
            .verify_authorization(Some(&authorization))
            .await
            .is_err()
    );
    assert_eq!(fixture.request_count(), 2);
}

#[tokio::test]
async fn jwt_contract_cache_expiry_refetches_jwks() {
    let fixture = JwksFixture::start(jwks("key-1", KEY_1_N)).await;
    let mut policy = default_test_policy();
    policy.cache_ttl = Duration::from_millis(10);
    let verifier = verifier(fixture.url.clone(), policy);
    let now = now_unix();
    let token = signed_token(
        "key-1",
        KEY_1_PEM,
        TEST_ISSUER,
        TEST_AUDIENCE,
        now - 1,
        now + 60,
    );
    let authorization = format!("Bearer {token}");
    verifier
        .verify_authorization(Some(&authorization))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    verifier
        .verify_authorization(Some(&authorization))
        .await
        .unwrap();
    assert_eq!(fixture.request_count(), 2);
}

#[tokio::test]
async fn jwt_contract_enforces_issuer_audience_algorithm_and_clock_skew() {
    let fixture = JwksFixture::start(jwks("key-1", KEY_1_N)).await;
    let verifier = verifier(fixture.url.clone(), default_test_policy());
    let now = now_unix();
    for token in [
        signed_token(
            "key-1",
            KEY_1_PEM,
            "https://wrong-issuer.example.test",
            TEST_AUDIENCE,
            now - 1,
            now + 60,
        ),
        signed_token(
            "key-1",
            KEY_1_PEM,
            TEST_ISSUER,
            "wrong-audience",
            now - 1,
            now + 60,
        ),
        signed_token(
            "key-1",
            KEY_1_PEM,
            TEST_ISSUER,
            TEST_AUDIENCE,
            now + 10,
            now + 60,
        ),
        signed_token(
            "key-1",
            KEY_1_PEM,
            TEST_ISSUER,
            TEST_AUDIENCE,
            now - 60,
            now - 10,
        ),
    ] {
        assert!(
            verifier
                .verify_authorization(Some(&format!("Bearer {token}")))
                .await
                .is_err()
        );
    }

    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("key-1".to_owned());
    let hs256 = encode(
        &header,
        &json!({
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "nbf": now - 1,
            "exp": now + 60
        }),
        &EncodingKey::from_secret(b"not-an-rsa-key"),
    )
    .unwrap();
    assert_eq!(
        verifier
            .verify_authorization(Some(&format!("Bearer {hs256}")))
            .await
            .unwrap_err(),
        "JWT alg must be RS256"
    );
}

#[test]
fn constant_time_eq_matches_only_identical() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(!constant_time_eq(b"", b"x"));
    assert!(constant_time_eq(b"", b""));
}

#[cfg(feature = "sqlite")]
fn memory_replay_window(ttl: Duration) -> ReplayWindow {
    use arkret_bridge_runtime::db::{DatabaseManager, DbReplayGuardStore, MIGRATIONS};

    let db = Arc::new(
        DatabaseManager::connect(&arkret_bridge_runtime::DatabaseConfig {
            url: "sqlite://:memory:".to_owned(),
            pool_size: 1,
        })
        .unwrap(),
    );
    db.run_migrations(MIGRATIONS).unwrap();
    ReplayWindow::new(Arc::new(DbReplayGuardStore::new(db)), ttl)
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn replay_window_rejects_duplicate() {
    let window = memory_replay_window(Duration::from_secs(60));
    assert_eq!(
        window.check_and_record("a").await.unwrap(),
        ReplayGuardVerdict::Fresh
    );
    assert_eq!(
        window.check_and_record("a").await.unwrap(),
        ReplayGuardVerdict::Replay
    );
    assert_eq!(
        window.check_and_record("b").await.unwrap(),
        ReplayGuardVerdict::Fresh
    );
    // Empty keys are never accepted.
    assert_eq!(
        window.check_and_record("  ").await.unwrap(),
        ReplayGuardVerdict::Replay
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn replay_window_contains_does_not_record() {
    let window = memory_replay_window(Duration::from_secs(60));
    assert!(!window.contains("a").await.unwrap());
    assert_eq!(
        window.check_and_record("a").await.unwrap(),
        ReplayGuardVerdict::Fresh
    );
    assert!(window.contains("a").await.unwrap());
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn redelivery_resumes_until_completion_is_recorded() {
    let window = memory_replay_window(Duration::from_secs(60));
    let calls = AtomicUsize::new(0);
    for outcome in [
        SubmitResponseBody::Retry,
        SubmitResponseBody::Accepted,
        SubmitResponseBody::Accepted,
    ] {
        let result = submit_deduped_with("test", &window, "delivery", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            outcome
        })
        .await;
        assert_eq!(result, outcome);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn replay_store_failure_returns_503_without_submitting() {
    // A fresh database without migrations must never admit a delivery.
    let db = arkret_bridge_runtime::db::DatabaseManager::connect(
        &arkret_bridge_runtime::DatabaseConfig {
            url: ":memory:".into(),
            pool_size: 1,
        },
    )
    .unwrap();
    let window = ReplayWindow::new(
        Arc::new(DbReplayGuardStore::new(Arc::new(db))),
        Duration::from_secs(60),
    );
    let submitted = Arc::new(AtomicBool::new(false));
    let submitted_in_call = submitted.clone();

    let outcome = submit_deduped_with("test", &window, "delivery-1", || async move {
        submitted_in_call.store(true, Ordering::SeqCst);
        SubmitResponseBody::Accepted
    })
    .await;

    assert_eq!(outcome, SubmitResponseBody::Retry);
    assert!(!submitted.load(Ordering::SeqCst));
    let mut response = Response::new();
    respond_submit(&mut response, outcome);
    assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
}

#[test]
fn hmac_sha256_known_vector() {
    // RFC 4231 test case 1: key = 20 * 0x0b, data = "Hi There".
    let key = [0x0bu8; 20];
    let expected_hex = "b0344c61d8db38535ca8afceaf0bf12b\
                            881dc200c9833da726e9376c2e32cff7";
    assert!(verify_hmac_sha256(
        &key,
        b"Hi There",
        expected_hex,
        SigEncoding::Hex
    ));
    assert!(!verify_hmac_sha256(
        &key,
        b"Hi There",
        "deadbeef",
        SigEncoding::Hex
    ));
}

#[test]
fn meta_x_hub_signature_requires_prefix_and_match() {
    let secret = b"app-secret";
    let body = br#"{"object":"page"}"#;
    let signature = "ae958d6f00b134dd32b95a9a76bedaaeb068c0949769358355023f7d1a0c580b";
    let header = format!("sha256={signature}");
    assert!(verify_meta_x_hub_signature_256(secret, body, &header));
    assert!(!verify_meta_x_hub_signature_256(
        secret,
        br#"{"object":"Page"}"#,
        &header
    ));
    // Missing prefix is rejected.
    assert!(!verify_meta_x_hub_signature_256(secret, body, signature));
    // Wrong digest is rejected.
    assert!(!verify_meta_x_hub_signature_256(secret, body, "sha256=00"));
}

#[test]
fn wechat_signature_sorts_lexicographically() {
    // Reference values from WeChat docs-style ordering: sort then sha1.
    let token = "tok";
    let timestamp = "1700000000";
    let nonce = "abc";
    let a = sha1_hex_sorted(&[token, timestamp, nonce]);
    let b = sha1_hex_sorted(&[nonce, token, timestamp]);
    assert_eq!(a, b, "order of inputs must not change the digest");
    assert_eq!(a.len(), 40, "sha1 hex is 40 chars");
}

#[test]
fn aes_256_cbc_round_trips_pkcs7() {
    // NIST SP 800-38A F.2.5 AES-256-CBC first block: known key/iv/plaintext.
    // We encrypt with a fresh cipher and confirm `aes_cbc_decrypt` recovers
    // the PKCS#7-padded plaintext.
    use cbc::Encryptor;
    use cbc::cipher::BlockModeEncrypt;
    let key = [0x42u8; 32];
    let iv = [0x24u8; 16];
    let plaintext = b"feishu-encrypt-key-mode-sample".to_vec();
    let mut buf = vec![0u8; plaintext.len() + 16];
    let ct = Encryptor::<Aes256>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_b2b::<Pkcs7>(&plaintext, &mut buf)
        .unwrap()
        .to_vec();
    let recovered = aes_cbc_decrypt(&key, &iv, &ct).expect("decrypt");
    assert_eq!(recovered, plaintext);
    // Wrong key fails closed (None), not a panic.
    assert!(aes_cbc_decrypt(&[0u8; 32], &iv, &ct).is_none());
    // Non-block-aligned ciphertext is rejected.
    assert!(aes_cbc_decrypt(&key, &iv, &ct[..ct.len() - 1]).is_none());
}

#[test]
fn sha256_bytes_known_vector() {
    // SHA-256("abc") per FIPS 180-4.
    let digest = sha256_bytes(b"abc");
    assert_eq!(
        hex::encode(digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// The scheme is case-insensitive, the credential is taken verbatim, and
/// anything else is refused.
///
/// Padding between the scheme and the credential used to be tolerated by a
/// parser local to this file. Since `dd03c86` the SDK parser decides, and
/// it rejects a credential that begins with whitespace (RFC 7235 allows one
/// separating space, not arbitrary padding). The test kept asserting the
/// old shape and had been red ever since.
#[test]
fn bearer_token_requires_bearer_scheme() {
    assert_eq!(bearer_token(Some("Bearer abc.def")).unwrap(), "abc.def");
    assert_eq!(bearer_token(Some("bearer abc")).unwrap(), "abc");
    assert!(bearer_token(Some("bearer   abc")).is_err());
    assert!(bearer_token(None).is_err());
    assert!(bearer_token(Some("Basic abc")).is_err());
    assert!(bearer_token(Some("Bearer")).is_err());
}

#[tokio::test]
async fn concurrent_jwks_misses_share_one_fetch_per_generation() {
    let fixture = JwksFixture::start(jwks("key-1", KEY_1_N)).await;
    let verifier = Arc::new(verifier(fixture.url.clone(), default_test_policy()));
    let now = now_unix();
    for (round, kid, pem) in [
        (1, "key-1", KEY_1_PEM),
        (2, "key-1", KEY_1_PEM),
        (3, "key-2", KEY_2_PEM),
    ] {
        if round == 2 {
            verifier.jwks.write().await.as_mut().unwrap().expires_at = Instant::now();
        }
        if round == 3 {
            fixture.replace(jwks(kid, KEY_2_N));
        }
        let token = signed_token(kid, pem, TEST_ISSUER, TEST_AUDIENCE, now - 1, now + 60);
        let mut group = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let auth = format!("Bearer {token}");
            let verifier = verifier.clone();
            group.spawn(async move {
                verifier.verify_authorization(Some(&auth)).await.unwrap();
            });
        }
        while let Some(r) = group.join_next().await {
            r.unwrap();
        }
        assert_eq!(fixture.request_count(), round);
    }
}

#[tokio::test]
async fn jwks_failure_is_shared_by_waiters() {
    let fixture = JwksFixture::start(serde_json::json!({"keys":false})).await;
    let verifier = verifier(fixture.url.clone(), default_test_policy());
    let results = tokio::join!(verifier.cached_jwks(), verifier.cached_jwks());
    assert!(results.0.is_err() && results.1.is_err());
    assert_eq!(fixture.request_count(), 1);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn busy_delivery_requests_retry_without_running_the_handler() {
    let window = memory_replay_window(Duration::from_secs(60));
    let entered = tokio::sync::Notify::new();
    let release = tokio::sync::Notify::new();
    let first = submit_deduped_with("test", &window, "busy", || async {
        entered.notify_one();
        release.notified().await;
        SubmitResponseBody::Accepted
    });
    let duplicate = async {
        entered.notified().await;
        let result = submit_deduped_with("test", &window, "busy", || async {
            panic!("competing delivery ran the handler")
        })
        .await;
        release.notify_one();
        result
    };
    assert_eq!(
        tokio::join!(first, duplicate),
        (SubmitResponseBody::Accepted, SubmitResponseBody::Retry)
    );
    assert!(window.contains("busy").await.unwrap());
}
