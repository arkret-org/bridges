//! Small helpers for adapter-owned Salvo webhook handlers.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::{Aes128, Aes256};
pub use arkret_bridge_runtime::ReplayGuardVerdict;
use arkret_bridge_runtime::db::{DbReplayGuardStore, DeliveryClaim, DeliveryLease};
use arkret_bridge_runtime::{ReplayGuardStore, Result as BridgeResult, VendorHttp, run_blocking};
use base64::Engine as _;
use cbc::Decryptor;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::{InboundAppMessage, MessageContext};

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

pub(crate) const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;
const JWT_JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const JWT_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Constant-time byte-slice equality. Use for all signature/secret comparisons
/// to avoid leaking match position through early-exit timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // A length mismatch short-circuits (the length itself is not secret); when
    // lengths match, `subtle` performs a fixed-time comparison.
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Parse a Unix timestamp in seconds and verify that it is within `max_skew`
/// of the local clock. Malformed timestamps and clock errors fail closed.
pub fn unix_timestamp_is_fresh(timestamp: &str, max_skew: Duration) -> bool {
    let Ok(ts) = timestamp.trim().parse::<i64>() else {
        return false;
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    (now.as_secs() as i64).abs_diff(ts) <= max_skew.as_secs()
}

// Signed event time is the original occurrence, including on redelivery.
// Keep a bounded retry horizon, with room for future skew and second rounding.
const SIGNED_EVENT_AGE_SECS: u64 = 7 * 24 * 60 * 60;
const FUTURE_SKEW_SECS: u64 = 60;
pub const SIGNED_EVENT_REPLAY_TTL: Duration =
    Duration::from_secs(SIGNED_EVENT_AGE_SECS + FUTURE_SKEW_SECS + 2);

pub fn signed_event_is_fresh(at: Duration) -> bool {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    now.saturating_sub(at) <= Duration::from_secs(SIGNED_EVENT_AGE_SECS)
        && at.saturating_sub(now) <= Duration::from_secs(FUTURE_SKEW_SECS)
}

/// Durable replay guard for webhook schemes whose vendor verification does not
/// cover a unique per-body token. The key should contain the stable platform
/// message/delivery id (or timestamp + signature material) that must be
/// accepted at most once during the source's freshness window.
///
/// Backed by a shared [`ReplayGuardStore`] (bridge database), so the guard
/// holds across restarts and across horizontally scaled replicas — a captured
/// delivery cannot be replayed against a freshly restarted or sibling replica
/// inside the TTL. Keys are only recorded for deliveries that already passed
/// source verification, bounding table growth to legitimate traffic. Build via
/// [`MessageContext::replay_window`](crate::MessageContext::replay_window).
pub struct ReplayWindow {
    store: Arc<DbReplayGuardStore>,
    ttl_secs: i64,
}

impl ReplayWindow {
    pub fn new(store: Arc<DbReplayGuardStore>, ttl: Duration) -> Self {
        Self {
            store,
            ttl_secs: ttl.as_secs().clamp(1, i64::MAX as u64) as i64,
        }
    }

    /// None means a completed delivery. A live competitor or lost lease
    /// always requests redelivery. Cancellation leaves a bounded lease.
    async fn deliver<T>(
        &self,
        key: &str,
        mut work: std::pin::Pin<Box<impl Future<Output = (T, bool)>>>,
    ) -> BridgeResult<Option<T>> {
        let retry =
            || arkret_bridge_runtime::BridgeError::Runtime("delivery lease unavailable".into());
        let lease = match Box::pin(self.store.claim_delivery(key)).await? {
            DeliveryClaim::Completed => return Ok(None),
            DeliveryClaim::Busy => return Err(retry()),
            DeliveryClaim::Acquired(lease) => lease,
        };
        let (value, completed) = loop {
            tokio::select! {
                value = &mut work => break value,
                _ = tokio::time::sleep(DeliveryLease::RENEW_AFTER) => {
                    if !Box::pin(lease.renew()).await? {
                        return Err(retry());
                    }
                }
            }
        };
        if !Box::pin(lease.settle(completed.then_some(self.ttl_secs))).await? {
            return Err(retry());
        }
        Ok(Some(value))
    }

    /// Returns whether the key is already present in the unexpired replay
    /// window without recording it. Store failures remain distinct so callers
    /// do not mistake unavailable persistence for a confirmed replay.
    pub async fn contains(&self, key: &str) -> BridgeResult<bool> {
        if key.trim().is_empty() {
            return Ok(false);
        }
        let store = self.store.clone();
        let key = key.to_owned();
        run_blocking(move || store.contains(&key)).await
    }

    /// Atomically classify and record a key as fresh or replayed. A store
    /// failure is returned separately and must produce a retriable webhook
    /// response, never a replay acknowledgement.
    pub async fn check_and_record(
        &self,
        key: impl Into<String>,
    ) -> BridgeResult<ReplayGuardVerdict> {
        let key = key.into();
        if key.trim().is_empty() {
            return Ok(ReplayGuardVerdict::Replay);
        }
        let store = self.store.clone();
        let ttl_secs = self.ttl_secs;
        run_blocking(move || store.check_and_record(&key, ttl_secs)).await
    }
}

/// Encoding of an HMAC digest as carried in a signature header.
#[derive(Clone, Copy, Debug)]
pub enum SigEncoding {
    /// Lowercase hex (e.g. Meta `sha256=...`).
    Hex,
    /// Standard base64 (e.g. LINE, DingTalk `sign`).
    Base64,
}

fn encode_digest(bytes: &[u8], enc: SigEncoding) -> String {
    match enc {
        SigEncoding::Hex => hex::encode(bytes),
        SigEncoding::Base64 => base64::engine::general_purpose::STANDARD.encode(bytes),
    }
}

/// Verify `provided` equals `HMAC-SHA256(secret, body)` rendered in `enc`,
/// using a constant-time comparison. Returns false on any keying error.
pub fn verify_hmac_sha256(secret: &[u8], body: &[u8], provided: &str, enc: SigEncoding) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let expected = encode_digest(&mac.finalize().into_bytes(), enc);
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// Verify `provided` equals `HMAC-SHA1(secret, body)` rendered in `enc`,
/// using a constant-time comparison.
pub fn verify_hmac_sha1(secret: &[u8], body: &[u8], provided: &str, enc: SigEncoding) -> bool {
    let Ok(mut mac) = HmacSha1::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let expected = encode_digest(&mac.finalize().into_bytes(), enc);
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// Verify a Meta (WhatsApp / Messenger) `X-Hub-Signature-256` header of the
/// form `sha256=<hex>` against `HMAC-SHA256(app_secret, raw_body)`.
pub fn verify_meta_x_hub_signature_256(app_secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.strip_prefix("sha256=") else {
        return false;
    };
    verify_hmac_sha256(app_secret, body, hex_sig, SigEncoding::Hex)
}

/// Handle the Meta (WhatsApp / Messenger) GET webhook verification handshake:
/// echo `hub.challenge` when `hub.mode == "subscribe"` and `hub.verify_token`
/// matches `verify_token` (constant time); reject with 401 otherwise. An empty
/// configured token always rejects (fail closed).
pub fn meta_hub_verify(req: &mut Request, res: &mut Response, verify_token: &str) {
    let mode = req.query::<String>("hub.mode").unwrap_or_default();
    let token = req.query::<String>("hub.verify_token").unwrap_or_default();
    let challenge = req.query::<String>("hub.challenge").unwrap_or_default();
    let token_ok =
        !verify_token.is_empty() && constant_time_eq(token.as_bytes(), verify_token.as_bytes());
    if mode == "subscribe" && token_ok {
        ok_text(res, challenge);
    } else {
        unauthorized(res, "Meta hub.verify_token mismatch");
    }
}

/// The fail-closed preamble shared by Meta (WhatsApp / Messenger) POST
/// delivery handlers: require a configured `app_secret`, read the raw body,
/// verify `X-Hub-Signature-256` over the exact wire bytes, then parse JSON.
/// On any failure the response is already rendered and `None` is returned.
pub async fn meta_signed_json_body(
    req: &mut Request,
    res: &mut Response,
    app_secret: &str,
) -> Option<(Vec<u8>, Value)> {
    // Fail closed: every POST delivery MUST carry a valid
    // `X-Hub-Signature-256: sha256=<hmac>` over the exact raw body.
    if app_secret.is_empty() {
        unauthorized(res, "Meta app_secret not configured");
        return None;
    }
    let raw = raw_body(req, res).await?;
    let signature = req
        .header::<String>("x-hub-signature-256")
        .unwrap_or_default();
    if !verify_meta_x_hub_signature_256(app_secret.as_bytes(), &raw, &signature) {
        unauthorized(res, "Meta X-Hub-Signature-256 mismatch");
        return None;
    }
    match serde_json::from_slice::<Value>(&raw) {
        Ok(body) => Some((raw, body)),
        Err(err) => {
            bad_request(res, format!("invalid Meta webhook JSON body: {err}"));
            None
        }
    }
}

/// Compute lowercase-hex `SHA1(parts sorted lexicographically, concatenated)`.
/// Used by WeChat server verification (`signature = sha1(sort(token, timestamp, nonce))`).
pub fn sha1_hex_sorted(parts: &[&str]) -> String {
    use sha1::Digest;
    let mut sorted: Vec<&str> = parts.to_vec();
    sorted.sort_unstable();
    let mut hasher = Sha1::new();
    hasher.update(sorted.concat().as_bytes());
    hex::encode(hasher.finalize())
}

/// Decode standard base64 (no URL-safe alphabet), returning `None` on any
/// malformed input. Shared by encrypted-callback schemes (WeChat EncodingAESKey,
/// Feishu Encrypt Key) that base64-encode the AES ciphertext.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(input.trim())
        .ok()
}

/// SHA-256 digest of `input` as a 32-byte array. Used by the Feishu Encrypt Key
/// mode, where the AES-256 key is `SHA256(encrypt_key)`.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// AES-CBC decrypt `ciphertext` under `key` (16 or 32 bytes -> AES-128 / AES-256)
/// and `iv` (16 bytes), stripping PKCS#7 padding. Returns `None` on any keying,
/// length, or padding error so callers can fail closed without branching on the
/// specific failure (which would leak a padding oracle). The ciphertext length
/// must be a non-zero multiple of the 16-byte block size.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let mut buf = ciphertext.to_vec();
    let plain = match key.len() {
        16 => Decryptor::<Aes128>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?,
        32 => Decryptor::<Aes256>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?,
        _ => return None,
    };
    Some(plain.to_vec())
}

/// Verify a Feishu `X-Lark-Signature` header, defined as the lowercase-hex
/// `SHA256(timestamp || nonce || encrypt_key || raw_body)` (a plain digest, not
/// an HMAC). Constant-time compared.
pub fn verify_lark_signature(
    encrypt_key: &[u8],
    timestamp: &str,
    nonce: &str,
    body: &[u8],
    provided: &str,
) -> bool {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(timestamp.as_bytes());
    hasher.update(nonce.as_bytes());
    hasher.update(encrypt_key);
    hasher.update(body);
    let expected = hex::encode(hasher.finalize());
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// Read the raw request body bytes, rendering a 400 and returning `None` on
/// failure. Needed by signature schemes that sign the exact wire bytes.
pub async fn raw_body(req: &mut Request, res: &mut Response) -> Option<Vec<u8>> {
    match req.payload().await {
        Ok(bytes) if bytes.len() <= MAX_WEBHOOK_BODY_BYTES => Some(bytes.to_vec()),
        Ok(bytes) => {
            payload_too_large(
                res,
                format!(
                    "webhook body is {} bytes; limit is {} bytes",
                    bytes.len(),
                    MAX_WEBHOOK_BODY_BYTES
                ),
            );
            None
        }
        Err(err) => {
            bad_request(res, format!("failed to read request body: {err}"));
            None
        }
    }
}

pub async fn json_body(req: &mut Request, res: &mut Response) -> Option<Value> {
    let bytes = raw_body(req, res).await?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => Some(value),
        Err(err) => {
            bad_request(res, format!("invalid JSON body: {err}"));
            None
        }
    }
}

pub fn ok_json(res: &mut Response, value: Value) {
    res.render(Json(value));
}

pub fn ok_text(res: &mut Response, value: impl Into<String>) {
    res.render(Text::Plain(value.into()));
}

pub fn bad_request(res: &mut Response, message: impl Into<String>) {
    res.status_code(StatusCode::BAD_REQUEST);
    res.render(Json(json!({ "ok": false, "error": message.into() })));
}

/// Fetch the typed per-bridge webhook state injected into the Salvo `Depot`.
///
/// Every webhook handler opens with the same prelude: pull its `XxxWebhookState`
/// out of the depot and short-circuit with `400 webhook state missing` when the
/// wiring is absent. This collapses that repeated `let Ok(state) = … else { … }`
/// into a single call: `let Some(state) = webhook::require_state::<T>(depot, res)
/// else { return; };`.
pub fn require_state<'a, T>(depot: &'a Depot, res: &mut Response) -> Option<&'a T>
where
    T: Send + Sync + 'static,
{
    match depot.get_typed::<T>() {
        Ok(state) => Some(state),
        Err(_) => {
            bad_request(res, "webhook state missing");
            None
        }
    }
}

pub fn unauthorized(res: &mut Response, message: impl Into<String>) {
    res.status_code(StatusCode::UNAUTHORIZED);
    res.render(Json(json!({ "ok": false, "error": message.into() })));
}

pub fn payload_too_large(res: &mut Response, message: impl Into<String>) {
    res.status_code(StatusCode::PAYLOAD_TOO_LARGE);
    res.render(Json(json!({ "ok": false, "error": message.into() })));
}

/// Configuration for webhook sources that authenticate with a Bearer JWT whose
/// signing keys are published as JWKS.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtAuthConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<SigningKey>,
}

#[derive(Deserialize)]
struct SigningKey {
    #[serde(default)]
    endorsements: Vec<String>,
    #[serde(flatten)]
    key: Jwk,
}

#[derive(Clone)]
struct CachedJwks {
    set: Arc<JwkSet>,
    expires_at: Instant,
}

/// Minimum interval between JWKS refreshes triggered by an unknown `kid`. Bounds
/// the outbound-amplification / upstream-rate-limit DoS where an attacker sends
/// JWTs with random kids to force one JWKS fetch each.
const JWKS_MISSING_KEY_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// JWKS-backed Bearer JWT verifier shared by Google Chat and Teams webhook
/// handlers.
pub struct JwtVerifier {
    config: JwtAuthConfig,
    http: VendorHttp,
    policy: JwtVerificationPolicy,
    jwks: RwLock<Option<CachedJwks>>,
    /// Only one request fetches a new set. Readers keep using unexpired keys.
    refresh: tokio::sync::Mutex<RefreshState>,
}

#[derive(Clone, Copy)]
struct JwtVerificationPolicy {
    cache_ttl: Duration,
    missing_key_refresh_min_interval: Duration,
    clock_skew: Duration,
}

impl Default for JwtVerificationPolicy {
    fn default() -> Self {
        Self {
            cache_ttl: JWT_JWKS_CACHE_TTL,
            missing_key_refresh_min_interval: JWKS_MISSING_KEY_REFRESH_MIN_INTERVAL,
            clock_skew: JWT_CLOCK_SKEW,
        }
    }
}

#[derive(Default)]
struct RefreshState {
    missing: Option<Instant>,
    failed: Option<Instant>,
}

enum JwtDecodeFailure {
    MissingKey,
    Invalid(String),
}

impl JwtVerifier {
    pub fn new(config: JwtAuthConfig, http: VendorHttp) -> Self {
        Self::new_with_policy(config, http, JwtVerificationPolicy::default())
    }

    fn new_with_policy(
        config: JwtAuthConfig,
        http: VendorHttp,
        policy: JwtVerificationPolicy,
    ) -> Self {
        // The workspace dependency graph can enable both jsonwebtoken crypto
        // backends, in which case the crate deliberately refuses to guess and
        // would panic on first use. This provider is scoped to vendor JWTs; it
        // is independent from Arkret Event signature verification.
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
        Self {
            config,
            http,
            policy,
            jwks: RwLock::new(None),
            refresh: Default::default(),
        }
    }

    pub async fn verify_authorization(
        &self,
        authorization: Option<&str>,
    ) -> std::result::Result<Value, String> {
        self.verify_for_channel(authorization, None).await
    }

    pub async fn verify_for_channel(
        &self,
        authorization: Option<&str>,
        channel: Option<&str>,
    ) -> std::result::Result<Value, String> {
        let token = bearer_token(authorization)?;
        let header = decode_header(token).map_err(|err| format!("JWT header is invalid: {err}"))?;
        if !matches!(header.alg, Algorithm::RS256) {
            return Err("JWT alg must be RS256".to_owned());
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.trim().is_empty())
            .ok_or_else(|| "JWT kid header is required".to_owned())?;

        let jwks = self.cached_jwks().await?;
        match self.decode_with_jwks(token, kid, &jwks, channel) {
            Ok(claims) => Ok(claims),
            Err(JwtDecodeFailure::MissingKey) => {
                let refreshed = self.refresh_jwks(Some(&jwks)).await?;
                self.decode_with_jwks(token, kid, &refreshed, channel)
                    .map_err(jwt_decode_failure_message)
            }
            Err(err) => Err(jwt_decode_failure_message(err)),
        }
    }

    async fn cached_jwks(&self) -> std::result::Result<Arc<JwkSet>, String> {
        let now = Instant::now();
        if let Some(cached) = self.jwks.read().await.as_ref()
            && cached.expires_at > now
        {
            return Ok(cached.set.clone());
        }
        self.refresh_jwks(None).await
    }

    async fn refresh_jwks(
        &self,
        outdated: Option<&Arc<JwkSet>>,
    ) -> std::result::Result<Arc<JwkSet>, String> {
        #[cfg(not(test))]
        if !self.config.jwks_url.starts_with("https://") {
            return Err("JWKS requires HTTPS".into());
        }
        let mut refresh = self.refresh.lock().await;
        // Another caller may have replaced exactly the set we tried.
        if let Some(cached) = self.jwks.read().await.as_ref()
            && cached.expires_at > Instant::now()
            && outdated.is_none_or(|old| !Arc::ptr_eq(old, &cached.set))
        {
            return Ok(cached.set.clone());
        }
        if refresh
            .failed
            .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
        {
            return Err("JWKS refresh unavailable".into());
        }
        if outdated.is_some() {
            if refresh
                .missing
                .is_some_and(|at| at.elapsed() < self.policy.missing_key_refresh_min_interval)
            {
                return Err("JWT kid is not present in JWKS".into());
            }
            refresh.missing = Some(Instant::now());
        }
        let result = self.load_jwks().await;
        refresh.failed = result.is_err().then(Instant::now);
        result
    }

    /// Prime a test verifier through a loopback-only HTTP client. Normal
    /// verification and all subsequent refreshes keep the production policy.
    #[cfg(all(feature = "test-support", feature = "sqlite"))]
    pub async fn local_fixture(config: JwtAuthConfig) -> std::result::Result<Self, String> {
        let http =
            VendorHttp::loopback(&config.jwks_url).map_err(|_| "expected loopback JWKS fixture")?;
        let verifier = Self::new(config, http);
        verifier.load_jwks().await?;
        Ok(verifier)
    }

    async fn load_jwks(&self) -> std::result::Result<Arc<JwkSet>, String> {
        let mut response = self
            .http
            .get(&self.config.jwks_url)
            .map_err(|_| "JWKS destination denied")?
            .send()
            .await
            .map_err(|_| "JWKS fetch failed")?;
        if !response.status().is_success() {
            return Err("JWKS fetch failed".into());
        }
        let mut bytes = Vec::new();
        // Microsoft's Connector key set includes certificate chains and
        // channel endorsements and already exceeds 750 KiB.
        const LIMIT: usize = 2 * 1024 * 1024;
        while let Some(chunk) = response.chunk().await.map_err(|_| "JWKS read failed")? {
            if chunk.len() > LIMIT - bytes.len() {
                return Err("JWKS response exceeds limit".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let set: JwkSet = serde_json::from_slice(&bytes).map_err(|_| "JWKS parse failed")?;
        let set = Arc::new(set);
        *self.jwks.write().await = Some(CachedJwks {
            set: set.clone(),
            expires_at: Instant::now() + self.policy.cache_ttl,
        });
        Ok(set)
    }

    fn decode_with_jwks(
        &self,
        token: &str,
        kid: &str,
        jwks: &JwkSet,
        channel: Option<&str>,
    ) -> std::result::Result<Value, JwtDecodeFailure> {
        let jwk = jwks
            .keys
            .iter()
            .find(|jwk| jwk.key.common.key_id.as_deref() == Some(kid))
            .ok_or(JwtDecodeFailure::MissingKey)?;
        if channel.is_some_and(|id| !jwk.endorsements.iter().any(|value| value == id)) {
            return Err(JwtDecodeFailure::Invalid("JWT channel not endorsed".into()));
        }
        let key = DecodingKey::from_jwk(&jwk.key)
            .map_err(|err| JwtDecodeFailure::Invalid(format!("JWT JWK is invalid: {err}")))?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_audience(&[self.config.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = self.policy.clock_skew.as_secs();
        let data = decode::<Value>(token, &key, &validation)
            .map_err(|err| JwtDecodeFailure::Invalid(format!("JWT verification failed: {err}")))?;
        Ok(data.claims)
    }
}

fn jwt_decode_failure_message(err: JwtDecodeFailure) -> String {
    match err {
        JwtDecodeFailure::MissingKey => "JWT kid is not present in JWKS".to_owned(),
        JwtDecodeFailure::Invalid(message) => message,
    }
}

fn bearer_token(authorization: Option<&str>) -> std::result::Result<&str, String> {
    let value = authorization
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Authorization Bearer JWT is required".to_owned())?;
    arkret::server::authorization_credential(value, arkret::server::AuthorizationScheme::Bearer)
        .ok_or_else(|| "Authorization scheme must be Bearer and contain one JWT".to_owned())
}

/// Outcome of forwarding one inbound app message to arkret. The webhook handler
/// turns this into the HTTP status the platform sees: a retriable failure (arkret
/// unreachable, connection pool exhausted) becomes 5xx so the platform redelivers;
/// a deterministic failure (no realm mapping, malformed input) and success both
/// stay 2xx (the message is not recoverable by redelivery, and the platform must
/// not be made to retry it forever).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitResponseBody {
    /// The message was accepted by arkret, or failed deterministically (no
    /// redelivery would help). Respond 2xx.
    Accepted,
    /// The message hit a transient failure; ask the platform to redeliver by
    /// responding 5xx. Inbound dedup (`event_for_channel_message`) makes the
    /// redelivery idempotent.
    Retry,
}

/// Forward one inbound app message and classify the result. A retriable error
/// (arkret unreachable, pool exhausted) yields [`SubmitResponseBody::Retry`]; success
/// and deterministic errors yield [`SubmitResponseBody::Accepted`]. On any error a
/// `ak.applet.bridge_error` Event is best-effort emitted so the failure is
/// auditable rather than silently logged (applet-integration §14/§16).
pub async fn submit(
    ctx: Arc<MessageContext>,
    label: &str,
    inbound: InboundAppMessage,
) -> SubmitResponseBody {
    match ctx.submit_app_message(inbound.clone()).await {
        Ok(_) => SubmitResponseBody::Accepted,
        Err(error) => {
            if ctx.report_inbound_failure(label, &inbound, &error).await {
                SubmitResponseBody::Retry
            } else {
                SubmitResponseBody::Accepted
            }
        }
    }
}

/// Acknowledge only after the change is durably submitted or classified.
pub async fn submit_change(
    ctx: &MessageContext,
    label: &str,
    change: crate::InboundAppChange,
) -> SubmitResponseBody {
    let result = ctx.submit_app_change(change.clone()).await;
    classify_change(ctx, label, change, result).await
}

/// A transport coordinate is local, and never becomes an invented signed event ID.
pub async fn submit_change_deduped(
    ctx: &MessageContext,
    label: &str,
    replay: &ReplayWindow,
    delivery_id: &str,
    change: crate::InboundAppChange,
) -> SubmitResponseBody {
    // Only a completed delivery can acknowledge a replay. An interrupted
    // replacement must resume its frozen remove/add submissions on retry.
    let key = format!("completed/{}", ctx.change_replay_key(&change, delivery_id));
    completed(ctx, label, replay, key, async {
        let result = ctx
            .submit_app_change_delivery(change.clone(), delivery_id)
            .await;
        classify_change(ctx, label, change, result).await
    })
    .await
}

async fn classify_change(
    ctx: &MessageContext,
    label: &str,
    change: crate::InboundAppChange,
    result: BridgeResult<crate::AppChangeOutcome>,
) -> SubmitResponseBody {
    if let Err(error) = result {
        let source = InboundAppMessage {
            mentioned_users: Vec::new(),
            reply_to_id: None,
            app_channel: change.app_channel,
            app_user: change.app_user,
            app_message_id: change.source_event_id.unwrap_or(change.app_message_id),
            body: String::new(),
        };
        if ctx.report_inbound_failure(label, &source, &error).await {
            return SubmitResponseBody::Retry;
        }
    }
    SubmitResponseBody::Accepted
}

/// Serialize equivalent callbacks locally before expensive evidence lookups.
/// Never claim a key on an unauthenticated or retriable result.
pub async fn verified_delivery(
    ctx: &MessageContext,
    replay: &ReplayWindow,
    identity: Value,
    res: &mut Response,
    process: impl AsyncFnOnce(&mut Response),
) {
    let cfg = &ctx.core().config;
    let scope = serde_json::to_vec(&(
        crate::ghost::bridge_protocol(cfg),
        crate::ghost::bridge_tenant(cfg),
        &cfg.arkret.applet_id,
        identity,
    ))
    .expect("JSON identity");
    let key = format!(
        "completed/webhook/{}",
        arkret_canonical::canonical::sha256_digest(scope)
    );
    ctx.core()
        .queue
        .run(&key, || async {
            let result = replay
                .deliver(
                    &key,
                    Box::pin(async {
                        let mut response = Response::new();
                        process(&mut response).await;
                        let success = response.status_code.unwrap_or(StatusCode::OK).is_success();
                        (response, success)
                    }),
                )
                .await;
            let mut response = match result {
                Ok(Some(response)) => response,
                Ok(None) => return ok_json(res, json!({"ok":true})),
                Err(_) => return submission_retry(res),
            };
            res.status_code(response.status_code.unwrap_or(StatusCode::OK));
            res.headers_mut().extend(response.headers().clone());
            let _ = res.replace_body(response.take_body());
        })
        .await;
}

fn create_key(ctx: &MessageContext, channel: &str, user: &str, id: &str, kind: &str) -> String {
    let cfg = &ctx.core().config;
    let bytes = serde_json::to_vec(&(
        crate::ghost::bridge_protocol(cfg),
        crate::ghost::bridge_tenant(cfg),
        &cfg.arkret.applet_id,
        channel,
        user,
        id,
        kind,
    ))
    .expect("serializable delivery coordinates");
    format!(
        "completed/create/{}",
        arkret_canonical::canonical::sha256_digest(bytes)
    )
}

pub async fn submit_deduped(
    ctx: Arc<MessageContext>,
    label: &str,
    replay: &ReplayWindow,
    inbound: InboundAppMessage,
) -> SubmitResponseBody {
    let key = create_key(
        &ctx,
        &inbound.app_channel,
        &inbound.app_user,
        &inbound.app_message_id,
        "text",
    );
    completed(
        &ctx,
        label,
        replay,
        key,
        Box::pin(submit(ctx.clone(), label, inbound)),
    )
    .await
}

pub async fn submit_media_deduped(
    ctx: &MessageContext,
    label: &str,
    replay: &ReplayWindow,
    channel: &str,
    user: &str,
    id: &str,
    forward: impl Future<Output = BridgeResult<String>>,
) -> SubmitResponseBody {
    let key = create_key(ctx, channel, user, id, "media");
    let forward = Box::pin(forward);
    completed(ctx, label, replay, key, async {
        match forward.await {
            Err(e) if e.is_retriable() => SubmitResponseBody::Retry,
            _ => SubmitResponseBody::Accepted,
        }
    })
    .await
}

pub async fn unsupported_media_deduped(
    ctx: &MessageContext,
    replay: &ReplayWindow,
    label: &str,
    channel: String,
    user: String,
    id: String,
    kind: impl AsRef<str>,
) -> SubmitResponseBody {
    let key = create_key(ctx, &channel, &user, &id, "unsupported");
    completed(ctx, label, replay, key, async {
        if ctx
            .report_unsupported_inbound_media(label, channel, user, id, kind)
            .await
        {
            SubmitResponseBody::Retry
        } else {
            SubmitResponseBody::Accepted
        }
    })
    .await
}

// The local queue avoids competing with ourselves. The SQL lease fences
// replicas. The durable publication identity covers crashes after a side effect.
async fn completed(
    ctx: &MessageContext,
    label: &str,
    replay: &ReplayWindow,
    key: String,
    work: impl Future<Output = SubmitResponseBody>,
) -> SubmitResponseBody {
    let work = Box::pin(work);
    ctx.core()
        .queue
        .run(&key, || {
            submit_deduped_with(label, replay, key.as_str(), || work)
        })
        .await
}

async fn submit_deduped_with<F, Fut>(
    label: &str,
    replay: &ReplayWindow,
    key: &str,
    submit_fresh: F,
) -> SubmitResponseBody
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = SubmitResponseBody>,
{
    match replay
        .deliver(
            key,
            Box::pin(async {
                let outcome = submit_fresh().await;
                (outcome, outcome == SubmitResponseBody::Accepted)
            }),
        )
        .await
    {
        Ok(Some(outcome)) => outcome,
        Ok(None) => SubmitResponseBody::Accepted,
        Err(error) => {
            tracing::debug!(bridge = label, %error, "delivery requires redelivery");
            SubmitResponseBody::Retry
        }
    }
}

/// Render the HTTP response for a [`SubmitResponseBody`] in the common (single
/// message, JSON body) case: `{"ok":true}` on accept, 5xx on retry.
pub fn respond_submit(res: &mut Response, outcome: SubmitResponseBody) {
    match outcome {
        SubmitResponseBody::Accepted => ok_json(res, json!({ "ok": true })),
        SubmitResponseBody::Retry => submission_retry(res),
    }
}

/// Render a 503 asking the platform to redeliver this webhook later.
pub fn submission_retry(res: &mut Response) {
    res.status_code(StatusCode::SERVICE_UNAVAILABLE);
    res.render(Json(
        json!({ "ok": false, "error": "transient upstream failure; retry later" }),
    ));
}

pub fn str_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

pub fn string_at(value: &Value, pointer: &str) -> Option<String> {
    str_at(value, pointer).map(str::to_owned)
}

pub fn non_empty_string_at(value: &Value, pointer: &str) -> Option<String> {
    string_at(value, pointer).filter(|s| !s.is_empty())
}

pub fn body_text_from_json_string(raw: &str, key: &str) -> String {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|value| value.get(key).and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| raw.to_owned())
}

#[cfg(any(test, all(feature = "test-support", feature = "sqlite")))]
pub(crate) mod jwt_fixture;
#[cfg(test)]
mod tests;
