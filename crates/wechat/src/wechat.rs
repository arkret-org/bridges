//! WeChat (WeChat Work / Official Account) adapter (reqwest).
//!
//! - Inbound (WeChat -> arkret): WeChat callbacks are accepted at `/webhooks/wechat`. Inbound
//!   **delivery (POST) requires safe mode** (EncodingAESKey configured): only `msg_signature`
//!   covers the request body, so plaintext POST deliveries are rejected fail-closed. The GET
//!   subscription handshake still echoes in either mode.
//! - Outbound (arkret -> WeChat): [`MessageBridge::send_to_app`] uses `ctx.http` to first exchange
//!   corp_id/corp_secret (or app_id/app_secret) for an `access_token`, then POST to the WeChat Work
//!   app-message / Official Account customer-service-message API.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageRef, InboundAppMessage, MessageBridge, MessageContext, OutboundAppMessage,
    SenderRenderStyle, VendorTokenCheck, fetch_vendor_token, json_scalar_id_string,
    send_json_expect, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// WeChat API success flag: top-level `errcode == 0`.
fn wechat_errcode_ok(body: &Value) -> bool {
    body["errcode"].as_i64() == Some(0)
}

const WECHAT_OFFICIAL_BASE: &str = "https://api.weixin.qq.com/cgi-bin";
const WECHAT_WORK_BASE: &str = "https://qyapi.weixin.qq.com/cgi-bin";
const WECHAT_TIMESTAMP_WINDOW_SECS: i64 = 5 * 60;

/// WeChat bridge adapter.
pub struct WechatApp {
    /// WeChat Work corp_id or Official Account app_id.
    cred_id: String,
    /// WeChat Work corp_secret or Official Account app_secret.
    cred_secret: String,
    /// WeChat Work app agent_id (required to send app messages); None for Official Account
    /// customer-service messages.
    agent_id: Option<i64>,
    /// Callback Token used to verify the `signature` of inbound calls
    /// (`sha1(sort(token, timestamp, nonce))`). Required (fail closed).
    webhook_token: String,
    /// Required EncodingAESKey (43-char base64). Inbound callbacks run
    /// in **safe mode**: the body is AES-256-CBC encrypted and authenticated by
    /// `msg_signature = sha1(sort(token, timestamp, nonce, encrypt))`.
    aes_key: WechatAesKey,
    token_cache: TokenCache,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(WechatApp, cred_secret, webhook_token);

/// 32-byte AES key decoded from a 43-char EncodingAESKey. WeChat safe mode uses
/// AES-256-CBC with the IV taken as the first 16 bytes of this key.
#[derive(Clone)]
struct WechatAesKey([u8; 32]);

arkret_bridge_messaging::runtime::zeroize_on_drop!(WechatAesKey, 0);

impl WechatAesKey {
    /// Decode `EncodingAESKey` (43-char standard base64 without padding) into the
    /// 32-byte AES key. WeChat documents appending a single `=` before decoding.
    fn from_encoding_key(encoding_aes_key: &str) -> Option<Self> {
        let key = encoding_aes_key.trim();
        if key.len() != 43 {
            return None;
        }
        let decoded = webhook::base64_decode(&format!("{key}="))?;
        let bytes: [u8; 32] = decoded.try_into().ok()?;
        Some(Self(bytes))
    }
}

impl WechatApp {
    /// Build the adapter, decoding the optional EncodingAESKey. Returns an error
    /// when an EncodingAESKey is configured but malformed (fail closed rather
    /// than silently dropping safe mode). This is the single, fallible
    /// constructor (`new(...) -> Result<Self>`), keeping the bridge constructor
    /// convention uniform with the other adapters' `new`.
    pub fn new(
        cred_id: impl Into<String>,
        cred_secret: impl Into<String>,
        agent_id: Option<i64>,
        webhook_token: impl Into<String>,
        encoding_aes_key: String,
        token_cache: TokenCache,
    ) -> Result<Self> {
        let aes_key = WechatAesKey::from_encoding_key(&encoding_aes_key).ok_or_else(|| {
            BridgeError::Config(
                "WeChat encoding_aes_key must be a 43-character base64 EncodingAESKey".to_owned(),
            )
        })?;
        Ok(Self {
            cred_id: cred_id.into(),
            cred_secret: cred_secret.into(),
            agent_id,
            webhook_token: webhook_token.into(),
            aes_key,
            token_cache,
        })
    }

    fn mode(&self) -> WechatMode {
        if self.agent_id.is_some() {
            WechatMode::Work
        } else {
            WechatMode::OfficialAccount
        }
    }

    /// Returns an `access_token`, served from the cache until it nears the
    /// vendor-reported expiry, then re-fetched.
    async fn access_token(&self, ctx: &Arc<MessageContext>) -> Result<String> {
        fetch_vendor_token(
            &self.token_cache,
            "WeChat token",
            VendorTokenCheck::JsonBody(|body| {
                body.get("errcode").is_none() || wechat_errcode_ok(body)
            }),
            "/access_token",
            "/expires_in",
            || {
                let request = match self.mode() {
                    WechatMode::Work => ctx
                        .http
                        .get(format!("{WECHAT_WORK_BASE}/gettoken"))?
                        .query(&[("corpid", &self.cred_id), ("corpsecret", &self.cred_secret)]),
                    WechatMode::OfficialAccount => ctx
                        .http
                        .get(format!("{WECHAT_OFFICIAL_BASE}/token"))?
                        .query(&[
                            ("grant_type", "client_credential"),
                            ("appid", self.cred_id.as_str()),
                            ("secret", self.cred_secret.as_str()),
                        ]),
                };
                Ok(request)
            },
        )
        .await
    }
}

#[async_trait]
impl MessageBridge for WechatApp {
    fn name(&self) -> &str {
        "wechat"
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let token = self
            .access_token(&ctx)
            .await
            .map_err(BridgeError::before_send)?;

        let text = msg.rendered_body(SenderRenderStyle::Plain);

        let (url, payload) = match self.mode() {
            WechatMode::Work => (
                format!("{WECHAT_WORK_BASE}/message/send"),
                json!({
                    "touser": msg.app_channel,
                    "msgtype": "text",
                    "agentid": self.agent_id,
                    "text": { "content": text },
                }),
            ),
            WechatMode::OfficialAccount => (
                format!("{WECHAT_OFFICIAL_BASE}/message/custom/send"),
                json!({
                    "touser": msg.app_channel,
                    "msgtype": "text",
                    "text": { "content": text },
                }),
            ),
        };

        let body = send_json_expect(
            ctx.http
                .post(&url)?
                .query(&[("access_token", token)])
                .json(&payload),
            "WeChat send",
            wechat_errcode_ok,
        )
        .await?;
        // Official Account customer-service sends acknowledge without a message ID.
        let message_id = body
            .get("msgid")
            .and_then(json_scalar_id_string)
            .unwrap_or_default();
        if matches!(self.mode(), WechatMode::Work) && message_id.trim().is_empty() {
            return Err(BridgeError::Runtime(
                "WeCom send missing message receipt".into(),
            ));
        }
        Ok(AppMessageRef::Single(message_id))
    }

    async fn redact_in_app(&self, ctx: Arc<MessageContext>, _: &str, id: &str) -> Result<()> {
        if !matches!(self.mode(), WechatMode::Work) || id.is_empty() {
            return Err(BridgeError::App(
                "Recall requires a WeCom application message ID".into(),
            ));
        }
        let token = self.access_token(&ctx).await?;
        send_json_expect(
            ctx.http
                .post(format!("{WECHAT_WORK_BASE}/message/recall"))?
                .query(&[("access_token", token)])
                .json(&json!({"msgid": id})),
            "WeCom recall",
            wechat_errcode_ok,
        )
        .await?;
        Ok(())
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        let webhook_token = self.webhook_token.clone();
        if webhook_token.trim().is_empty() {
            return Err(BridgeError::Config(
                "WeChat webhook_token is required".into(),
            ));
        }
        // BRG-SEC-002: `unix_timestamp_is_fresh` accepts |now-ts| <= window, so
        // the acceptance window spans 2*window (past+future). The replay TTL
        // must cover the whole window or a captured delivery could be replayed in
        // the off-window gap.
        let replay_window = ctx.replay_window(Duration::from_secs(
            2 * WECHAT_TIMESTAMP_WINDOW_SECS as u64 + 2,
        ));
        Ok(Some(
            salvo::Router::with_path("webhooks/wechat")
                .hoop(affix_state::inject(WechatWebhookState {
                    ctx,
                    webhook_token,
                    aes_key: self.aes_key.clone(),
                    work_account: self.agent_id.is_some(),
                    cred_id: self.cred_id.clone(),
                    replay_window,
                }))
                .get(wechat_verify)
                .post(wechat_delivery),
        ))
    }
}

#[derive(Clone, Copy)]
enum WechatMode {
    Work,
    OfficialAccount,
}

#[derive(Clone)]
struct WechatWebhookState {
    ctx: Arc<MessageContext>,
    /// Callback Token for `signature` verification.
    webhook_token: String,
    work_account: bool,
    aes_key: WechatAesKey,
    /// Configured corp_id / app_id, checked against the receiveid trailer of a
    /// safe-mode decrypted body.
    cred_id: String,
    replay_window: Arc<webhook::ReplayWindow>,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(WechatWebhookState, webhook_token);

/// Verify the WeChat server-verification `signature` query parameter, which is
/// `sha1(sort(token, timestamp, nonce))`, in constant time. Plaintext mode
/// cannot authenticate the body, so delivery handlers also bind each accepted
/// query triple to a short replay window.
#[derive(Default)]
struct WechatSignatureInput {
    signature: String,
    timestamp: String,
    nonce: String,
}

fn wechat_signature_input(req: &Request) -> WechatSignatureInput {
    WechatSignatureInput {
        signature: req.query::<String>("signature").unwrap_or_default(),
        timestamp: req.query::<String>("timestamp").unwrap_or_default(),
        nonce: req.query::<String>("nonce").unwrap_or_default(),
    }
}

fn wechat_signature_ok(token: &str, input: &WechatSignatureInput) -> bool {
    if token.is_empty()
        || input.signature.is_empty()
        || input.timestamp.is_empty()
        || input.nonce.is_empty()
    {
        return false;
    }
    if !webhook::unix_timestamp_is_fresh(
        &input.timestamp,
        std::time::Duration::from_secs(WECHAT_TIMESTAMP_WINDOW_SECS as u64),
    ) {
        return false;
    }
    let expected = webhook::sha1_hex_sorted(&[token, &input.timestamp, &input.nonce]);
    webhook::constant_time_eq(expected.as_bytes(), input.signature.as_bytes())
}

/// Verify the WeChat **safe mode** `msg_signature`, which authenticates the
/// encrypted body: `msg_signature = sha1(sort(token, timestamp, nonce, encrypt))`.
/// Constant-time compared. The `signature` field of `input` carries the
/// `msg_signature` query parameter in safe mode.
fn wechat_msg_signature_ok(
    token: &str,
    input: &WechatSignatureInput,
    encrypt: &str,
    timestamp_window_secs: i64,
) -> bool {
    if token.is_empty()
        || input.signature.is_empty()
        || input.timestamp.is_empty()
        || input.nonce.is_empty()
        || encrypt.is_empty()
    {
        return false;
    }
    if !webhook::unix_timestamp_is_fresh(
        &input.timestamp,
        std::time::Duration::from_secs(timestamp_window_secs as u64),
    ) {
        return false;
    }
    let expected = webhook::sha1_hex_sorted(&[token, &input.timestamp, &input.nonce, encrypt]);
    webhook::constant_time_eq(expected.as_bytes(), input.signature.as_bytes())
}

/// Decrypt a WeChat safe-mode `Encrypt` payload. The base64-decoded ciphertext is
/// AES-256-CBC under the EncodingAESKey-derived key, with the IV being the first
/// 16 bytes of that key. The recovered plaintext is:
///   16-byte random prefix || 4-byte network-order msg length || msg || receiveid
/// where `receiveid` MUST equal the configured corp_id / app_id. Returns the
/// inner `msg` (the original XML) only when every check passes; `None` otherwise
/// (fail closed, no padding-oracle branching surfaced to the caller).
fn wechat_decrypt_safe_mode(
    key: &WechatAesKey,
    expected_receiveid: &str,
    encrypt: &str,
) -> Option<String> {
    let ciphertext = webhook::base64_decode(encrypt)?;
    let iv = &key.0[..16];
    let plain = webhook::aes_cbc_decrypt(&key.0, iv, &ciphertext)?;
    // 16-byte random prefix + 4-byte length header is the minimum.
    if plain.len() < 20 {
        return None;
    }
    let msg_len = u32::from_be_bytes([plain[16], plain[17], plain[18], plain[19]]) as usize;
    let msg_start: usize = 20;
    let msg_end = msg_start.checked_add(msg_len)?;
    if msg_end > plain.len() {
        return None;
    }
    let receiveid = &plain[msg_end..];
    // Constant-time bind the trailing receiveid to the configured credential id.
    if !webhook::constant_time_eq(receiveid, expected_receiveid.as_bytes()) {
        return None;
    }
    String::from_utf8(plain[msg_start..msg_end].to_vec()).ok()
}

/// Build the safe-mode signature input from a request: in safe mode the
/// authenticating query parameter is `msg_signature` (not `signature`).
fn wechat_msg_signature_input(req: &Request) -> WechatSignatureInput {
    WechatSignatureInput {
        signature: req.query::<String>("msg_signature").unwrap_or_default(),
        timestamp: req.query::<String>("timestamp").unwrap_or_default(),
        nonce: req.query::<String>("nonce").unwrap_or_default(),
    }
}

#[handler]
async fn wechat_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<WechatWebhookState>(depot, res) else {
        return;
    };
    let echostr = req.query::<String>("echostr").unwrap_or_default();
    if echostr.is_empty() {
        webhook::bad_request(res, "missing echostr");
        return;
    }
    // Safe mode: `echostr` is the encrypted payload, authenticated by
    // `msg_signature = sha1(sort(token, timestamp, nonce, echostr))`. Echo the
    // decrypted plaintext after verifying.
    if state.work_account {
        let sig_input = wechat_msg_signature_input(req);
        if !wechat_msg_signature_ok(
            &state.webhook_token,
            &sig_input,
            &echostr,
            WECHAT_TIMESTAMP_WINDOW_SECS,
        ) {
            webhook::unauthorized(res, "WeChat msg_signature mismatch");
            return;
        }
        match wechat_decrypt_safe_mode(&state.aes_key, &state.cred_id, &echostr) {
            Some(plain) => webhook::ok_text(res, plain),
            None => webhook::unauthorized(res, "WeChat echostr decryption failed"),
        }
        return;
    }
    // Official Account subscription: only echo `echostr` after the server-verification signature
    // checks out.
    let signature_input = wechat_signature_input(req);
    if !wechat_signature_ok(&state.webhook_token, &signature_input) {
        webhook::unauthorized(res, "WeChat signature mismatch");
        return;
    }
    if echostr.len() > 256
        || !echostr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        webhook::bad_request(res, "invalid challenge");
        return;
    }
    let key = format!(
        "wechat/handshake/{}/{}",
        state.cred_id, signature_input.signature
    );
    match state.replay_window.check_and_record(key).await {
        Ok(webhook::ReplayGuardVerdict::Fresh) => webhook::ok_text(res, echostr),
        Ok(webhook::ReplayGuardVerdict::Replay) => webhook::unauthorized(res, "replayed challenge"),
        Err(_) => webhook::submission_retry(res),
    }
}

#[handler]
async fn wechat_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<WechatWebhookState>(depot, res) else {
        return;
    };

    // Read raw body first (bounded by `MAX_WEBHOOK_BODY_BYTES`).
    let Some(payload) = webhook::raw_body(req, res).await else {
        return;
    };
    let xml = match std::str::from_utf8(&payload) {
        Ok(text) => text,
        Err(err) => {
            webhook::bad_request(res, format!("WeChat payload is not UTF-8: {err}"));
            return;
        }
    };

    let sig_input = wechat_msg_signature_input(req);
    let envelope = parse_wechat_xml(xml);
    let Some(encrypt) = envelope.encrypt else {
        webhook::bad_request(res, "WeChat safe mode requires an Encrypt body");
        return;
    };
    if !wechat_msg_signature_ok(
        &state.webhook_token,
        &sig_input,
        &encrypt,
        WECHAT_TIMESTAMP_WINDOW_SECS,
    ) {
        webhook::unauthorized(res, "WeChat msg_signature mismatch");
        return;
    }
    let inner_xml = match wechat_decrypt_safe_mode(&state.aes_key, &state.cred_id, &encrypt) {
        Some(plain) => plain,
        None => {
            webhook::unauthorized(res, "WeChat safe-mode decryption failed");
            return;
        }
    };

    let fields = parse_wechat_xml(&inner_xml);
    let Some(user) = fields.from_user.filter(|user| !user.trim().is_empty()) else {
        webhook::bad_request(res, "WeChat sender missing");
        return;
    };
    let channel = match fields.chat_id {
        Some(chat) if state.work_account && !chat.trim().is_empty() => chat,
        Some(_) => {
            webhook::bad_request(res, "Invalid WeChat chat identity");
            return;
        }
        None => user.clone(),
    };
    if fields.msg_type.as_deref() != Some("text") {
        if let Some(message_id) = fields.msg_id.filter(|id| !id.is_empty())
            && webhook::unsupported_media_deduped(
                &state.ctx,
                &state.replay_window,
                "wechat",
                channel,
                user,
                message_id,
                fields.msg_type.as_deref().unwrap_or("unknown"),
            )
            .await
                == webhook::SubmitResponseBody::Retry
        {
            webhook::submission_retry(res);
            return;
        }
        webhook::ok_text(res, "success");
        return;
    }
    let Some(content) = fields.content else {
        webhook::ok_text(res, "success");
        return;
    };
    let Some(message_id) = fields.msg_id.filter(|id| !id.is_empty()) else {
        webhook::bad_request(res, "WeChat MsgId missing");
        return;
    };
    let outcome = webhook::submit_deduped(
        state.ctx.clone(),
        "wechat",
        &state.replay_window,
        InboundAppMessage {
            mentioned_users: Vec::new(),
            reply_to_id: None,
            app_channel: channel,
            app_user: user,
            app_message_id: message_id,
            body: content,
        },
    )
    .await;
    match outcome {
        // WeChat treats the literal body "success" as acknowledgement.
        webhook::SubmitResponseBody::Accepted => webhook::ok_text(res, "success"),
        webhook::SubmitResponseBody::Retry => webhook::submission_retry(res),
    }
}

/// The subset of a WeChat callback `<xml>` envelope this bridge reads. Both the
/// outer safe-mode envelope (only `<Encrypt>` populated) and the inner decrypted
/// message map to this one shape. `quick_xml::de` transparently handles text and
/// `<![CDATA[..]]>` element bodies, so there is no Text/CData branching, and
/// `#[serde(default)]` makes every field optional (absent elements stay `None`).
#[derive(Default, serde::Deserialize)]
#[serde(rename = "xml", default)]
struct WechatXmlFields {
    #[serde(rename = "FromUserName")]
    from_user: Option<String>,
    #[serde(rename = "ChatId", alias = "ChatID")]
    chat_id: Option<String>,
    #[serde(rename = "MsgType")]
    msg_type: Option<String>,
    #[serde(rename = "Content")]
    content: Option<String>,
    #[serde(rename = "MsgId")]
    msg_id: Option<String>,
    #[serde(rename = "Encrypt")]
    encrypt: Option<String>,
}

/// Deserialize a WeChat callback XML envelope into [`WechatXmlFields`]. Malformed
/// XML yields an all-`None` envelope (fields the callers already treat as absent),
/// matching the previous fail-soft parsing.
fn parse_wechat_xml(xml: &str) -> WechatXmlFields {
    quick_xml::de::from_str(xml).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn encrypted_delivery_checks_freshness_and_signature_before_decrypting() {
        use arkret_bridge_messaging::test_support::{config, context};
        use salvo::http::StatusCode;
        use salvo::test::TestClient;

        let mut cfg = config();
        cfg.bridge.bridge_id = "wechat".into();
        let ctx = context::<WechatApp>(cfg).await;
        let app = WechatApp::new(
            "app",
            "secret",
            None,
            "token",
            "A".repeat(43),
            ctx.token_cache("wechat"),
        )
        .unwrap();
        let encrypted = encrypt_safe_mode(
            &app.aes_key,
            "app",
            "<xml><FromUserName>sender</FromUserName><MsgType>event</MsgType></xml>",
        );
        let service = salvo::Service::new(Arc::new(app).webhook_router(ctx).unwrap().unwrap());
        let now = current_unix_timestamp();
        for (time, tamper, expected) in [
            ("1", false, StatusCode::UNAUTHORIZED),
            (&now, true, StatusCode::UNAUTHORIZED),
            (&now, false, StatusCode::OK),
        ] {
            let sig = webhook::sha1_hex_sorted(&["token", time, "nonce", &encrypted]);
            let mut payload = encrypted.clone();
            if tamper {
                payload.push('A');
            }
            let response=TestClient::post(format!("http://bridge.example/webhooks/wechat?timestamp={time}&nonce=nonce&msg_signature={sig}"))
                .body(format!("<xml><Encrypt>{payload}</Encrypt></xml>")).send(&service).await;
            assert_eq!(response.status_code, Some(expected));
        }
        let sig = webhook::sha1_hex_sorted(&["token", &now, "nonce"]);
        for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
            let response=TestClient::get(format!("http://bridge.example/webhooks/wechat?timestamp={now}&nonce=nonce&signature={sig}&echostr=abc")).send(&service).await;
            assert_eq!(response.status_code, Some(expected));
        }
    }

    fn current_unix_timestamp() -> String {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string()
    }

    #[test]
    fn wechat_signature_accepts_fresh_matching_query() {
        let token = "callback-token";
        let timestamp = current_unix_timestamp();
        let nonce = "nonce-1".to_owned();
        let signature = webhook::sha1_hex_sorted(&[token, &timestamp, &nonce]);
        let input = WechatSignatureInput {
            signature,
            timestamp,
            nonce,
        };

        assert!(wechat_signature_ok(token, &input));
    }

    #[test]
    fn wechat_signature_rejects_stale_query() {
        let token = "callback-token";
        let timestamp = "1700000000".to_owned();
        let nonce = "nonce-1".to_owned();
        let signature = webhook::sha1_hex_sorted(&[token, &timestamp, &nonce]);
        let input = WechatSignatureInput {
            signature,
            timestamp,
            nonce,
        };

        assert!(!wechat_signature_ok(token, &input));
    }

    /// Encrypt `msg` into a WeChat safe-mode `Encrypt` base64 string using the
    /// documented envelope: 16B random || 4B BE length || msg || receiveid.
    fn encrypt_safe_mode(key: &WechatAesKey, receiveid: &str, msg: &str) -> String {
        use base64::Engine as _;
        use cbc::Encryptor;
        use cbc::cipher::block_padding::Pkcs7;
        use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

        let mut plain = Vec::new();
        plain.extend_from_slice(&[0u8; 16]); // random prefix (fixed for the test)
        plain.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        plain.extend_from_slice(msg.as_bytes());
        plain.extend_from_slice(receiveid.as_bytes());

        let iv = &key.0[..16];
        let mut buf = vec![0u8; plain.len() + 16];
        let ct = Encryptor::<aes::Aes256>::new_from_slices(&key.0, iv)
            .unwrap()
            .encrypt_padded_b2b::<Pkcs7>(&plain, &mut buf)
            .unwrap();
        base64::engine::general_purpose::STANDARD.encode(ct)
    }

    fn sample_aes_key() -> WechatAesKey {
        // 43-char base64 -> 32 bytes. Use a deterministic key for the test.
        let encoding = "A".repeat(43);
        WechatAesKey::from_encoding_key(&encoding).expect("valid encoding key")
    }

    #[test]
    fn encoding_aes_key_requires_43_chars() {
        assert!(WechatAesKey::from_encoding_key(&"A".repeat(43)).is_some());
        assert!(WechatAesKey::from_encoding_key(&"A".repeat(42)).is_none());
        assert!(WechatAesKey::from_encoding_key("not-base64-#####").is_none());
    }

    #[test]
    fn safe_mode_decrypts_and_binds_receiveid() {
        let key = sample_aes_key();
        let receiveid = "wx-corp-id";
        let msg = "<xml><FromUserName><![CDATA[u1]]></FromUserName>\
                   <MsgType><![CDATA[text]]></MsgType>\
                   <Content><![CDATA[hello safe]]></Content><MsgId>99</MsgId></xml>";
        let encrypt = encrypt_safe_mode(&key, receiveid, msg);

        // Correct receiveid recovers the inner XML.
        let recovered = wechat_decrypt_safe_mode(&key, receiveid, &encrypt).expect("decrypt");
        assert_eq!(recovered, msg);
        let fields = parse_wechat_xml(&recovered);
        assert_eq!(fields.content.as_deref(), Some("hello safe"));

        // Wrong receiveid fails closed.
        assert!(wechat_decrypt_safe_mode(&key, "other-corp", &encrypt).is_none());
        // Tampered ciphertext fails closed.
        let mut bad = encrypt.clone();
        bad.push('A');
        assert!(wechat_decrypt_safe_mode(&key, receiveid, &bad).is_none());
    }

    #[test]
    fn msg_signature_matches_sorted_sha1() {
        let token = "callback-token";
        let timestamp = current_unix_timestamp();
        let nonce = "n-1".to_owned();
        let encrypt = "ENCRYPTED-PAYLOAD";
        let signature = webhook::sha1_hex_sorted(&[token, &timestamp, &nonce, encrypt]);
        let input = WechatSignatureInput {
            signature,
            timestamp,
            nonce,
        };
        assert!(wechat_msg_signature_ok(
            token,
            &input,
            encrypt,
            WECHAT_TIMESTAMP_WINDOW_SECS
        ));
        // Different encrypt body invalidates the signature (body is authenticated).
        assert!(!wechat_msg_signature_ok(
            token,
            &input,
            "OTHER",
            WECHAT_TIMESTAMP_WINDOW_SECS
        ));
    }

    #[test]
    fn parse_wechat_xml_reads_text_message_fields() {
        let fields = parse_wechat_xml(
            r#"<xml>
                <FromUserName><![CDATA[user-openid]]></FromUserName>
                <MsgType><![CDATA[text]]></MsgType>
                <Content><![CDATA[hello]]></Content>
                <MsgId>12345</MsgId>
            </xml>"#,
        );

        assert_eq!(fields.from_user.as_deref(), Some("user-openid"));
        assert_eq!(fields.msg_type.as_deref(), Some("text"));
        assert_eq!(fields.content.as_deref(), Some("hello"));
        assert_eq!(fields.msg_id.as_deref(), Some("12345"));
    }

    #[test]
    fn wechat_msgid_accepts_numeric_and_string_values() {
        assert_eq!(
            json_scalar_id_string(&json!(" 12345 ")).as_deref(),
            Some(" 12345 ")
        );
        assert_eq!(
            json_scalar_id_string(&json!(12345)).as_deref(),
            Some("12345")
        );
    }
}
