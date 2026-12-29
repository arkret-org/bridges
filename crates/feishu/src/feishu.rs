//! Feishu / Lark adapter (reqwest).
//!
//! - Inbound (Feishu -> arkret): Feishu events are pushed via `/webhooks/feishu`.
//! - Outbound (arkret -> Feishu): [`MessageBridge::send_to_app`] uses `ctx.http` `POST https://open.feishu.cn/open-apis/im/v1/messages`,
//!   which first exchanges app_id/app_secret for a `tenant_access_token`.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, InboundAppChange, InboundAppMessage, MessageBridge,
    MessageContext, OutboundAppMessage, ReactionChange, ReactionEmoji, SenderRenderStyle,
    VendorTokenCheck, fetch_vendor_token, send_json_expect, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// Feishu / Lark API success flag: top-level `code == 0`.
fn feishu_code_ok(body: &Value) -> bool {
    body.get("code").and_then(Value::as_i64) == Some(0)
}

const FEISHU_BASE: &str = "https://open.feishu.cn/open-apis";
/// Freshness window for the `X-Lark-Request-Timestamp` carried by each delivery.
/// Deliveries whose timestamp is outside this skew (past or future) are rejected,
/// bounding the replay window the source signature alone cannot close.
const FEISHU_DELIVERY_MAX_SKEW: Duration = Duration::from_secs(300);
/// Feishu bridge adapter.
pub struct FeishuApp {
    app_id: String,
    app_secret: String,
    /// Event-subscription Verification Token. Inbound callbacks (challenge and
    /// events) MUST carry this token; compared in constant time (fail closed).
    verification_token: String,
    /// Event-subscription Encrypt Key (REQUIRED). Feishu encrypts the callback
    /// body (`{"encrypt": "..."}`) with AES-256-CBC under `SHA256(encrypt_key)`
    /// and signs every delivery with `X-Lark-Signature`. The bridge mandates this
    /// mode because plaintext callbacks carry no per-delivery body signature, and
    /// the bridge contract requires every inbound delivery to be source-verified
    /// (a one-time challenge / verification token is NOT a substitute). When the
    /// Encrypt Key is missing the webhook router is not mounted (fail closed).
    encrypt_key: Option<String>,
    token_cache: TokenCache,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(
    FeishuApp,
    app_secret,
    verification_token,
    encrypt_key
);

impl FeishuApp {
    pub fn new(
        app_id: impl Into<String>,
        app_secret: impl Into<String>,
        verification_token: impl Into<String>,
        encrypt_key: Option<String>,
        token_cache: TokenCache,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            app_secret: app_secret.into(),
            verification_token: verification_token.into(),
            encrypt_key: encrypt_key.filter(|k| !k.is_empty()),
            token_cache,
        }
    }

    /// Returns a `tenant_access_token`, served from the cache until it nears the
    /// vendor-reported expiry, then re-fetched via app_id/app_secret.
    async fn access_token(&self, ctx: &Arc<MessageContext>) -> Result<String> {
        fetch_vendor_token(
            &self.token_cache,
            "Feishu token",
            VendorTokenCheck::JsonBody(feishu_code_ok),
            "/tenant_access_token",
            "/expire",
            || {
                let url = format!("{FEISHU_BASE}/auth/v3/tenant_access_token/internal");
                let request = ctx.http.post(&url)?.json(&json!({
                    "app_id": self.app_id,
                    "app_secret": self.app_secret,
                }));
                Ok(request)
            },
        )
        .await
    }
}

fn feishu_user(id: &str) -> bool {
    id.strip_prefix("ou_").is_some_and(feishu_resource_id)
}

fn feishu_text(msg: &OutboundAppMessage) -> String {
    // Literal body and sender names cannot supply active <at> tags.
    let mut body = msg
        .rendered_body(SenderRenderStyle::Plain)
        .replace('<', "＜")
        .replace('>', "＞");
    for user in msg.mentioned_users.iter().filter(|id| feishu_user(id)) {
        body.push_str(&format!(r#" <at user_id="{user}"></at>"#));
    }
    body
}

#[async_trait]
impl MessageBridge for FeishuApp {
    fn supports_ghost_mentions(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "feishu"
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

        // app_channel can be plain chat_id or prefixed as `open_id/<id>`,
        // `user_id/<id>`, `union_id/<id>`, or `chat_id/<id>`.
        let (receive_id_type, receive_id) = receive_id_parts(&msg.app_channel);
        let url = format!("{FEISHU_BASE}/im/v1/messages?receive_id_type={receive_id_type}");
        let text = feishu_text(&msg);
        // For Feishu text messages, content is a "JSON string".
        let content = json!({ "text": text }).to_string();

        let request = ctx.http.post(&url)?.bearer_auth(&token).json(&json!({
            "receive_id": receive_id,
            "uuid": msg.retry_uuid(&ctx),
            "msg_type": "text",
            "content": content,
        }));
        let body = send_json_expect(request, "Feishu send", feishu_code_ok).await?;
        let message_id = body
            .get("data")
            .and_then(|d| d.get("message_id"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        if !feishu_resource_id(&message_id) {
            return Err(BridgeError::App(
                "Feishu send returned no valid message id".into(),
            ));
        }
        Ok(AppMessageRef::Single(message_id))
    }

    async fn revise_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_message_id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let url = feishu_message_url(app_message_id)?;
        let token = self.access_token(&ctx).await?;
        let text = feishu_text(&msg);
        send_json_expect(
            ctx.http.put(url)?.bearer_auth(token).json(&json!({
                "msg_type":"text","content":json!({"text":text}).to_string()
            })),
            "Feishu edit",
            feishu_code_ok,
        )
        .await?;
        Ok(())
    }

    async fn redact_in_app(
        &self,
        ctx: Arc<MessageContext>,
        _app_channel: &str,
        app_message_id: &str,
    ) -> Result<()> {
        let url = feishu_message_url(app_message_id)?;
        let token = self.access_token(&ctx).await?;
        send_json_expect(
            ctx.http.delete(url)?.bearer_auth(token),
            "Feishu recall",
            feishu_code_ok,
        )
        .await?;
        Ok(())
    }

    async fn react_in_app(
        &self,
        ctx: Arc<MessageContext>,
        _app_channel: &str,
        app_message_id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let (add, emoji) = match change {
            ReactionChange::Add(e) => (true, e),
            ReactionChange::Remove(e) => (false, e),
        };
        let &(kind, _) = FEISHU_REACTIONS
            .iter()
            .find(|(_, v)| *v == emoji.as_str())
            .ok_or_else(|| BridgeError::App("unsupported Feishu reaction".into()))?;
        let url = format!("{}/reactions", feishu_message_url(app_message_id)?);
        let token = self.access_token(&ctx).await?;
        if add {
            send_json_expect(
                ctx.http
                    .post(url)?
                    .bearer_auth(token)
                    .json(&json!({"reaction_type":{"emoji_type":kind}})),
                "Feishu add reaction",
                feishu_code_ok,
            )
            .await?;
            return Ok(());
        }
        // Feishu deletes by resource id. Resolve the bot's own reaction, including
        // after restarts, without trusting a user's matching emoji.
        let mut cursor = None::<String>;
        let mut seen = std::collections::HashSet::new();
        loop {
            let mut request = ctx
                .http
                .get(&url)?
                .bearer_auth(&token)
                .query(&[("reaction_type", kind)]);
            if let Some(next) = &cursor {
                request = request.query(&[("page_token", next)]);
            }
            let page = send_json_expect(request, "Feishu list reactions", feishu_code_ok).await?;
            if let Some(id) = own_reaction_id(&page, &self.app_id, kind)? {
                send_json_expect(
                    ctx.http.delete(format!("{url}/{id}"))?.bearer_auth(&token),
                    "Feishu remove reaction",
                    feishu_code_ok,
                )
                .await?;
                return Ok(());
            }
            match page.pointer("/data/has_more").and_then(Value::as_bool) {
                Some(false) => return Ok(()),
                Some(true) => {
                    cursor = webhook::non_empty_string_at(&page, "/data/page_token")
                        .filter(|next| seen.insert(next.clone()));
                    if cursor.is_none() {
                        return Err(BridgeError::App(
                            "invalid Feishu reaction pagination".into(),
                        ));
                    }
                }
                None => {
                    return Err(BridgeError::App(
                        "missing Feishu reaction pagination".into(),
                    ));
                }
            }
        }
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        // Fail closed: without an Encrypt Key, Feishu sends neither an encrypted
        // body nor the `X-Lark-Signature` over each delivery, so there is no
        // per-delivery source signature to verify. Refuse to mount the webhook at
        // all rather than accept plaintext callbacks authenticated only by a
        // static verification token (which the bridge contract forbids as a
        // substitute for per-delivery verification).
        let encrypt_key = self
            .encrypt_key
            .clone()
            .filter(|key| !key.trim().is_empty())
            .ok_or_else(|| {
                BridgeError::Config(
                    "Feishu encrypt_key is required for per-delivery signatures".into(),
                )
            })?;
        if self.verification_token.trim().is_empty() {
            return Err(BridgeError::Config(
                "Feishu verification_token is required".into(),
            ));
        }
        let verification_token = self.verification_token.clone();
        // Derive the AES-256 key once: key = SHA256(encrypt_key).
        let encrypt_aes_key = webhook::sha256_bytes(encrypt_key.as_bytes());
        let replay = ctx.replay_window(2 * FEISHU_DELIVERY_MAX_SKEW + Duration::from_secs(2));
        Ok(Some(
            salvo::Router::with_path("webhooks/feishu")
                .hoop(affix_state::inject(FeishuWebhookState {
                    app_id: self.app_id.clone(),
                    ctx,
                    verification_token,
                    encrypt_key,
                    encrypt_aes_key,
                    // BRG-SEC-002: `unix_timestamp_is_fresh` accepts |now-ts| <=
                    // skew, so the freshness window spans 2*skew (past+future).
                    // The replay TTL must cover that full window or a captured
                    // delivery could be replayed in the off-window gap. Keep the
                    // guard alive for the entire acceptance window.
                    replay,
                }))
                .post(feishu_delivery),
        ))
    }
}

const FEISHU_REACTIONS: &[(&str, &str)] = &[
    ("THUMBSUP", "👍"),
    ("OK", "👌"),
    ("SMILE", "🙂"),
    ("LAUGH", "😆"),
];

fn feishu_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn feishu_message_url(id: &str) -> Result<String> {
    if !feishu_resource_id(id) {
        return Err(BridgeError::App("invalid Feishu message id".into()));
    }
    Ok(format!("{FEISHU_BASE}/im/v1/messages/{id}"))
}

fn own_reaction_id<'a>(page: &'a Value, app: &str, kind: &str) -> Result<Option<&'a str>> {
    let items = page
        .pointer("/data/items")
        .and_then(Value::as_array)
        .ok_or_else(|| BridgeError::App("invalid Feishu reactions page".into()))?;
    for item in items {
        if webhook::str_at(item, "/operator/operator_type") == Some("app")
            && webhook::str_at(item, "/operator/operator_id") == Some(app)
            && webhook::str_at(item, "/reaction_type/emoji_type") == Some(kind)
        {
            let id = webhook::str_at(item, "/reaction_id")
                .filter(|id| feishu_resource_id(id))
                .ok_or_else(|| BridgeError::App("invalid Feishu reaction id".into()))?;
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn feishu_reaction(event: &Value, add: bool) -> Option<ReactionChange> {
    if webhook::str_at(event, "/operator_type") != Some("user") {
        return None;
    }
    let kind = webhook::str_at(event, "/reaction_type/emoji_type")?;
    let (_, symbol) = FEISHU_REACTIONS.iter().find(|(name, _)| *name == kind)?;
    let emoji = ReactionEmoji::unicode(symbol)?;
    Some(if add {
        ReactionChange::Add(emoji)
    } else {
        ReactionChange::Remove(emoji)
    })
}

fn receive_id_parts(channel: &str) -> (&str, &str) {
    for kind in ["open_id", "user_id", "union_id", "chat_id"] {
        if let Some(rest) = channel.strip_prefix(&format!("{kind}/")) {
            return (kind, rest);
        }
    }
    ("chat_id", channel)
}

#[derive(Clone)]
struct FeishuWebhookState {
    app_id: String,
    ctx: Arc<MessageContext>,
    /// Event-subscription Verification Token (constant-time compared).
    verification_token: String,
    /// Raw Encrypt Key, used for the mandatory `X-Lark-Signature`
    /// `sha256(timestamp+nonce+encrypt_key+body)` header check on every business delivery.
    encrypt_key: String,
    /// AES-256 key (`SHA256(encrypt_key)`) for decrypting the callback body.
    encrypt_aes_key: [u8; 32],
    /// Bounded replay guard keyed on the authenticated message identity; a captured
    /// (and validly signed) delivery cannot be accepted twice inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(
    FeishuWebhookState,
    verification_token,
    encrypt_key,
    encrypt_aes_key
);

/// Decrypt a Feishu Encrypt Key payload. The `encrypt` field is base64; the
/// decoded bytes are `IV(16) || AES-256-CBC ciphertext` under
/// `key = SHA256(encrypt_key)`. Returns the decrypted plaintext JSON string, or
/// `None` on any decode / decrypt / padding failure (fail closed).
fn feishu_decrypt(aes_key: &[u8; 32], encrypt_b64: &str) -> Option<Value> {
    let raw = webhook::base64_decode(encrypt_b64)?;
    if raw.len() <= 16 {
        return None;
    }
    let (iv, ciphertext) = raw.split_at(16);
    let plain = webhook::aes_cbc_decrypt(aes_key, iv, ciphertext)?;
    serde_json::from_slice::<Value>(&plain).ok()
}

fn authenticated_callback(state: &FeishuWebhookState, raw: &[u8]) -> Option<Value> {
    let envelope: Value = serde_json::from_slice(raw).ok()?;
    let body = feishu_decrypt(&state.encrypt_aes_key, envelope.get("encrypt")?.as_str()?)?;
    let token = if url_challenge(&body).is_some() {
        body["token"].as_str()?
    } else {
        if body["schema"] != "2.0"
            || body["header"]["app_id"] != state.app_id
            || body["header"]["tenant_key"].as_str()?
                != state.ctx.core().config.bridge.tenant_id.as_deref()?
        {
            return None;
        }
        body["header"]["token"].as_str()?
    };
    webhook::constant_time_eq(token.as_bytes(), state.verification_token.as_bytes()).then_some(body)
}

fn url_challenge(body: &Value) -> Option<&str> {
    if body["type"] != "url_verification"
        || body.get("header").is_some()
        || body.get("event").is_some()
    {
        return None;
    }
    body["challenge"].as_str().filter(|s| !s.is_empty())
}

#[handler]
async fn feishu_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<FeishuWebhookState>(depot, res) else {
        return;
    };
    // Fail closed: a Verification Token MUST be configured.
    if state.verification_token.is_empty() {
        webhook::unauthorized(res, "Feishu verification_token not configured");
        return;
    }
    // Read the raw body first: the `X-Lark-Signature` covers the exact wire
    // bytes, and the envelope must be decoded before the JSON parse.
    let Some(raw) = webhook::raw_body(req, res).await else {
        return;
    };

    // Initial URL verification can omit the signature. This branch has
    // no route to event processing, nor does it consume any delivery ID.
    if !req.headers().contains_key("x-lark-signature") {
        if let Some(body) = authenticated_callback(state, &raw)
            && let Some(challenge) = url_challenge(&body)
        {
            webhook::ok_json(res, json!({"challenge":challenge}));
        } else {
            webhook::unauthorized(res, "Invalid Feishu verification request");
        }
        return;
    }
    let Some(signature) = req
        .header::<String>("x-lark-signature")
        .filter(|s| !s.trim().is_empty())
    else {
        webhook::unauthorized(res, "Feishu X-Lark-Signature header is required");
        return;
    };
    let Some(timestamp) = req
        .header::<String>("x-lark-request-timestamp")
        .filter(|s| !s.trim().is_empty())
    else {
        webhook::unauthorized(res, "Feishu X-Lark-Request-Timestamp header is required");
        return;
    };
    let Some(nonce) = req
        .header::<String>("x-lark-request-nonce")
        .filter(|s| !s.trim().is_empty())
    else {
        webhook::unauthorized(res, "Feishu X-Lark-Request-Nonce header is required");
        return;
    };
    // Reject deliveries whose timestamp falls outside the freshness window. This
    // bounds replay to the window and lets the replay guard stay small.
    if !webhook::unix_timestamp_is_fresh(&timestamp, FEISHU_DELIVERY_MAX_SKEW) {
        webhook::unauthorized(res, "Feishu delivery timestamp is stale or invalid");
        return;
    }
    if !webhook::verify_lark_signature(
        state.encrypt_key.as_bytes(),
        &timestamp,
        &nonce,
        &raw,
        &signature,
    ) {
        webhook::unauthorized(res, "Feishu X-Lark-Signature mismatch");
        return;
    }
    let Some(body) = authenticated_callback(state, &raw) else {
        webhook::unauthorized(res, "Invalid Feishu callback");
        return;
    };
    if let Some(challenge) = url_challenge(&body) {
        webhook::ok_json(res, json!({"challenge":challenge}));
        return;
    }
    let identity = json!(["envelope", nonce, timestamp, signature]);
    webhook::verified_delivery(&state.ctx, &state.replay, identity, res, async move |res| {
        let Some(event) = body.get("event") else {
            webhook::bad_request(res, "Missing Feishu event");
            return;
        };
        if let Some(kind @ ("im.message.reaction.created_v1" | "im.message.reaction.deleted_v1")) =
            webhook::str_at(&body, "/header/event_type")
        {
            let Some(reaction) = feishu_reaction(event, kind == "im.message.reaction.created_v1")
            else {
                webhook::ok_json(res, json!({"ok":true}));
                return;
            };
            let (Some(delivery), Some(target), Some(actor)) = (
                webhook::non_empty_string_at(&body, "/header/event_id"),
                webhook::non_empty_string_at(event, "/message_id"),
                webhook::non_empty_string_at(event, "/user_id/open_id"),
            ) else {
                webhook::bad_request(res, "missing Feishu reaction identity");
                return;
            };
            let channel = match state.ctx.channel_for_app_message(&target).await {
                Ok(Some(channel)) => channel,
                Ok(None) => {
                    // No uniquely mapped local destination. Never infer one from the actor.
                    webhook::ok_json(res, json!({"ok":true}));
                    return;
                }
                Err(_) => {
                    webhook::submission_retry(res);
                    return;
                }
            };
            let change = InboundAppChange {
                app_channel: channel,
                app_user: actor,
                app_message_id: target,
                source_event_id: Some(delivery.clone()),
                change: AppMessageChange::Reaction(reaction),
            };
            let outcome = webhook::submit_change_deduped(
                &state.ctx,
                "feishu",
                &state.replay,
                &delivery,
                change,
            )
            .await;
            webhook::respond_submit(res, outcome);
            return;
        }
        if webhook::str_at(&body, "/header/event_type") != Some("im.message.receive_v1")
            || webhook::str_at(event, "/sender/sender_type") != Some("user")
        {
            webhook::ok_json(res, json!({ "ok": true }));
            return;
        }
        let (Some(channel), Some(user)) = (
            webhook::non_empty_string_at(event, "/message/chat_id"),
            webhook::non_empty_string_at(event, "/sender/sender_id/open_id"),
        ) else {
            webhook::bad_request(res, "Feishu chat ID and actor open_id required");
            return;
        };
        let Some(message_id) = webhook::non_empty_string_at(event, "/message/message_id") else {
            webhook::bad_request(res, "Feishu message_id missing");
            return;
        };
        let message_type = webhook::str_at(event, "/message/message_type").unwrap_or_default();
        if message_type != "text" {
            if webhook::unsupported_media_deduped(
                &state.ctx,
                &state.replay,
                "feishu",
                channel,
                user,
                message_id,
                message_type,
            )
            .await
                == webhook::SubmitResponseBody::Retry
            {
                webhook::submission_retry(res);
                return;
            }
            webhook::ok_json(res, json!({ "ok": true }));
            return;
        }
        let content_raw = webhook::str_at(event, "/message/content").unwrap_or_default();
        let text = webhook::body_text_from_json_string(content_raw, "text");
        let outcome = webhook::submit_deduped(
            state.ctx.clone(),
            "feishu",
            &state.replay,
            InboundAppMessage {
                mentioned_users: event["message"]["mentions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|mention| mention["tenant_key"] == body["header"]["tenant_key"])
                    .filter_map(|mention| mention["id"]["open_id"].as_str())
                    .filter(|id| feishu_user(id))
                    .map(str::to_owned)
                    .collect(),
                reply_to_id: None,
                app_channel: channel,
                app_user: user,
                app_message_id: message_id,
                body: text,
            },
        )
        .await;
        webhook::respond_submit(res, outcome);
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn encrypted_route_checks_signed_bytes_tenant_freshness_and_replay() {
        use arkret_bridge_messaging::test_support::{config, context};
        use salvo::http::StatusCode;
        use salvo::test::TestClient;

        let mut cfg = config();
        cfg.bridge.bridge_id = "feishu".into();
        let ctx = context::<FeishuApp>(cfg).await;
        let app = FeishuApp::new(
            "app",
            "secret",
            "token",
            Some("key".into()),
            ctx.token_cache("feishu"),
        );
        let service = salvo::Service::new(Arc::new(app).webhook_router(ctx).unwrap().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let tenant = "fixture-tenant";
        for (time, who, tamper, expected) in [
            ("1", tenant, false, StatusCode::UNAUTHORIZED),
            (&now, "another", false, StatusCode::UNAUTHORIZED),
            (&now, tenant, true, StatusCode::UNAUTHORIZED),
            (&now, tenant, false, StatusCode::OK),
            (&now, tenant, false, StatusCode::OK),
        ] {
            let event = json!({"schema":"2.0","header":{"app_id":"app","tenant_key":who,"token":"token","event_type":"ignored"},"event":{}});
            let mut raw = json!({"encrypt":encrypt("key",&event.to_string())}).to_string();
            let sig = hex_encode(&webhook::sha256_bytes(
                format!("{time}noncekey{raw}").as_bytes(),
            ));
            if tamper {
                raw.push(' ');
            }
            let response = TestClient::post("http://bridge.example/webhooks/feishu")
                .add_header("x-lark-signature", sig, true)
                .add_header("x-lark-request-nonce", "nonce", true)
                .add_header("x-lark-request-timestamp", time, true)
                .body(raw)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(expected));
        }
    }

    #[test]
    fn feishu_reactions_match_the_user_event_and_bot_resource_separately() {
        let mut item = json!({"operator_type":"user","reaction_type":{"emoji_type":"THUMBSUP"}});
        assert_eq!(
            feishu_reaction(&item, true),
            Some(ReactionChange::Add(ReactionEmoji::unicode("👍").unwrap()))
        );
        item["operator_type"] = "app".into();
        assert_eq!(feishu_reaction(&item, false), None);
        let list = json!({"data":{"items":[
            {"operator":{"operator_type":"user","operator_id":"user"},"reaction_type":{"emoji_type":"THUMBSUP"},"reaction_id":"user-entry"},
            {"operator":{"operator_type":"app","operator_id":"bot"},"reaction_type":{"emoji_type":"THUMBSUP"},"reaction_id":"bot-entry"}
        ]}});
        assert_eq!(
            own_reaction_id(&list, "bot", "THUMBSUP").unwrap(),
            Some("bot-entry")
        );
    }

    /// Encrypt a plaintext JSON string the way Feishu does: AES-256-CBC under
    /// `SHA256(encrypt_key)`, with a 16-byte IV prepended to the ciphertext, the
    /// whole thing base64-encoded.
    fn encrypt(encrypt_key: &str, plaintext: &str) -> String {
        use base64::Engine as _;
        use cbc::Encryptor;
        use cbc::cipher::block_padding::Pkcs7;
        use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

        let key = webhook::sha256_bytes(encrypt_key.as_bytes());
        let iv = [0x11u8; 16];
        let mut buf = vec![0u8; plaintext.len() + 16];
        let ct = Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded_b2b::<Pkcs7>(plaintext.as_bytes(), &mut buf)
            .unwrap();
        let mut framed = iv.to_vec();
        framed.extend_from_slice(ct);
        base64::engine::general_purpose::STANDARD.encode(framed)
    }

    #[test]
    fn feishu_decrypt_recovers_plaintext_json() {
        let encrypt_key = "test-encrypt-key";
        let aes_key = webhook::sha256_bytes(encrypt_key.as_bytes());
        let plaintext = r#"{"challenge":"abc","token":"verif","type":"url_verification"}"#;
        let envelope = encrypt(encrypt_key, plaintext);

        let decrypted = feishu_decrypt(&aes_key, &envelope).expect("decrypt");
        assert_eq!(url_challenge(&decrypted), Some("abc"));
        assert_eq!(
            decrypted.get("token").and_then(Value::as_str),
            Some("verif")
        );

        // Wrong key fails closed.
        let wrong = webhook::sha256_bytes(b"other-key");
        assert!(feishu_decrypt(&wrong, &envelope).is_none());
        // Too-short payload (no room for IV) fails closed.
        assert!(feishu_decrypt(&aes_key, "AAAA").is_none());
    }

    #[test]
    fn lark_signature_matches_reference() {
        let encrypt_key = "test-encrypt-key";
        let timestamp = "1700000000";
        let nonce = "nonce-xyz";
        let body = br#"{"encrypt":"..."}"#;
        // Reference digest computed via the same primitive.
        let signature = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(timestamp.as_bytes());
            h.update(nonce.as_bytes());
            h.update(encrypt_key.as_bytes());
            h.update(body);
            hex_encode(&h.finalize())
        };
        assert!(webhook::verify_lark_signature(
            encrypt_key.as_bytes(),
            timestamp,
            nonce,
            body,
            &signature
        ));
        assert!(!webhook::verify_lark_signature(
            encrypt_key.as_bytes(),
            timestamp,
            nonce,
            body,
            "deadbeef"
        ));
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn timestamp_freshness_rejects_stale_future_and_garbage() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let skew = Duration::from_secs(300);
        // Within the window (now, and just inside either edge) is accepted.
        assert!(webhook::unix_timestamp_is_fresh(&now.to_string(), skew));
        assert!(webhook::unix_timestamp_is_fresh(
            &(now - 299).to_string(),
            skew
        ));
        assert!(webhook::unix_timestamp_is_fresh(
            &(now + 299).to_string(),
            skew
        ));
        // Outside the window (past or future) is rejected.
        assert!(!webhook::unix_timestamp_is_fresh(
            &(now - 3600).to_string(),
            skew
        ));
        assert!(!webhook::unix_timestamp_is_fresh(
            &(now + 3600).to_string(),
            skew
        ));
        // Non-numeric / empty timestamps fail closed.
        assert!(!webhook::unix_timestamp_is_fresh("not-a-number", skew));
        assert!(!webhook::unix_timestamp_is_fresh("", skew));
    }
}
