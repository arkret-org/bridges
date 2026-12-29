//! Select one isolated QQ API per installation.
//!
//! OneBot HTTP reports and QQ Bot events have independent signing and identity rules.
//! - Outbound (arkret → QQ): [`MessageBridge::send_to_app`] uses the origin-bound gateway to POST
//!   to OneBot `send_msg`.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageRef, InboundAppMessage, MessageBridge, MessageContext, OutboundAppMessage,
    SenderRenderStyle, json_scalar_id_string, send_json_expect, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};

/// QQ bridge adapter.
pub struct OneBot {
    /// OneBot HTTP API base, e.g. `http://127.0.0.1:5700`.
    onebot_url: String,
    http: arkret_bridge_messaging::runtime::VendorHttp,
    /// OneBot `access_token` (optional, used as Bearer auth).
    access_token: Option<String>,
    /// OneBot HTTP POST signing secret. Inbound events carry
    /// `X-Signature: sha1=<HMAC-SHA1(secret, raw_body)>`; required (fail closed).
    signing_secret: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(OneBot, access_token, signing_secret);

impl OneBot {
    pub fn new(
        onebot_url: impl Into<String>,
        access_token: Option<String>,
        signing_secret: impl Into<String>,
    ) -> Result<Self> {
        let onebot_url = onebot_url.into();
        Ok(Self {
            http: arkret_bridge_messaging::runtime::VendorHttp::gateway(&onebot_url)?,
            onebot_url,
            access_token,
            signing_secret: signing_secret.into(),
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
enum OneBotMessageSegment<'a> {
    Text { text: &'a str },
    At { qq: &'a str },
}

#[derive(Serialize)]
#[serde(tag = "message_type", rename_all = "snake_case")]
enum OneBotSendMessageBody<'a> {
    Group {
        group_id: i64,
        message: Vec<OneBotMessageSegment<'a>>,
    },
    Private {
        user_id: i64,
        message: &'a str,
        auto_escape: bool,
    },
}

impl OneBot {
    async fn send_to_app(
        &self,
        _ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let target = qq_target_from_app_channel(&msg.app_channel)?;

        let url = format!("{}/send_msg", self.onebot_url.trim_end_matches('/'));
        let body = msg.rendered_body(SenderRenderStyle::Plain);
        let mut segments = vec![OneBotMessageSegment::Text { text: &body }];
        for id in msg.mentioned_users.iter().filter(|id| qq_user(id)) {
            segments.push(OneBotMessageSegment::At { qq: id });
        }
        let payload = match target {
            QqTarget::Group(group_id) => OneBotSendMessageBody::Group {
                group_id,
                message: segments,
            },
            QqTarget::Private(user_id) => OneBotSendMessageBody::Private {
                user_id,
                message: &body,
                auto_escape: true,
            },
        };

        let mut req = self.http.post(&url)?.json(&payload);
        if let Some(token) = &self.access_token {
            req = req.bearer_auth(token);
        }

        let value = send_json_expect(req, "QQ send", qq_send_ok).await?;

        // OneBot send_msg returns data.message_id on success.
        let message_id = value
            .get("data")
            .and_then(|d| d.get("message_id"))
            .and_then(json_scalar_id_string)
            .unwrap_or_default();
        Ok(AppMessageRef::Single(message_id))
    }

    async fn redact_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        channel: &str,
        id: &str,
    ) -> Result<()> {
        qq_target_from_app_channel(channel)?;
        let message_id = id
            .parse::<i32>()
            .ok()
            .filter(|n| n.to_string() == id)
            .ok_or_else(|| {
                BridgeError::App("OneBot requires a signed integer message ID".into())
            })?;
        let url = format!("{}/delete_msg", self.onebot_url.trim_end_matches('/'));
        let mut request = self.http.post(url)?.json(&json!({"message_id":message_id}));
        if let Some(token) = &self.access_token {
            request = request.bearer_auth(token);
        }
        send_json_expect(request, "QQ recall", qq_send_ok).await?;
        Ok(())
    }
}
impl OneBot {
    fn router(&self, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        let signing_secret = self.signing_secret.clone();
        if signing_secret.trim().is_empty() {
            return Err(BridgeError::Config("QQ signing_secret is required".into()));
        }
        let replay = ctx.replay_window(webhook::SIGNED_EVENT_REPLAY_TTL);
        Ok(Some(
            salvo::Router::with_path("webhooks/qq")
                .hoop(affix_state::inject(QqWebhookState {
                    ctx,
                    signing_secret,
                    replay,
                }))
                .post(qq_delivery),
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QqTarget {
    Group(i64),
    Private(i64),
}

fn qq_target_from_app_channel(app_channel: &str) -> Result<QqTarget> {
    if let Some(user) = app_channel.strip_prefix("private/") {
        let user_id = user
            .parse()
            .map_err(|_| BridgeError::App(format!("invalid QQ private user id: {app_channel}")))?;
        return Ok(QqTarget::Private(user_id));
    }
    let group_id = app_channel
        .parse()
        .map_err(|_| BridgeError::App(format!("invalid QQ group number: {app_channel}")))?;
    Ok(QqTarget::Group(group_id))
}

#[derive(Clone)]
struct QqWebhookState {
    ctx: Arc<MessageContext>,
    signing_secret: String,
    /// Bounded replay guard keyed on the platform `message_id`; a captured,
    /// validly signed event is accepted at most once inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(QqWebhookState, signing_secret);

#[handler]
async fn qq_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<QqWebhookState>(depot, res) else {
        return;
    };
    // Fail closed: OneBot HTTP POST events MUST carry a valid
    // `X-Signature: sha1=<HMAC-SHA1(signing_secret, raw_body)>`.
    if state.signing_secret.is_empty() {
        webhook::unauthorized(res, "QQ signing_secret not configured");
        return;
    }
    let Some(raw) = webhook::raw_body(req, res).await else {
        return;
    };
    let header = req.header::<String>("x-signature").unwrap_or_default();
    let Some(provided) = header.strip_prefix("sha1=") else {
        webhook::unauthorized(res, "QQ X-Signature missing or malformed");
        return;
    };
    if !webhook::verify_hmac_sha1(
        state.signing_secret.as_bytes(),
        &raw,
        provided,
        webhook::SigEncoding::Hex,
    ) {
        webhook::unauthorized(res, "QQ X-Signature mismatch");
        return;
    }
    let body: Value = match serde_json::from_slice(&raw) {
        Ok(value) => value,
        Err(err) => {
            webhook::bad_request(res, format!("invalid QQ JSON body: {err}"));
            return;
        }
    };
    if !body["time"]
        .as_u64()
        .map(Duration::from_secs)
        .is_some_and(webhook::signed_event_is_fresh)
    {
        webhook::unauthorized(res, "Invalid OneBot event time");
        return;
    }
    if body["post_type"] == "notice"
        && matches!(
            body["notice_type"].as_str(),
            Some("group_recall" | "friend_recall")
        )
    {
        let Some((channel, user)) = qq_channel_and_user(&body) else {
            webhook::bad_request(res, "QQ recall lacks target identity");
            return;
        };
        let group = body["notice_type"] == "group_recall";
        if group != body.get("group_id").is_some()
            || (group && json_scalar_id_string(&body["operator_id"]).as_ref() != Some(&user))
            || json_scalar_id_string(&body["self_id"]).as_ref() == Some(&user)
        {
            // A moderator is not the message author.
            webhook::ok_json(res, json!({"ok":true}));
            return;
        }
        let Some(target) = json_scalar_id_string(&body["message_id"]) else {
            webhook::bad_request(res, "QQ recall lacks message_id");
            return;
        };
        let delivery = format!("recall:{channel}:{user}:{target}");
        let outcome = webhook::submit_change_deduped(
            &state.ctx,
            "qq",
            &state.replay,
            &delivery,
            arkret_bridge_messaging::InboundAppChange {
                app_channel: channel,
                app_user: user,
                app_message_id: target,
                source_event_id: None,
                change: arkret_bridge_messaging::AppMessageChange::Redact(
                    arkret_bridge_messaging::AppDeleteReason::AppRecall,
                ),
            },
        )
        .await;
        webhook::respond_submit(res, outcome);
        return;
    }
    if body.get("post_type").and_then(Value::as_str) != Some("message") {
        webhook::ok_json(res, json!({ "ok": true }));
        return;
    }
    let Some((channel, user)) = qq_channel_and_user(&body) else {
        webhook::bad_request(res, "QQ user_id or group_id missing or malformed");
        return;
    };
    let Some(message_id) = body.get("message_id").and_then(json_scalar_id_string) else {
        webhook::bad_request(res, "QQ message_id missing");
        return;
    };
    let (text, mentioned_users) = match qq_text(&body) {
        Ok(pair) if !pair.0.is_empty() => pair,
        Ok(_) => {
            webhook::bad_request(res, "QQ empty message");
            return;
        }
        Err(kind) => {
            let result = webhook::unsupported_media_deduped(
                &state.ctx,
                &state.replay,
                "qq",
                channel,
                user,
                message_id,
                kind,
            )
            .await;
            webhook::respond_submit(res, result);
            return;
        }
    };
    let outcome = webhook::submit_deduped(
        state.ctx.clone(),
        "qq",
        &state.replay,
        InboundAppMessage {
            mentioned_users,
            reply_to_id: None,
            app_channel: channel,
            app_user: user,
            app_message_id: message_id,
            body: text,
        },
    )
    .await;
    webhook::respond_submit(res, outcome);
}

fn qq_send_ok(value: &Value) -> bool {
    value.get("retcode").and_then(Value::as_i64) == Some(0)
}

fn qq_channel_and_user(body: &Value) -> Option<(String, String)> {
    let user = json_scalar_id_string(body.get("user_id")?)?;
    let channel = match body.get("group_id") {
        Some(group) => json_scalar_id_string(group)?,
        None => format!("private/{user}"),
    };
    Some((channel, user))
}

fn qq_user(id: &str) -> bool {
    id.parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}

// Unsupported segments invalidate the entire projection. Do not
// deliver partial captions or embed CQ commands in a signed message.
fn qq_text(body: &Value) -> std::result::Result<(String, Vec<String>), String> {
    let kind = |value: &str| {
        if !value.is_empty()
            && value.len() <= 48
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            value.to_owned()
        } else {
            "segment".to_owned()
        }
    };
    if let Some(segments) = body["message"].as_array() {
        let mut text = String::new();
        let mut mentions = Vec::new();
        for segment in segments {
            if segment["type"] == "at" && body["message_type"] == "group" {
                let id = segment["data"]["qq"]
                    .as_str()
                    .filter(|id| qq_user(id))
                    .ok_or("invalid_at")?;
                text.push('@');
                text.push_str(id);
                mentions.push(id.to_owned());
                continue;
            }
            if segment["type"] != "text" {
                return Err(kind(segment["type"].as_str().unwrap_or_default()));
            }
            text.push_str(segment["data"]["text"].as_str().ok_or("invalid_text")?);
        }
        return Ok((text, mentions));
    }
    let raw = body["message"]
        .as_str()
        .or_else(|| body["raw_message"].as_str())
        .ok_or("invalid_message")?;
    if let Some((_, code)) = raw.split_once("[CQ:") {
        return Err(kind(code.split([',', ']']).next().unwrap_or_default()));
    }
    Ok((
        raw.replace("&#91;", "[")
            .replace("&#93;", "]")
            .replace("&amp;", "&"),
        Vec::new(),
    ))
}

pub enum QqApp {
    OneBot(OneBot),
    Official(crate::official::Official),
}

#[async_trait]
impl MessageBridge for QqApp {
    fn supports_ghost_mentions(&self) -> bool {
        matches!(self, Self::OneBot(_))
    }
    fn name(&self) -> &str {
        match self {
            Self::OneBot(_) => "qq",
            Self::Official(_) => "qq-official",
        }
    }
    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        match self {
            Self::OneBot(app) => app.send_to_app(ctx, msg).await,
            Self::Official(app) => app.send(&ctx, msg).await,
        }
    }
    async fn redact_in_app(&self, ctx: Arc<MessageContext>, channel: &str, id: &str) -> Result<()> {
        match self {
            Self::OneBot(app) => app.redact_in_app(ctx, channel, id).await,
            Self::Official(app) => app.redact(&ctx, channel, id).await,
        }
    }
    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        match self.as_ref() {
            Self::OneBot(app) => app.router(ctx),
            Self::Official(app) => Ok(Some(app.router(ctx))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_channel_parses_group_and_private_targets() {
        assert_eq!(
            qq_target_from_app_channel("12345").unwrap(),
            QqTarget::Group(12345)
        );
        assert_eq!(
            qq_target_from_app_channel("private/67890").unwrap(),
            QqTarget::Private(67890)
        );
        assert!(qq_target_from_app_channel("private/not-a-number").is_err());
    }

    #[test]
    fn json_scalar_id_string_accepts_string_and_integer_ids() {
        assert_eq!(
            json_scalar_id_string(&json!(" msg-1 ")).as_deref(),
            Some(" msg-1 ")
        );
        assert_eq!(json_scalar_id_string(&json!(42)).as_deref(), Some("42"));
        assert_eq!(
            json_scalar_id_string(&json!(9007199254740993u64)).as_deref(),
            Some("9007199254740993")
        );
    }

    #[test]
    fn string_ids_round_trip_through_channel_routing() {
        for (body, expected) in [
            (
                json!({"user_id":"456", "group_id":"123"}),
                QqTarget::Group(123),
            ),
            (json!({"user_id":"456"}), QqTarget::Private(456)),
        ] {
            let (channel, user) = qq_channel_and_user(&body).unwrap();
            assert_eq!(user, "456");
            assert_eq!(qq_target_from_app_channel(&channel).unwrap(), expected);
        }
        assert!(qq_channel_and_user(&json!({"group_id":123})).is_none());
        assert!(qq_channel_and_user(&json!({"user_id":456, "group_id":{}})).is_none());
    }

    #[test]
    fn qq_text_preserves_literal_cq_and_segment_order() {
        let raw = json!({"message":"&#91;CQ:literal&#93;&amp;"});
        assert_eq!(qq_text(&raw).unwrap().0, "[CQ:literal]&");
        let parts = json!({"message":[{"type":"text","data":{"text":"one"}},{"type":"text","data":{"text":" two"}}]});
        assert_eq!(qq_text(&parts).unwrap().0, "one two");
    }

    #[test]
    fn json_scalar_id_string_rejects_empty_or_non_scalar_ids() {
        assert!(json_scalar_id_string(&json!("")).is_none());
        assert!(json_scalar_id_string(&json!(null)).is_none());
        assert!(json_scalar_id_string(&json!({"id": "nested"})).is_none());
    }

    #[test]
    fn qq_send_ok_requires_success_retcode() {
        assert!(qq_send_ok(&json!({"status": "ok", "retcode": 0})));
        assert!(!qq_send_ok(&json!({"status": "failed", "retcode": 100})));
        assert!(!qq_send_ok(&json!({"status": "ok"})));
    }
}
