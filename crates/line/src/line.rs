//! LINE adapter (LINE Messaging API, reqwest HTTP).
//!
//! - Inbound (LINE -> arkret): the Messaging API pushes signed events via `/webhooks/line`.
//! - Outbound (arkret → LINE): [`MessageBridge::send_to_app`] uses `ctx.http` (reqwest) to POST `https://api.line.me/v2/bot/message/push`.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppDeleteReason, AppMessageChange, AppMessageRef, ExternalMediaRequest, InboundAppChange,
    InboundAppMessage, InboundMediaAuthorization, MessageBridge, MessageContext,
    OutboundAppMessage, SenderRenderStyle, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// LINE bridge adapter.
pub struct LineApp {
    /// Push message token (Bearer).
    channel_access_token: String,
    /// Webhook signature verification secret.
    channel_secret: String,
}

impl LineApp {
    pub fn new(channel_access_token: impl Into<String>, channel_secret: impl Into<String>) -> Self {
        Self {
            channel_access_token: channel_access_token.into(),
            channel_secret: channel_secret.into(),
        }
    }
}

fn line_user(id: &str) -> bool {
    id.len() == 33 && id.starts_with('U') && id[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn line_text(msg: &OutboundAppMessage) -> Value {
    let text = msg.rendered_body(SenderRenderStyle::Plain);
    let users: Vec<_> = msg
        .mentioned_users
        .iter()
        .filter(|id| line_user(id))
        .collect();
    // LINE accepts at most 20 substitutions. Never turn a partial list into a broadcast.
    if !msg.app_channel.starts_with(['C', 'R']) || users.is_empty() || users.len() > 20 {
        return json!({"type":"text","text":text});
    }
    let mut text = text.replace('{', "{{").replace('}', "}}");
    let mut substitution = serde_json::Map::new();
    for (index, id) in users.into_iter().enumerate() {
        let key = format!("user{index}");
        text.push_str(&format!(" {{{key}}}"));
        substitution.insert(
            key,
            json!({"type":"mention","mentionee":{"type":"user","userId":id}}),
        );
    }
    json!({"type":"textV2","text":text,"substitution":substitution})
}

#[async_trait]
impl MessageBridge for LineApp {
    fn supports_ghost_mentions(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "line"
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let text = line_text(&msg);

        // app_channel is treated as the push target ID (userId / groupId / roomId).
        let body = json!({
            "to": msg.app_channel,
            "messages": [text],
        });

        let request = ctx
            .http
            .post("https://api.line.me/v2/bot/message/push")?
            .bearer_auth(&self.channel_access_token)
            .header("X-Line-Retry-Key", msg.retry_uuid(&ctx))
            .json(&body);
        let response = arkret_bridge_messaging::send_json_accept_status(
            request,
            "LINE push",
            |status, headers| {
                status.as_u16() == 409
                    && headers
                        .get("x-line-accepted-request-id")
                        .is_some_and(|id| !id.as_bytes().is_empty())
            },
        )
        .await?;
        // The request tracking header is not a retractable message identity.
        let app_message_id = response
            .pointer("/sentMessages/0/id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| BridgeError::App("LINE push returned no sent message ID".into()))?
            .to_owned();

        Ok(AppMessageRef::Single(app_message_id))
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        if self.channel_secret.trim().is_empty() {
            return Err(BridgeError::Config(
                "LINE channel_secret is required".into(),
            ));
        }
        let replay = ctx.replay_window(webhook::SIGNED_EVENT_REPLAY_TTL);
        Ok(Some(
            salvo::Router::with_path("webhooks/line")
                .hoop(affix_state::inject(LineWebhookState {
                    app: self,
                    ctx,
                    replay,
                }))
                .post(line_delivery),
        ))
    }
}

#[derive(Clone)]
struct LineWebhookState {
    app: Arc<LineApp>,
    ctx: Arc<MessageContext>,
    /// Bounded replay guard keyed on the platform `message.id`; a captured,
    /// validly signed event is accepted at most once inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn line_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<LineWebhookState>(depot, res) else {
        return;
    };
    let signature = req.header::<String>("x-line-signature").unwrap_or_default();
    // Fail closed on an empty channel_secret: HMAC over an empty key is publicly
    // computable, so a mis-configured empty secret would let anyone forge a valid
    // `x-line-signature` (parity with the other signed bridges).
    if state.app.channel_secret.is_empty() {
        webhook::unauthorized(res, "LINE channel_secret is not configured");
        return;
    }
    // Use the shared `raw_body` helper so the webhook body is bounded by
    // `MAX_WEBHOOK_BODY_BYTES` instead of reading an unbounded payload.
    let Some(payload) = webhook::raw_body(req, res).await else {
        return;
    };
    if !verify_line_signature(&state.app.channel_secret, &payload, &signature) {
        webhook::unauthorized(res, "LINE signature mismatch");
        return;
    }
    let body: Value = match serde_json::from_slice(&payload) {
        Ok(value) => value,
        Err(err) => {
            webhook::bad_request(res, format!("invalid LINE JSON body: {err}"));
            return;
        }
    };

    // When any message in the batch hits a transient failure we respond 5xx so
    // LINE redelivers the whole batch; inbound dedup makes the replay idempotent.
    let mut retry = false;
    for event in body
        .get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if !event["timestamp"]
            .as_u64()
            .map(Duration::from_millis)
            .is_some_and(webhook::signed_event_is_fresh)
        {
            tracing::warn!("Skipping LINE event outside the signed time window");
            continue;
        }
        if let Some(delete) = line_unsend(event) {
            let Some(delivery) = delete.source_event_id.clone() else {
                webhook::bad_request(res, "LINE unsend webhookEventId missing");
                return;
            };
            let outcome = webhook::submit_change_deduped(
                &state.ctx,
                "line",
                &state.replay,
                &delivery,
                delete,
            )
            .await;
            retry |= outcome == webhook::SubmitResponseBody::Retry;
            continue;
        }
        if webhook::str_at(event, "/type") != Some("message") {
            continue;
        }
        let Some(channel) = line_channel(event) else {
            tracing::warn!("Missing LINE source location");
            continue;
        };
        let Some(user) = webhook::non_empty_string_at(event, "/source/userId") else {
            tracing::warn!("LINE message has no attributable sender");
            continue;
        };
        let Some(message_id) = webhook::non_empty_string_at(event, "/message/id") else {
            tracing::warn!("LINE message event missing message id; skipping");
            continue;
        };
        let msg_type = webhook::str_at(event, "/message/type").unwrap_or_default();

        if msg_type == "text" {
            let Some(text) = webhook::str_at(event, "/message/text") else {
                continue;
            };
            let outcome = webhook::submit_deduped(
                state.ctx.clone(),
                "line",
                &state.replay,
                InboundAppMessage {
                    mentioned_users: event["message"]["mention"]["mentionees"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|m| m["type"] == "user" && m["isSelf"] != true)
                        .filter_map(|m| m["userId"].as_str())
                        .filter(|id| line_user(id))
                        .map(str::to_owned)
                        .collect(),
                    reply_to_id: None,
                    app_channel: channel,
                    app_user: user,
                    app_message_id: message_id.clone(),
                    body: text.to_owned(),
                },
            )
            .await;
            retry |= outcome == webhook::SubmitResponseBody::Retry;
            continue;
        }

        if matches!(msg_type, "image" | "video" | "audio" | "file") {
            // The content id is the message id; the binary is fetched from the
            // LINE content endpoint.
            let Some(content_id) = webhook::non_empty_string_at(event, "/message/id") else {
                tracing::warn!("LINE media event missing content message id; skipping");
                continue;
            };
            if !content_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                tracing::warn!("Invalid LINE media path segment");
                continue;
            }
            let filename = webhook::string_at(event, "/message/fileName");
            retry |= webhook::submit_media_deduped(
                &state.ctx,
                "line",
                &state.replay,
                &channel,
                &user,
                &message_id,
                forward_line_media(state, &channel, &user, &message_id, &content_id, filename),
            )
            .await
                == webhook::SubmitResponseBody::Retry;
        }
    }
    if retry {
        webhook::submission_retry(res);
    } else {
        webhook::ok_json(res, json!({ "ok": true }));
    }
}

fn line_channel(event: &Value) -> Option<String> {
    let field = match webhook::str_at(event, "/source/type")? {
        "group" => "/source/groupId",
        "room" => "/source/roomId",
        "user" => "/source/userId",
        _ => return None,
    };
    webhook::non_empty_string_at(event, field)
}

fn line_unsend(event: &Value) -> Option<InboundAppChange> {
    if webhook::str_at(event, "/type") != Some("unsend") {
        return None;
    }
    let channel = line_channel(event)?;
    let user = webhook::non_empty_string_at(event, "/source/userId")?;
    Some(InboundAppChange {
        app_channel: channel,
        app_user: user,
        app_message_id: webhook::non_empty_string_at(event, "/unsend/messageId")?,
        source_event_id: webhook::non_empty_string_at(event, "/webhookEventId"),
        change: AppMessageChange::Redact(AppDeleteReason::AppRecall),
    })
}

/// Download LINE message content (image/video/audio/file) from the content
/// endpoint via the shared [`MessageContext::forward_external_media`] skeleton
/// (download → blob upload → media message + failure audit); only the LINE
/// content-endpoint URL and credentials are platform-specific here.
async fn forward_line_media(
    state: &LineWebhookState,
    channel: &str,
    user: &str,
    message_id: &str,
    content_id: &str,
    filename: Option<String>,
) -> Result<String> {
    let url = format!("https://api-data.line.me/v2/bot/message/{content_id}/content");
    let inbound = InboundAppMessage {
        mentioned_users: Vec::new(),
        reply_to_id: None,
        app_channel: channel.to_owned(),
        app_user: user.to_owned(),
        app_message_id: message_id.to_owned(),
        body: String::new(),
    };
    state
        .ctx
        .forward_external_media(
            "line",
            inbound,
            ExternalMediaRequest {
                url: &url,
                authorization: Some(InboundMediaAuthorization::Bearer(
                    state.app.channel_access_token.clone(),
                )),
                allowed_hosts: &["api-data.line.me"],
                mime_hint: None,
                filename,
            },
        )
        .await
}

fn verify_line_signature(secret: &str, payload: &[u8], signature: &str) -> bool {
    // LINE's `x-line-signature` is base64(HMAC-SHA256(channel_secret, body)).
    // Use the shared constant-time comparator to avoid a timing side channel.
    webhook::verify_hmac_sha256(
        secret.as_bytes(),
        payload,
        signature,
        webhook::SigEncoding::Base64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_signature_accepts_known_hmac_vector() {
        let payload = br#"{"events":[{"message":{"type":"text","text":"hi"}}]}"#;
        let signature = "NQkdfT4RlWYj5i1Rux1N9Evba0OP1IFi6c6/ltJM3Zo=";
        assert!(verify_line_signature("topsecret", payload, signature));
        assert!(!verify_line_signature("topsecret", payload, "invalid"));
        assert!(!verify_line_signature("wrong", payload, signature));
    }

    #[test]
    fn line_unsend_maps_to_explicit_app_recall() {
        let delete = line_unsend(&json!({
            "type": "unsend",
            "webhookEventId": "evt-1",
            "source": {"type": "group", "groupId": "group-1", "userId": "user-1"},
            "unsend": {"messageId": "message-1"}
        }))
        .expect("LINE unsend");
        assert_eq!(delete.app_channel, "group-1");
        assert_eq!(delete.app_user, "user-1");
        assert_eq!(delete.app_message_id, "message-1");
        assert_eq!(delete.source_event_id.as_deref(), Some("evt-1"));
        assert_eq!(
            delete.change,
            AppMessageChange::Redact(AppDeleteReason::AppRecall)
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod startup_tests;
