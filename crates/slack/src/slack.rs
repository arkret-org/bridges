//! Slack adapter (socket mode + Web API).
//!
//! - Inbound (Slack → arkret): a socket mode WebSocket long-lived read loop parses `message` events
//!   and then calls [`MessageContext::submit_app_message`].
//! - Outbound (arkret → Slack): [`MessageBridge::send_to_app`] uses `ctx.http` to POST `https://slack.com/api/chat.postMessage`.
//!
//! Socket mode connection strand: first POST `app_token` (`xapp-`) to
//! `https://slack.com/api/apps.connections.open` to obtain a one-time wss URL, then
//! connect via tokio-tungstenite; after the server pushes an envelope, reply with a
//! `{"envelope_id":..}` ack.

use std::sync::Arc;

use arkret_bridge_messaging::runtime::backoff::ReceiveBackoff;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, ExternalMediaRequest, InboundAppChange, InboundAppMessage,
    InboundMediaAuthorization, MessageBridge, MessageContext, OutboundAppMessage, ReactionChange,
    ReactionEmoji, SenderRenderStyle, send_json_expect, webhook,
};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message as WsMessage;

const APPS_CONNECTIONS_OPEN: &str = "https://slack.com/api/apps.connections.open";
const CHAT_POST_MESSAGE: &str = "https://slack.com/api/chat.postMessage";

/// Idle read window before the socket-mode loop probes the connection with a
/// keep-alive Ping. Slack pings clients roughly every ~30s; this is longer so a
/// healthy connection never trips it, while a wedged (TCP half-open) connection
/// is detected within two windows instead of blocking forever.
const SOCKET_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Slack bridge adapter.
pub struct SlackApp {
    /// `xoxb-` Web API token.
    bot_token: String,
    /// `xapp-` socket mode token.
    app_token: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(SlackApp, bot_token, app_token);

impl SlackApp {
    pub fn new(bot_token: impl Into<String>, app_token: impl Into<String>) -> Self {
        Self {
            bot_token: bot_token.into(),
            app_token: app_token.into(),
        }
    }

    async fn mutation(
        &self,
        ctx: &MessageContext,
        method: &'static str,
        data: Value,
    ) -> Result<()> {
        let response = send_json_expect(
            ctx.http
                .post(format!("https://slack.com/api/{method}"))?
                .bearer_auth(&self.bot_token)
                .json(&data),
            method,
            |body| {
                slack_ok(body)
                    || matches!(
                        (method, body["error"].as_str()),
                        ("reactions.add", Some("already_reacted"))
                            | ("reactions.remove", Some("no_reaction"))
                    )
            },
        )
        .await?;
        if matches!(method, "chat.update" | "chat.delete")
            && (response["ts"] != data["ts"] || response["channel"] != data["channel"])
        {
            return Err(BridgeError::App(
                "Slack mutation receipt has another target".into(),
            ));
        }
        Ok(())
    }

    /// Call `apps.connections.open` to obtain a one-time socket mode wss URL.
    async fn open_socket_url(&self, ctx: &MessageContext) -> Result<String> {
        let resp = send_json_expect(
            ctx.http
                .post(APPS_CONNECTIONS_OPEN)?
                .bearer_auth(&self.app_token),
            "Slack apps.connections.open",
            slack_ok,
        )
        .await?;
        let url = resp["url"]
            .as_str()
            .ok_or_else(|| BridgeError::App("Missing Slack socket URL".into()))?;
        let uri = url
            .parse::<tokio_tungstenite::tungstenite::http::Uri>()
            .map_err(|_| BridgeError::App("Malformed Slack socket URL".into()))?;
        if uri.scheme_str() != Some("wss")
            || uri.authority().is_none_or(|a| a.as_str().contains('@'))
            || uri.port().is_some_and(|p| p.as_u16() != 443)
            || !uri.host().is_some_and(|host| {
                host.ends_with(".slack.com")
                    && host.split('.').all(|label| {
                        !label.is_empty()
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
        {
            return Err(BridgeError::App("Untrusted Slack socket URL".into()));
        }
        Ok(url.to_owned())
    }

    /// Handle a single socket mode envelope. Returns whether the envelope may be
    /// acked back to Slack. Retriable submit failures deliberately withhold the
    /// ack so Slack redelivers the envelope instead of silently dropping it.
    async fn handle_envelope(
        &self,
        ctx: &Arc<MessageContext>,
        envelope: &Value,
        bot_user: &str,
    ) -> bool {
        if envelope["type"] != "events_api" {
            return true;
        }
        let event = envelope.pointer("/payload/event");
        let Some(event) = event else { return true };
        if let Some(change) = slack_change(&envelope["payload"]) {
            if change.app_user == bot_user {
                return true;
            }
            return webhook::submit_change(ctx, "slack", change).await
                != webhook::SubmitResponseBody::Retry;
        }
        let media = slack_media(event);
        if !media.is_empty() {
            let inbound = InboundAppMessage {
                mentioned_users: slack_mentions(event),
                reply_to_id: slack_thread_parent(event),
                app_channel: event["channel"].as_str().unwrap_or_default().to_owned(),
                app_user: event["user"].as_str().unwrap_or_default().to_owned(),
                app_message_id: event["ts"].as_str().unwrap_or_default().to_owned(),
                body: event["text"].as_str().unwrap_or_default().to_owned(),
            };
            let requests = media
                .iter()
                .map(|item| ExternalMediaRequest {
                    url: &item.url,
                    authorization: Some(InboundMediaAuthorization::Bearer(self.bot_token.clone())),
                    allowed_hosts: &["files.slack.com"],
                    mime_hint: item.mime.clone(),
                    filename: item.filename.clone(),
                })
                .collect();
            return !ctx
                .forward_external_media_batch("slack", inbound, requests)
                .await
                .is_err_and(|e| e.is_retriable());
        }
        let Some(inbound) = slack_inbound_message(event) else {
            return true;
        };
        if let Err(e) = ctx.submit_app_message(inbound.clone()).await {
            let retriable = ctx.report_inbound_failure("slack", &inbound, &e).await;
            return !retriable;
        }
        true
    }
}

/// Slack Web API success flag: top-level `ok == true`.
fn slack_ok(resp: &Value) -> bool {
    resp.get("ok").and_then(Value::as_bool) == Some(true)
}

fn slack_change(payload: &Value) -> Option<InboundAppChange> {
    let event = &payload["event"];
    let delivery = payload["event_id"].as_str().filter(|id| !id.is_empty())?;
    let (channel, ts, user, change) = match event["type"].as_str()? {
        "message" if event["subtype"] == "message_changed" => {
            let message = &event["message"];
            let user = message["user"].as_str()?;
            let text = message["text"].as_str()?;
            // Ignore link unfurls and metadata refreshes, and never attribute
            // an edit made by a different principal to the original sender.
            if message["edited"]["user"].as_str()? != user
                || message.get("bot_id").is_some()
                || message.get("subtype").is_some()
                || message.get("files").is_some()
                || event["previous_message"]["text"].as_str() == Some(text)
            {
                return None;
            }
            (
                event["channel"].as_str()?,
                message["ts"].as_str()?,
                user,
                AppMessageChange::Revise {
                    body: text.to_owned(),
                    mentioned_users: slack_mentions(message),
                },
            )
        }
        kind @ ("reaction_added" | "reaction_removed") if event["item"]["type"] == "message" => {
            let emoji = ReactionEmoji::shortcode(event["reaction"].as_str()?)?;
            let reaction = if kind == "reaction_added" {
                ReactionChange::Add(emoji)
            } else {
                ReactionChange::Remove(emoji)
            };
            (
                event["item"]["channel"].as_str()?,
                event["item"]["ts"].as_str()?,
                event["user"].as_str()?,
                AppMessageChange::Reaction(reaction),
            )
        }
        _ => return None,
    };
    Some(InboundAppChange {
        app_channel: channel.to_owned(),
        app_message_id: ts.to_owned(),
        app_user: user.to_owned(),
        source_event_id: Some(delivery.to_owned()),
        change,
    })
}

fn slack_user_id(id: &str) -> bool {
    matches!(id.as_bytes().first(), Some(b'U' | b'W'))
        && id.len() > 1
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn slack_mentions(event: &Value) -> Vec<String> {
    fn collect(node: &Value, ids: &mut Vec<String>) {
        match node["type"].as_str() {
            Some("rich_text" | "rich_text_list" | "rich_text_section" | "rich_text_quote") => {
                for item in node["elements"].as_array().into_iter().flatten() {
                    collect(item, ids);
                }
            }
            Some("user") => {
                if let Some(id) = node["user_id"].as_str().filter(|s| slack_user_id(s)) {
                    ids.push(id.to_owned());
                }
            }
            _ => {}
        }
    }
    let mut ids = Vec::new();
    for node in event["blocks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["type"] == "rich_text")
    {
        collect(node, &mut ids);
    }
    ids
}

fn slack_text(msg: &OutboundAppMessage) -> String {
    let mut text = msg.rendered_body(SenderRenderStyle::SingleAsterisk);
    for id in msg.mentioned_users.iter().filter(|id| slack_user_id(id)) {
        text.push_str(&format!(" <@{id}>"));
    }
    text
}

fn slack_thread_parent(event: &Value) -> Option<String> {
    let root = event.get("thread_ts")?.as_str()?;
    (!root.is_empty() && Some(root) != event.get("ts").and_then(Value::as_str))
        .then(|| root.to_owned())
}

fn slack_inbound_message(event: &Value) -> Option<InboundAppMessage> {
    if event.get("type").and_then(Value::as_str) != Some("message") {
        return None;
    }
    // Ignore the bot itself and subtype messages (edits, joins, etc.) to avoid loops.
    if event.get("bot_id").is_some() || event.get("subtype").is_some() {
        return None;
    }
    let channel = event.get("channel").and_then(Value::as_str)?;
    let text = event.get("text").and_then(Value::as_str)?;
    let user = event
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ts = event.get("ts").and_then(Value::as_str).unwrap_or_default();
    Some(InboundAppMessage {
        mentioned_users: slack_mentions(event),
        reply_to_id: slack_thread_parent(event),
        app_channel: channel.to_owned(),
        app_user: user.to_owned(),
        app_message_id: ts.to_owned(),
        body: text.to_owned(),
    })
}

struct SlackMedia {
    url: String,
    mime: Option<String>,
    filename: Option<String>,
}

fn slack_media(event: &Value) -> Vec<SlackMedia> {
    if event.get("type").and_then(Value::as_str) != Some("message") {
        return Vec::new();
    }
    if event.get("bot_id").is_some()
        || !matches!(event["subtype"].as_str(), None | Some("file_share"))
    {
        return Vec::new();
    }
    let Some(files) = event["files"].as_array() else {
        return Vec::new();
    };
    files
        .iter()
        .filter_map(|file| {
            Some(SlackMedia {
                url: file.get("url_private_download")?.as_str()?.to_owned(),
                mime: file
                    .get("mimetype")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                filename: file.get("name").and_then(Value::as_str).map(str::to_owned),
            })
        })
        .collect()
}

#[async_trait]
impl MessageBridge for SlackApp {
    const QUOTA: arkret_bridge_messaging::VendorQuota =
        arkret_bridge_messaging::VendorQuota::Method;
    fn supports_ghost_mentions(&self) -> bool {
        true
    }
    fn supports_replies(&self) -> bool {
        true
    }
    fn replies_use_thread_root(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "slack"
    }

    async fn run(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<()> {
        // Reconnect loop: obtain a fresh wss URL and reconnect each time.
        // Slack is an external vendor surface, so Arkret's five-retry protocol
        // budget does not terminate this long-lived worker. The delay curve is
        // nevertheless the workspace-owned arkret-retry curve: it escalates
        // across consecutive failures and resets only after an inbound frame
        // proves that the newly connected socket is healthy.
        let mut reconnect = ReceiveBackoff::default();
        loop {
            // Reaction notifications carry the bot user ID without a bot_id marker.
            let auth = send_json_expect(
                ctx.http
                    .post("https://slack.com/api/auth.test")?
                    .bearer_auth(&self.bot_token),
                "Slack auth.test",
                slack_ok,
            )
            .await;
            let Some(bot_user) = auth
                .as_ref()
                .ok()
                .and_then(|v| v["user_id"].as_str())
                .filter(|id| !id.is_empty())
            else {
                tracing::warn!("Slack bot identity unavailable");
                reconnect.wait().await;
                continue;
            };
            let url = match self.open_socket_url(&ctx).await {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to fetch Slack socket URL, retrying");
                    reconnect.wait().await;
                    continue;
                }
            };

            let ws =
                match arkret_bridge_messaging::transport::vendor_socket(&url, "slack.com").await {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Slack socket connection failed, retrying");
                        reconnect.wait().await;
                        continue;
                    }
                };
            tracing::info!("Slack socket mode connected");

            let (mut write, mut read) = ws.split();
            // Half-open detection: bound each read with a timeout. On the first
            // idle window send a keep-alive Ping; a second consecutive idle
            // window with no frame at all (the Pong never came) means the TCP
            // connection is wedged, so reconnect instead of blocking forever.
            let mut awaiting_pong = false;
            loop {
                let frame = match tokio::time::timeout(SOCKET_READ_TIMEOUT, read.next()).await {
                    Ok(Some(Ok(frame))) => frame,
                    Ok(Some(Err(e))) => {
                        tracing::warn!(error = %e, "Slack socket read error, reconnecting");
                        break;
                    }
                    Ok(None) => {
                        tracing::warn!("Slack socket stream ended, reconnecting");
                        break;
                    }
                    Err(_) => {
                        if awaiting_pong {
                            tracing::warn!(
                                "Slack socket idle past heartbeat with no response, reconnecting"
                            );
                            break;
                        }
                        awaiting_pong = true;
                        if let Err(e) = write.send(WsMessage::Ping(Vec::<u8>::new().into())).await {
                            tracing::warn!(error = %e, "Slack socket ping failed, reconnecting");
                            break;
                        }
                        continue;
                    }
                };
                // Any inbound frame proves the connection is live.
                awaiting_pong = false;
                reconnect.reset();
                let WsMessage::Text(txt) = frame else {
                    continue;
                };
                let Ok(envelope) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };

                // Handle events_api pushes before acking. For retriable submit
                // failures we withhold the ack, letting Slack redeliver.
                let should_ack =
                    if envelope.get("type").and_then(Value::as_str) == Some("events_api") {
                        self.handle_envelope(&ctx, &envelope, bot_user).await
                    } else {
                        true
                    };

                // Socket mode requires an ack for every accepted envelope that
                // carries an envelope_id.
                if should_ack
                    && let Some(envelope_id) = envelope.get("envelope_id").and_then(Value::as_str)
                {
                    let ack = json!({ "envelope_id": envelope_id }).to_string();
                    if let Err(e) = write.send(WsMessage::text(ack)).await {
                        tracing::warn!(error = %e, "Slack socket ack failed, reconnecting");
                        break;
                    }
                }
            }

            tracing::warn!("Slack socket disconnected, reconnecting shortly");
            reconnect.wait().await;
        }
    }

    async fn revise_in_app(
        &self,
        ctx: Arc<MessageContext>,
        id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        self.mutation(&ctx, "chat.update", json!({
            "channel":msg.app_channel, "ts":id, "text":slack_text(&msg),"link_names":false,"parse":"none",
        })).await
    }

    async fn redact_in_app(&self, ctx: Arc<MessageContext>, channel: &str, id: &str) -> Result<()> {
        self.mutation(&ctx, "chat.delete", json!({"channel":channel,"ts":id}))
            .await
    }

    async fn react_in_app(
        &self,
        ctx: Arc<MessageContext>,
        channel: &str,
        id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let (method, emoji) = match change {
            ReactionChange::Add(emoji) => ("reactions.add", emoji),
            ReactionChange::Remove(emoji) => ("reactions.remove", emoji),
        };
        let name = emoji
            .shortcode_name()
            .ok_or_else(|| BridgeError::App("no Slack shortcode for reaction".into()))?;
        self.mutation(
            &ctx,
            method,
            json!({"channel":channel,"timestamp":id,"name":name}),
        )
        .await
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let body = slack_text(&msg);
        let mut payload = json!({
            "channel": msg.app_channel,
            "text": body,"link_names":false,"parse":"none",
        });
        if let Some(root) = msg.reply_to_id {
            payload["thread_ts"] = json!(root);
        }
        let resp = send_json_expect(
            ctx.http
                .post(CHAT_POST_MESSAGE)?
                .bearer_auth(&self.bot_token)
                .json(&payload),
            "Slack chat.postMessage",
            slack_ok,
        )
        .await?;
        // The returned ts serves as the app-side message identifier.
        let ts = resp
            .get("ts")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        Ok(AppMessageRef::Single(ts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_inbound_message_extracts_text_event() {
        let event = json!({
            "type": "message",
            "channel": "C123",
            "user": "U456",
            "text": "hello",
            "ts": "1700000000.123"
        });
        let inbound = slack_inbound_message(&event).expect("message");
        assert_eq!(inbound.app_channel, "C123");
        assert_eq!(inbound.app_user, "U456");
        assert_eq!(inbound.app_message_id, "1700000000.123");
        assert_eq!(inbound.body, "hello");
    }

    #[test]
    fn slack_inbound_message_ignores_bot_echo() {
        assert!(
            slack_inbound_message(&json!({
                "type": "message",
                "bot_id": "B1",
                "channel": "C123",
                "text": "loop"
            }))
            .is_none()
        );
    }

    #[test]
    fn slack_changes_keep_source_target_and_acting_user_distinct() {
        let edit = slack_change(&json!({"event_id":"Ev1","event":{
            "type":"message","subtype":"message_changed","channel":"C1",
            "message":{"user":"U1","ts":"10.1","edited":{"user":"U1"},"text":"updated"}
        }}))
        .unwrap();
        assert_eq!(edit.app_message_id, "10.1");
        assert_eq!(edit.source_event_id.as_deref(), Some("Ev1"));
        assert_eq!(
            edit.change,
            AppMessageChange::Revise {
                body: "updated".into(),
                mentioned_users: Vec::new()
            }
        );

        let emoji = ReactionEmoji::unicode("👍").unwrap();
        for (kind, expected) in [
            ("reaction_added", ReactionChange::Add(emoji)),
            ("reaction_removed", ReactionChange::Remove(emoji)),
        ] {
            let change = slack_change(&json!({"event_id":"Ev2","event":{
                "type":kind,"user":"U2","item_user":"U1","reaction":"thumbsup",
                "item":{"type":"message","channel":"C1","ts":"10.1"}
            }}))
            .unwrap();
            assert_eq!(change.app_user, "U2");
            assert_eq!(change.app_message_id, "10.1");
            assert_eq!(change.change, AppMessageChange::Reaction(expected));
        }
    }

    #[test]
    fn slack_media_extracts_downloadable_file_event() {
        let event = json!({
            "type": "message",
            "channel": "C123",
            "user": "U456",
            "ts": "1700000000.123",
            "text": "caption",
            "files": [{
                "id": "F1",
                "name": "report.pdf",
                "mimetype": "application/pdf",
                "url_private_download": "https://files.slack.com/files-pri/T-F/report.pdf"
            }]
        });
        let media = slack_media(&event);
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].mime.as_deref(), Some("application/pdf"));
        assert_eq!(media[0].filename.as_deref(), Some("report.pdf"));
    }
}
