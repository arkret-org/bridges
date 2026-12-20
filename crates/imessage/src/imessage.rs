//! Local BlueBubbles notifications identify a message to read back over authenticated REST.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppDeleteReason, AppMessageChange, AppMessageRef, InboundAppChange, InboundAppMessage,
    MessageBridge, MessageContext, OutboundAppMessage, ReactionChange, ReactionEmoji,
    SenderRenderStyle, send_json_expect_status, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// iMessage bridge adapter.
pub struct IMessageApp {
    /// Gateway base, e.g. BlueBubbles' `http://127.0.0.1:1234`.
    gateway_url: String,
    http: arkret_bridge_messaging::runtime::VendorHttp,
    password: String,
    callback_port: u16,
    callback_key: String,
}

impl IMessageApp {
    pub fn new(
        gateway_url: String,
        password: String,
        callback_port: u16,
        callback_key: String,
    ) -> Result<Self> {
        if password.trim().is_empty()
            || callback_port == 0
            || callback_key.len() < 32
            || !callback_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(BridgeError::Config("BlueBubbles requires a password, callback port and a URL-safe random key (32+ characters)".into()));
        }
        Ok(Self {
            http: arkret_bridge_messaging::runtime::VendorHttp::loopback(&gateway_url)?,
            gateway_url,
            password,
            callback_port,
            callback_key,
        })
    }
}

const TAPBACKS: [(&str, &str); 6] = [
    ("love", "❤️"),
    ("like", "👍"),
    ("dislike", "👎"),
    ("laugh", "😂"),
    ("emphasize", "‼️"),
    ("question", "❓"),
];

fn message_guid(id: &str) -> Result<&str> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(BridgeError::App("Invalid BlueBubbles message GUID".into()));
    }
    Ok(id)
}

impl IMessageApp {
    async fn post(&self, path: &str, payload: Value) -> Result<Value> {
        let base = self.gateway_url.trim_end_matches('/');
        let req = self
            .http
            .post(format!("{base}/api/v1/message/{path}"))?
            .query(&[("password", &self.password)]);
        send_json_expect_status(req.json(&payload), "iMessage gateway").await
    }
}

#[async_trait]
impl MessageBridge for IMessageApp {
    fn name(&self) -> &str {
        "imessage"
    }

    async fn send_to_app(
        &self,
        _ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        // Uses BlueBubbles' text send endpoint: POST /api/v1/message/text.
        // app_channel is the chat guid (e.g. iMessage;-;+15551234567).
        let body = msg.rendered_body(SenderRenderStyle::Plain);
        let payload = json!({
            "chatGuid": msg.app_channel,
            "message": body,
            "method": "apple-script",
        });

        let value = self.post("text", payload).await?;
        let message_id = webhook::non_empty_string_at(&value, "/data/guid")
            .ok_or_else(|| BridgeError::App("Missing iMessage gateway GUID".into()))?;
        Ok(AppMessageRef::Single(message_id))
    }

    async fn revise_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let text = msg.rendered_body(SenderRenderStyle::Plain);
        self.post(
            &format!("{}/edit", message_guid(id)?),
            json!({"partIndex":0,"editedMessage":text,"backwardsCompatibilityMessage":text}),
        )
        .await?;
        Ok(())
    }

    async fn redact_in_app(&self, _ctx: Arc<MessageContext>, _: &str, id: &str) -> Result<()> {
        self.post(
            &format!("{}/unsend", message_guid(id)?),
            json!({"partIndex":0}),
        )
        .await?;
        Ok(())
    }

    fn single_reaction_per_message(&self) -> bool {
        true
    }

    async fn react_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        channel: &str,
        id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let (prefix, emoji) = match change {
            ReactionChange::Add(e) => ("", e),
            ReactionChange::Remove(e) => ("-", e),
        };
        let (name, _) = TAPBACKS
            .iter()
            .find(|(_, symbol)| *symbol == emoji.as_str())
            .ok_or_else(|| BridgeError::App("Unsupported iMessage Tapback".into()))?;
        self.post("react",json!({"partIndex":0,"selectedMessageGuid":message_guid(id)?,"chatGuid":channel,"reaction":format!("{prefix}{name}")})).await?;
        Ok(())
    }

    async fn run(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<()> {
        // Never attach this callback to the shared public listener.
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], self.callback_port));
        let listener = TcpListener::new(addr)
            .try_bind()
            .await
            .map_err(|e| BridgeError::Config(format!("BlueBubbles callback bind failed: {e}")))?;
        let router = Router::with_path("webhooks/imessage")
            .hoop(affix_state::inject(IMessageWebhookState {
                replay: ctx.replay_window(Duration::from_secs(86400)),
                ctx,
                app: self,
            }))
            .post(imessage_delivery);
        Server::new(listener)
            .try_serve(router)
            .await
            .map_err(|e| BridgeError::Runtime(format!("BlueBubbles listener: {e}")))
    }
}

#[derive(Clone)]
struct IMessageWebhookState {
    ctx: Arc<MessageContext>,
    app: Arc<IMessageApp>,
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn imessage_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<IMessageWebhookState>(depot, res) else {
        return;
    };
    let supplied = req.query::<String>("secret").unwrap_or_default();
    if !webhook::constant_time_eq(supplied.as_bytes(), state.app.callback_key.as_bytes()) {
        webhook::unauthorized(res, "Invalid BlueBubbles callback key");
        return;
    }
    let Some(body) = webhook::json_body(req, res).await else {
        return;
    };
    let event_kind = match body["type"].as_str() {
        Some("new-message") => BlueBubblesWebhookKind::NewMessage,
        Some("updated-message") => BlueBubblesWebhookKind::UpdatedMessage,
        _ => {
            webhook::ok_json(res, json!({"ok":true}));
            return;
        }
    };
    let Some(guid) = webhook::str_at(&body, "/data/guid").and_then(|s| message_guid(s).ok()) else {
        webhook::bad_request(res, "Invalid message GUID");
        return;
    };
    let base = state.app.gateway_url.trim_end_matches('/');
    let lookup: Result<Value> = async {
        let request = state
            .app
            .http
            .get(format!("{base}/api/v1/message/{guid}"))?
            .query(&[
                ("password", state.app.password.as_str()),
                ("with", "chats,attachments"),
            ]);
        send_json_expect_status(request, "BlueBubbles message lookup").await
    }
    .await;
    let response = match lookup {
        Ok(value) => value,
        Err(e) if e.is_retriable() => {
            webhook::submission_retry(res);
            return;
        }
        Err(_) => {
            webhook::bad_request(res, "Message lookup unavailable");
            return;
        }
    };
    let data = &response["data"];
    if data["guid"] != guid || data["isFromMe"] != false {
        webhook::ok_json(res, json!({"ok":true}));
        return;
    }
    let (Some([chat]), Some(user)) = (
        data["chats"].as_array().map(Vec::as_slice),
        webhook::non_empty_string_at(data, "/handle/address"),
    ) else {
        webhook::bad_request(res, "Ambiguous BlueBubbles identity");
        return;
    };
    let Some(channel) = webhook::non_empty_string_at(chat, "/guid") else {
        webhook::bad_request(res, "Missing chat GUID");
        return;
    };
    let associated = is_associated(data);
    let result = if event_kind == BlueBubblesWebhookKind::UpdatedMessage || associated {
        let input = BlueBubblesChangeInput {
            kind: event_kind,
            associated,
            multi_part: data["partCount"].as_u64().is_some_and(|n| n > 1),
            associated_guid: data["associatedMessageGuid"].as_str().map(str::to_owned),
            associated_type: data["associatedMessageType"].as_str().map(str::to_owned),
            date_retracted: data["dateRetracted"].as_u64().filter(|n| *n > 0),
            date_edited: data["dateEdited"].as_u64().filter(|n| *n > 0),
            text: webhook::non_empty_string_at(data, "/text"),
        };
        let Some((delivery, change)) = imessage_change(channel, user, guid.to_owned(), input)
        else {
            webhook::ok_json(res, json!({"ok":true}));
            return;
        };
        webhook::submit_change_deduped(&state.ctx, "imessage", &state.replay, &delivery, change)
            .await
    } else if let Some(text) = webhook::non_empty_string_at(data, "/text") {
        webhook::submit_deduped(
            state.ctx.clone(),
            "imessage",
            &state.replay,
            InboundAppMessage {
                mentioned_users: Vec::new(),
                reply_to_id: None,
                app_channel: channel,
                app_user: user,
                app_message_id: guid.to_owned(),
                body: text,
            },
        )
        .await
    } else if data["attachments"]
        .as_array()
        .is_some_and(|v| !v.is_empty())
    {
        webhook::unsupported_media_deduped(
            &state.ctx,
            &state.replay,
            "imessage",
            channel,
            user,
            guid.to_owned(),
            "attachment",
        )
        .await
    } else {
        webhook::SubmitResponseBody::Accepted
    };
    webhook::respond_submit(res, result);
}

fn is_associated(data: &Value) -> bool {
    data["associatedMessageGuid"]
        .as_str()
        .is_some_and(|id| !id.is_empty())
        || !matches!(
            data["associatedMessageType"].as_str(),
            None | Some("" | "0")
        )
        || data["associatedMessageType"]
            .as_i64()
            .is_some_and(|n| n != 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlueBubblesWebhookKind {
    NewMessage,
    UpdatedMessage,
}

struct BlueBubblesChangeInput {
    kind: BlueBubblesWebhookKind,
    associated: bool,
    multi_part: bool,
    associated_guid: Option<String>,
    associated_type: Option<String>,
    date_retracted: Option<u64>,
    date_edited: Option<u64>,
    text: Option<String>,
}

fn imessage_change(
    app_channel: String,
    app_user: String,
    guid: String,
    input: BlueBubblesChangeInput,
) -> Option<(String, InboundAppChange)> {
    if input.multi_part {
        return None;
    }
    let (delivery, source_event_id, app_message_id, change) = match input.kind {
        BlueBubblesWebhookKind::NewMessage => {
            let raw = input.associated_guid.as_deref()?;
            let target = message_guid(raw.strip_prefix("p:0/").unwrap_or(raw)).ok()?;
            let name = input.associated_type.as_deref()?;
            let symbol = TAPBACKS
                .iter()
                .find(|(k, _)| *k == name.strip_prefix('-').unwrap_or(name))?
                .1;
            let emoji = ReactionEmoji::unicode(symbol)?;
            let change = if name.starts_with('-') {
                AppMessageChange::Reaction(ReactionChange::Remove(emoji))
            } else {
                AppMessageChange::SetReaction(Some(emoji))
            };
            (guid.clone(), Some(guid), target.to_owned(), change)
        }
        BlueBubblesWebhookKind::UpdatedMessage if !input.associated => {
            if let Some(at) = input.date_retracted {
                (
                    format!("retract/{guid}/{at}"),
                    None,
                    guid,
                    AppMessageChange::Redact(AppDeleteReason::AppRecall),
                )
            } else {
                let at = input.date_edited?;
                (
                    format!("edit/{guid}/{at}"),
                    None,
                    guid,
                    AppMessageChange::Revise {
                        body: input.text?,
                        mentioned_users: Vec::new(),
                    },
                )
            }
        }
        _ => return None,
    };
    Some((
        delivery,
        InboundAppChange {
            app_channel,
            app_user,
            app_message_id,
            source_event_id,
            change,
        },
    ))
}
