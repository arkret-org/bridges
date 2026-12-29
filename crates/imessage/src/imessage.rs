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
    callback_key: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(IMessageApp, password, callback_key);

impl IMessageApp {
    pub fn new(gateway_url: String, password: String, callback_key: String) -> Result<Self> {
        if password.trim().is_empty()
            || callback_key.len() < 32
            || !callback_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(BridgeError::Config(
                "BlueBubbles requires a password and a URL-safe random key (32+ characters)".into(),
            ));
        }
        Ok(Self {
            http: arkret_bridge_messaging::runtime::VendorHttp::loopback(&gateway_url)?,
            gateway_url,
            password,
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

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<Router>> {
        let bridge = &ctx.core().config.bridge;
        if !bridge
            .webhook_bind
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            || bridge.port == 0
        {
            return Err(BridgeError::Config(
                "BlueBubbles callback requires a loopback address and port".into(),
            ));
        }
        let router = Router::with_path("webhooks/imessage")
            .hoop(affix_state::inject(IMessageWebhookState {
                replay: ctx.replay_window(Duration::from_secs(86400)),
                ctx,
                app: self,
            }))
            .post(imessage_delivery);
        Ok(Some(router))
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
    let supplied = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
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
    if event_kind == BlueBubblesWebhookKind::NewMessage {
        webhook::verified_delivery(
            &state.ctx,
            &state.replay,
            json!(["new-message", guid]),
            res,
            async move |res| Box::pin(corroborate(state, guid, event_kind, res)).await,
        )
        .await;
    } else {
        // The version of an edit or retraction is only known after readback.
        Box::pin(corroborate(state, guid, event_kind, res)).await;
    }
}

async fn corroborate(
    state: &IMessageWebhookState,
    guid: &str,
    event_kind: BlueBubblesWebhookKind,
    res: &mut Response,
) {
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

#[cfg(all(test, feature = "sqlite"))]
#[tokio::test]
async fn refuses_public_bind_query_credentials_and_failed_readback() {
    use arkret_bridge_messaging::test_support::{config, context};
    use salvo::test::TestClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cfg = config();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let key = "a".repeat(32);
    let app = Arc::new(IMessageApp::new(base, "password".into(), key.clone()).unwrap());
    assert!(
        app.clone()
            .webhook_router(context::<IMessageApp>(cfg.clone()).await)
            .is_err()
    );
    cfg.bridge.webhook_bind = "127.0.0.1".into();
    let service = salvo::Service::new(
        app.webhook_router(context::<IMessageApp>(cfg).await)
            .unwrap()
            .unwrap(),
    );
    let url = "http://bridge.example/webhooks/imessage";
    let rejected = TestClient::post(format!("{url}?secret={key}"))
        .body("{}")
        .send(&service)
        .await;
    assert_eq!(rejected.status_code, Some(StatusCode::UNAUTHORIZED));
    let task = tokio::spawn(async move {
        let (mut io, _) = server.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(io.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"GET /api/v1/message/abc?"));
        io.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let response = TestClient::post(url)
        .add_header("authorization", format!("Bearer {key}"), true)
        .json(&json!({"type":"new-message","data":{"guid":"abc"}}))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
    task.await.unwrap();
}

#[cfg(all(test, feature = "sqlite"))]
#[tokio::test]
async fn repeated_creation_uses_one_gateway_read() {
    use arkret_bridge_messaging::test_support::{config, context, serve_evidence};
    use salvo::test::TestClient;
    let mut cfg = config();
    cfg.bridge.bridge_id = "imessage".into();
    cfg.bridge.webhook_bind = "127.0.0.1".into();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let (calls, mock) = serve_evidence(server, |path| {
        assert!(path.starts_with("/api/v1/message/abc?"));
        json!({"data":{"guid":"abc","isFromMe":true}})
    });
    let key = "a".repeat(32);
    let app = Arc::new(IMessageApp::new(base, "password".into(), key.clone()).unwrap());
    let service = salvo::Service::new(
        app.webhook_router(context::<IMessageApp>(cfg).await)
            .unwrap()
            .unwrap(),
    );
    for _ in 0..2 {
        let response = TestClient::post("http://bridge.example/webhooks/imessage")
            .add_header("authorization", format!("Bearer {key}"), true)
            .json(&json!({"type":"new-message","data":{"guid":"abc"}}))
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
    mock.abort();
}
