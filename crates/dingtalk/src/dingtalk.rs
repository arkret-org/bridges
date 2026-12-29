//! DingTalk group robot over authenticated Stream Mode and REST.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::backoff::ReceiveBackoff;
use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageRef, InboundAppMessage, MessageBridge, MessageContext, OutboundAppMessage,
    SenderRenderStyle, VendorTokenCheck, fetch_vendor_token, send_json_expect_status, webhook,
};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

/// DingTalk bridge adapter.
pub struct DingTalkApp {
    /// Enterprise internal app AppKey.
    app_key: String,
    /// Enterprise internal app AppSecret.
    app_secret: String,
    /// Robot code (robotCode).
    robot_code: String,
    token_cache: TokenCache,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(DingTalkApp, app_secret);

impl DingTalkApp {
    pub fn new(
        app_key: impl Into<String>,
        app_secret: impl Into<String>,
        robot_code: impl Into<String>,
        token_cache: TokenCache,
    ) -> Self {
        Self {
            app_key: app_key.into(),
            app_secret: app_secret.into(),
            robot_code: robot_code.into(),
            token_cache,
        }
    }

    /// Returns an access_token, served from the shared persistent cache until
    /// it nears the vendor-reported expiry, then re-fetched via
    /// AppKey/AppSecret.
    async fn access_token(&self, ctx: &Arc<MessageContext>) -> Result<String> {
        fetch_vendor_token(
            &self.token_cache,
            "DingTalk access_token",
            VendorTokenCheck::HttpStatus,
            "/accessToken",
            "/expireIn",
            || {
                // DingTalk's new API for obtaining an access_token.
                let request = ctx
                    .http
                    .post("https://api.dingtalk.com/v1.0/oauth2/accessToken")?
                    .json(&json!({
                        "appKey": self.app_key,
                        "appSecret": self.app_secret,
                    }));
                Ok(request)
            },
        )
        .await
    }
}

#[async_trait]
impl MessageBridge for DingTalkApp {
    fn name(&self) -> &str {
        "dingtalk"
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let access_token = self
            .access_token(&ctx)
            .await
            .map_err(BridgeError::before_send)?;

        let text = msg.rendered_body(SenderRenderStyle::Plain);

        // DingTalk enterprise robot group message API; app_channel is treated as
        // openConversationId. msgParam must be a JSON string.
        let body = json!({
            "robotCode": self.robot_code,
            "openConversationId": msg.app_channel,
            "msgKey": "sampleText",
            "msgParam": json!({ "content": text }).to_string(),
        });

        let value = send_json_expect_status(
            ctx.http
                .post("https://api.dingtalk.com/v1.0/robot/groupMessages/send")?
                .header("x-acs-dingtalk-access-token", access_token)
                .json(&body),
            "DingTalk send",
        )
        .await?;

        // DingTalk returns processQueryKey as the message tracking identifier.
        // Return the empty string when absent rather than falling back to the
        // conversation id: a non-message-id value would pollute the message
        // mapping (messaging skips recording an empty id).
        let app_message_id = value
            .get("processQueryKey")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned())
            .unwrap_or_default();

        Ok(AppMessageRef::Single(app_message_id))
    }

    async fn redact_in_app(&self, ctx: Arc<MessageContext>, channel: &str, id: &str) -> Result<()> {
        if channel.is_empty() || id.is_empty() {
            return Err(BridgeError::App(
                "DingTalk recall lacks a conversation or process key".into(),
            ));
        }
        let token = self.access_token(&ctx).await?;
        let response = send_json_expect_status(
            ctx.http
                .post("https://api.dingtalk.com/v1.0/robot/groupMessages/recall")?
                .header("x-acs-dingtalk-access-token", token)
                .json(
                    &json!({"robotCode":self.robot_code, "openConversationId":channel,
                    "processQueryKeys":[id]}),
                ),
            "DingTalk group recall",
        )
        .await?;
        if response.get("code").is_some() || response.get("success") == Some(&Value::Bool(false)) {
            return Err(BridgeError::App("DingTalk rejected group recall".into()));
        }
        Ok(())
    }

    async fn run(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<()> {
        let mut failures = ReceiveBackoff::default();
        let replay = ctx.replay_window(Duration::from_secs(86400));
        loop {
            let start = tokio::time::Instant::now();
            if self.session(&ctx, &replay).await.is_err() {
                // A connection URL embeds a ticket. Never log it.
                tracing::warn!("DingTalk Stream interrupted, reconnecting");
            }
            if start.elapsed() >= Duration::from_secs(60) {
                failures.reset();
            }
            failures.wait().await;
        }
    }
}

const TOPIC: &str = "/v1.0/im/bot/messages/get";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RobotEvent {
    robot_code: String,
    chatbot_corp_id: String,
    sender_corp_id: String,
    sender_staff_id: String,
    conversation_type: String,
    conversation_id: String,
    msg_id: String,
    msgtype: String,
    text: Option<RobotText>,
    #[serde(default)]
    at_users: Vec<RobotMention>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RobotMention {
    staff_id: Option<String>,
}

#[derive(Deserialize)]
struct RobotText {
    content: String,
}

fn interrupted() -> BridgeError {
    BridgeError::Runtime("DingTalk Stream interrupted".into())
}

impl DingTalkApp {
    async fn session(
        &self,
        ctx: &Arc<MessageContext>,
        replay: &webhook::ReplayWindow,
    ) -> Result<()> {
        let response=send_json_expect_status(ctx.http.post("https://api.dingtalk.com/v1.0/gateway/connections/open")?
         .json(&json!({"clientId":self.app_key,"clientSecret":self.app_secret,"subscriptions":[{"type":"CALLBACK","topic":TOPIC}],"ua":concat!("arkret-bridge-dingtalk/",env!("CARGO_PKG_VERSION"))})), "DingTalk Stream").await?;
        let mut url = url::Url::parse(response["endpoint"].as_str().ok_or_else(interrupted)?)
            .map_err(|_| interrupted())?;
        if url.scheme() != "wss"
            || !url.host_str().is_some_and(|h| h.ends_with(".dingtalk.com"))
            || url.port_or_known_default() != Some(443)
            || url.username() != ""
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(interrupted());
        }
        let ticket = webhook::non_empty_string_at(&response, "/ticket").ok_or_else(interrupted)?;
        url.query_pairs_mut().append_pair("ticket", &ticket);
        let mut socket =
            arkret_bridge_messaging::transport::vendor_socket(url.as_str(), "dingtalk.com").await?;
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(90), socket.next())
                .await
                .map_err(|_| interrupted())?
                .ok_or_else(interrupted)?
                .map_err(|_| interrupted())?;
            let text = match frame {
                Message::Text(text) => text,
                Message::Close(_) => return Ok(()),
                Message::Ping(_) => {
                    socket.flush().await.map_err(|_| interrupted())?;
                    continue;
                }
                _ => continue,
            };
            let envelope: Value = serde_json::from_str(text.as_str()).map_err(|_| interrupted())?;
            let topic = webhook::str_at(&envelope, "/headers/topic").ok_or_else(interrupted)?;
            if envelope["type"] == "SYSTEM" && topic == "disconnect" {
                return Ok(());
            }
            let id = webhook::non_empty_string_at(&envelope, "/headers/messageId")
                .ok_or_else(interrupted)?;
            let data = envelope["data"].as_str().ok_or_else(interrupted)?;
            let (code, reply) = match (envelope["type"].as_str(), topic) {
                (Some("SYSTEM"), "ping") => (200, data.to_owned()),
                (Some("CALLBACK"), TOPIC) => {
                    let code = self.handle(ctx, replay, data).await;
                    (
                        code,
                        json!({"response":if code==200{"ok"}else{"failed"}}).to_string(),
                    )
                }
                _ => (404, "{}".to_owned()),
            };
            let ack = json!({"code":code,"headers":{"messageId":id,"contentType":"application/json"},"message":if code==200{"OK"}else{"failed"},"data":reply});
            tokio::time::timeout(
                Duration::from_secs(15),
                socket.send(Message::Text(ack.to_string().into())),
            )
            .await
            .map_err(|_| interrupted())?
            .map_err(|_| interrupted())?;
        }
    }

    async fn handle(
        &self,
        ctx: &Arc<MessageContext>,
        replay: &webhook::ReplayWindow,
        data: &str,
    ) -> u16 {
        let Ok(event) = serde_json::from_str::<RobotEvent>(data) else {
            return 400;
        };
        // Staff IDs are scoped to one corporation. Do not substitute sender nicknames.
        if ctx.core().config.bridge.tenant_id.as_deref() != Some(event.chatbot_corp_id.as_str())
            || event.robot_code != self.robot_code
            || event.chatbot_corp_id.is_empty()
            || event.chatbot_corp_id != event.sender_corp_id
            || event.sender_staff_id.is_empty()
            || event.msg_id.is_empty()
            || event.conversation_id.is_empty()
        {
            return 400;
        }
        if event.conversation_type != "2" {
            return 200;
        }
        let user = event.sender_staff_id;
        let channel = event.conversation_id;
        let outcome = if event.msgtype == "text" {
            let Some(text) = event.text.filter(|t| !t.content.trim().is_empty()) else {
                return 400;
            };
            webhook::submit_deduped(
                ctx.clone(),
                "dingtalk",
                replay,
                InboundAppMessage {
                    // Only corporate staff IDs share the sender's identity namespace.
                    mentioned_users: event
                        .at_users
                        .into_iter()
                        .filter_map(|mention| mention.staff_id)
                        .filter(|id| !id.trim().is_empty())
                        .collect(),
                    reply_to_id: None,
                    app_channel: channel,
                    app_user: user,
                    app_message_id: event.msg_id,
                    body: text.content,
                },
            )
            .await
        } else {
            webhook::unsupported_media_deduped(
                ctx,
                replay,
                "dingtalk",
                channel,
                user,
                event.msg_id,
                event.msgtype,
            )
            .await
        };
        if outcome == webhook::SubmitResponseBody::Retry {
            500
        } else {
            200
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
#[tokio::test]
async fn missing_tenant_stops_before_factory() {
    use arkret_bridge_messaging::run_message_bridge;
    use arkret_bridge_messaging::test_support::config;
    for tenant in [None, Some(" ".into())] {
        let mut cfg = config();
        cfg.bridge.tenant_id = tenant;
        assert!(matches!(
            run_message_bridge::<DingTalkApp, _>(cfg, |_| panic!("factory reached")).await,
            Err(BridgeError::Config(_))
        ));
    }
}

#[test]
fn stream_frames_require_robot_and_tenant_identity() {
    let mut event = json!({"robotCode":"r","chatbotCorpId":"corp","senderCorpId":"corp","senderStaffId":"s","conversationType":"1","conversationId":"c","msgId":"m","msgtype":"text","text":{"content":"hi"}});
    assert!(serde_json::from_value::<RobotEvent>(event.clone()).is_ok());
    event.as_object_mut().unwrap().remove("chatbotCorpId");
    assert!(serde_json::from_value::<RobotEvent>(event).is_err());
}
