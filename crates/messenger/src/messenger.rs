//! Messenger adapter (Facebook Graph API, pure reqwest).
//!
//! - Inbound (Messenger -> arkret): Facebook pushes `messages` events via `/webhooks/messenger`.
//! - Outbound (arkret → Messenger): [`MessageBridge::send_to_app`] uses `ctx.http` to POST `https://graph.facebook.com/v20.0/me/messages`
//!   (Bearer page_access_token).

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, ExternalMediaRequest, InboundAppChange, InboundAppMessage,
    MessageBridge, MessageContext, OutboundAppMessage, ReactionChange, ReactionEmoji,
    SenderRenderStyle, send_json_expect_status, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// Messenger bridge adapter.
pub struct MessengerApp {
    /// Page access token (Bearer auth, used for sending).
    page_access_token: String,
    /// Webhook verification token (the value compared against `hub.verify_token`
    /// in the GET verification handshake). Required (parity with WhatsApp): a
    /// missing value would otherwise make the handshake fail at callback time
    /// rather than at startup.
    verify_token: String,
    /// Meta app secret used to verify the `X-Hub-Signature-256` of each POST
    /// delivery (HMAC-SHA256 over the raw request body).
    app_secret: String,
    /// Meta Graph API version segment (e.g. `v20.0`), configurable so an
    /// operator can roll to a newer version without a code release. Mirrors the
    /// WhatsApp bridge (version no longer inlined in the endpoint literal).
    graph_api_version: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(
    MessengerApp,
    page_access_token,
    verify_token,
    app_secret
);

impl MessengerApp {
    pub fn new(
        page_access_token: impl Into<String>,
        verify_token: impl Into<String>,
        app_secret: impl Into<String>,
        graph_api_version: impl Into<String>,
    ) -> Self {
        Self {
            page_access_token: page_access_token.into(),
            verify_token: verify_token.into(),
            app_secret: app_secret.into(),
            graph_api_version: graph_api_version.into(),
        }
    }

    /// The Graph API send endpoint for the configured version.
    fn send_api(&self) -> String {
        format!(
            "https://graph.facebook.com/{}/me/messages",
            self.graph_api_version
        )
    }
}

#[async_trait]
impl MessageBridge for MessengerApp {
    fn name(&self) -> &str {
        "messenger"
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        // app_channel is the PSID (Page-Scoped User ID), used as recipient.id.
        let body = msg.rendered_body(SenderRenderStyle::Plain);
        let payload = json!({
            "recipient": { "id": msg.app_channel },
            "messaging_type": "RESPONSE",
            "message": { "text": body },
        });

        let value = send_json_expect_status(
            ctx.http
                .post(self.send_api())?
                .bearer_auth(&self.page_access_token)
                .json(&payload),
            "Messenger send",
        )
        .await?;

        // The Graph API returns message_id on success.
        let message_id = value
            .get("message_id")
            .and_then(|m| m.as_str())
            .unwrap_or_default()
            .to_string();
        Ok(AppMessageRef::Single(message_id))
    }

    fn single_reaction_per_message(&self) -> bool {
        true
    }

    async fn react_in_app(
        &self,
        ctx: Arc<MessageContext>,
        channel: &str,
        id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let (action, payload) = match change {
            ReactionChange::Add(emoji) => {
                let name = match emoji.as_str() {
                    "❤️" => "love",
                    "👍" => "like",
                    "👎" => "dislike",
                    "😆" => "haha",
                    "😮" => "wow",
                    "😢" => "sad",
                    "😡" => "angry",
                    _ => return Err(BridgeError::App("Unsupported Messenger reaction".into())),
                };
                ("react", json!({"message_id":id, "reaction":name}))
            }
            ReactionChange::Remove(_) => ("unreact", json!({"message_id":id})),
        };
        let result = send_json_expect_status(
            ctx.http
                .post(self.send_api())?
                .bearer_auth(&self.page_access_token)
                .json(
                    &json!({"recipient":{"id":channel},"sender_action":action,"payload":payload}),
                ),
            "Messenger reaction",
        )
        .await?;
        if result["recipient_id"] != channel {
            return Err(BridgeError::App(
                "Messenger did not confirm the target recipient".into(),
            ));
        }
        Ok(())
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        if self.verify_token.trim().is_empty() || self.app_secret.trim().is_empty() {
            return Err(BridgeError::Config(
                "Messenger verify_token and app_secret are required".into(),
            ));
        }
        let replay = ctx.replay_window(webhook::SIGNED_EVENT_REPLAY_TTL);
        Ok(Some(
            salvo::Router::with_path("webhooks/messenger")
                .hoop(affix_state::inject(MessengerWebhookState {
                    app: self,
                    ctx,
                    replay,
                }))
                .get(messenger_verify)
                .post(messenger_delivery),
        ))
    }
}

#[derive(Clone)]
struct MessengerWebhookState {
    app: Arc<MessengerApp>,
    ctx: Arc<MessageContext>,
    /// Bounded replay guard keyed on the platform `message.mid`; a captured,
    /// validly signed event is accepted at most once inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn messenger_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<MessengerWebhookState>(depot, res) else {
        return;
    };
    webhook::meta_hub_verify(req, res, &state.app.verify_token);
}

#[handler]
async fn messenger_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<MessengerWebhookState>(depot, res) else {
        return;
    };
    let Some((_raw, body)) = webhook::meta_signed_json_body(req, res, &state.app.app_secret).await
    else {
        return;
    };

    // The app secret signs all pages subscribed to the app. Only the bound
    // page can supply PSIDs for this tenant. Preserve event order per batch.
    for entry in body["entry"].as_array().into_iter().flatten() {
        let Some(page) = entry["id"].as_str() else {
            continue;
        };
        if state.ctx.core().config.bridge.tenant_id.as_deref() != Some(page) {
            continue;
        }
        for event in entry["messaging"].as_array().into_iter().flatten() {
            if !event["timestamp"]
                .as_u64()
                .map(Duration::from_millis)
                .is_some_and(webhook::signed_event_is_fresh)
            {
                tracing::warn!("Skipping Messenger event outside the signed time window");
                continue;
            }
            let outcome = if let Some((delivery, change)) = messenger_change(entry, event) {
                webhook::submit_change_deduped(
                    &state.ctx,
                    "messenger",
                    &state.replay,
                    &delivery,
                    change,
                )
                .await
            } else if let Some((inbound, requests)) = messenger_message(page, event) {
                if requests.is_empty() {
                    webhook::submit_deduped(state.ctx.clone(), "messenger", &state.replay, inbound)
                        .await
                } else {
                    webhook::submit_media_deduped(
                        &state.ctx,
                        "messenger",
                        &state.replay,
                        &inbound.app_channel,
                        &inbound.app_user,
                        &inbound.app_message_id,
                        state.ctx.forward_external_media_batch(
                            "messenger",
                            inbound.clone(),
                            requests,
                        ),
                    )
                    .await
                }
            } else {
                continue;
            };
            if outcome == webhook::SubmitResponseBody::Retry {
                webhook::submission_retry(res);
                return;
            }
        }
    }
    webhook::ok_json(res, json!({"ok":true}));
}

fn messenger_change(entry: &Value, event: &Value) -> Option<(String, InboundAppChange)> {
    let page = webhook::non_empty_string_at(entry, "/id")?;
    let user = webhook::non_empty_string_at(event, "/sender/id")?;
    if user == page
        || event.pointer("/recipient/id")?.as_str()? != page
        || event.pointer("/message/is_echo") == Some(&Value::Bool(true))
    {
        return None;
    }
    let (target, kind, coordinate, change) = if let Some(edit) = event.get("message_edit") {
        (
            webhook::non_empty_string_at(edit, "/mid")?,
            "edit",
            edit["num_edit"].as_u64()?,
            AppMessageChange::Revise {
                body: webhook::non_empty_string_at(edit, "/text")?,
                mentioned_users: Vec::new(),
            },
        )
    } else if let Some(reaction) = event.get("reaction") {
        let emoji = match reaction["action"].as_str()? {
            "react" => Some(ReactionEmoji::unicode(reaction["emoji"].as_str()?)?),
            "unreact" => None,
            _ => return None,
        };
        (
            webhook::non_empty_string_at(reaction, "/mid")?,
            reaction["action"].as_str()?,
            event["timestamp"].as_u64()?,
            AppMessageChange::SetReaction(emoji),
        )
    } else if event.pointer("/message/is_deleted") == Some(&Value::Bool(true)) {
        (
            webhook::non_empty_string_at(event, "/message/mid")?,
            "unsend",
            event["timestamp"].as_u64()?,
            AppMessageChange::Redact(arkret_bridge_messaging::AppDeleteReason::UserDeleted),
        )
    } else {
        return None;
    };
    let delivery = if kind == "edit" {
        format!("revision-number/{coordinate}")
    } else {
        json!([page, user, target, kind, coordinate]).to_string()
    };
    Some((
        delivery,
        InboundAppChange {
            app_channel: user.clone(),
            app_user: user,
            app_message_id: target,
            source_event_id: None,
            change,
        },
    ))
}

fn messenger_message<'a>(
    page: &str,
    event: &'a Value,
) -> Option<(InboundAppMessage, Vec<ExternalMediaRequest<'a>>)> {
    let user = webhook::non_empty_string_at(event, "/sender/id")?;
    let message = &event["message"];
    if user == page
        || event["recipient"]["id"] != page
        || message["is_echo"] == true
        || message["is_deleted"] == true
    {
        return None;
    }
    let id = webhook::non_empty_string_at(message, "/mid")?;
    let text = message["text"].as_str().unwrap_or_default();
    let requests: Vec<_> = message["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let url = webhook::str_at(item, "/payload/url")?;
            if url.is_empty() {
                return None;
            }
            Some(ExternalMediaRequest {
                url,
                authorization: None,
                allowed_hosts: &["fbcdn.net", "fbsbx.com"],
                mime_hint: None,
                filename: None,
            })
        })
        .collect();
    if requests.is_empty() && text.is_empty() {
        return None;
    }
    Some((
        InboundAppMessage {
            mentioned_users: Vec::new(),
            reply_to_id: webhook::non_empty_string_at(message, "/reply_to/mid"),
            app_channel: user.clone(),
            app_user: user,
            app_message_id: id,
            body: text.to_owned(),
        },
        requests,
    ))
}

#[test]
fn one_messenger_message_preserves_caption_parent_and_attachment_order() {
    let event = json!({"sender":{"id":"user"},"recipient":{"id":"page"},"message":{
        "mid":"original","text":"notes","reply_to":{"mid":"parent"},
        "attachments":[{"payload":{"url":"https://s.fbcdn.net/1"}},{"payload":{"url":"https://s.fbcdn.net/2"}}]
    }});
    let (inbound, requests) = messenger_message("page", &event).unwrap();
    assert_eq!(inbound.app_message_id, "original");
    assert_eq!(inbound.body, "notes");
    assert_eq!(inbound.reply_to_id.as_deref(), Some("parent"));
    assert_eq!(
        requests.iter().map(|r| r.url).collect::<Vec<_>>(),
        ["https://s.fbcdn.net/1", "https://s.fbcdn.net/2"]
    );
}
