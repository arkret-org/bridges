//! WhatsApp adapter (WhatsApp Cloud API, reqwest HTTP).
//!
//! - Inbound (WhatsApp -> arkret): the Cloud API pushes messages via `/webhooks/whatsapp` (GET
//!   verification + POST delivery).
//! - Outbound (arkret → WhatsApp): [`MessageBridge::send_to_app`] uses `ctx.http` (reqwest) to POST
//!   `https://graph.facebook.com/v20.0/{phone_number_id}/messages`.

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
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
struct WhatsAppTextRequest<'a> {
    messaging_product: &'static str,
    recipient_type: &'static str,
    to: &'a str,
    #[serde(rename = "type")]
    message_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<ReplyContext<'a>>,
    text: WhatsAppText<'a>,
}

#[derive(Serialize)]
struct ReplyContext<'a> {
    message_id: &'a str,
}

#[derive(Serialize)]
struct WhatsAppText<'a> {
    preview_url: bool,
    body: &'a str,
}

/// WhatsApp bridge adapter.
pub struct WhatsAppApp {
    /// Sender phone number ID (outbound URL path segment).
    phone_number_id: String,
    /// Cloud API token (Bearer).
    access_token: String,
    /// Webhook verification echo token.
    verify_token: String,
    /// Meta app secret used to verify the `X-Hub-Signature-256` of each POST
    /// delivery (HMAC-SHA256 over the raw request body).
    app_secret: String,
    /// Meta Graph API version segment (e.g. `v20.0`), configurable so an
    /// operator can roll to a newer version without a code release.
    graph_api_version: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(
    WhatsAppApp,
    access_token,
    verify_token,
    app_secret
);

impl WhatsAppApp {
    pub fn new(
        phone_number_id: impl Into<String>,
        access_token: impl Into<String>,
        verify_token: impl Into<String>,
        app_secret: impl Into<String>,
        graph_api_version: impl Into<String>,
    ) -> Self {
        Self {
            phone_number_id: phone_number_id.into(),
            access_token: access_token.into(),
            verify_token: verify_token.into(),
            app_secret: app_secret.into(),
            graph_api_version: graph_api_version.into(),
        }
    }
}

#[async_trait]
impl MessageBridge for WhatsAppApp {
    fn name(&self) -> &str {
        "whatsapp"
    }

    fn supports_replies(&self) -> bool {
        true
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let url = format!(
            "https://graph.facebook.com/{}/{}/messages",
            self.graph_api_version, self.phone_number_id
        );

        let text = msg.rendered_body(SenderRenderStyle::Plain);

        // app_channel is treated as the recipient WhatsApp number (E.164, without +).
        let body = WhatsAppTextRequest {
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: &msg.app_channel,
            message_type: "text",
            context: msg
                .reply_to_id
                .as_deref()
                .map(|message_id| ReplyContext { message_id }),
            text: WhatsAppText {
                preview_url: false,
                body: &text,
            },
        };

        let value = send_json_expect_status(
            ctx.http
                .post(&url)?
                .bearer_auth(&self.access_token)
                .json(&body),
            "WhatsApp send",
        )
        .await?;

        // Return messages[0].id as the app-side message identifier. Return the
        // empty string when absent rather than falling back to the recipient
        // number: a non-message-id value would pollute the message mapping
        // (messaging skips recording an empty id).
        let app_message_id = value
            .get("messages")
            .and_then(|m| m.get(0))
            .and_then(|m| m.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned())
            .unwrap_or_default();

        Ok(AppMessageRef::Single(app_message_id))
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
        let emoji = match change {
            ReactionChange::Add(emoji) => emoji.as_str(),
            ReactionChange::Remove(_) => "",
        };
        let url = format!(
            "https://graph.facebook.com/{}/{}/messages",
            self.graph_api_version, self.phone_number_id
        );
        let result = send_json_expect_status(
            ctx.http.post(url)?.bearer_auth(&self.access_token).json(
                &serde_json::json!({"messaging_product":"whatsapp","to":channel,
                    "type":"reaction","reaction":{"message_id":id,"emoji":emoji}}),
            ),
            "WhatsApp reaction",
        )
        .await?;
        webhook::non_empty_string_at(&result, "/messages/0/id")
            .ok_or_else(|| BridgeError::App("WhatsApp did not acknowledge the reaction".into()))?;
        Ok(())
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        if self.verify_token.trim().is_empty() || self.app_secret.trim().is_empty() {
            return Err(BridgeError::Config(
                "WhatsApp verify_token and app_secret are required".into(),
            ));
        }
        let replay = ctx.replay_window(webhook::SIGNED_EVENT_REPLAY_TTL);
        Ok(Some(
            salvo::Router::with_path("webhooks/whatsapp")
                .hoop(affix_state::inject(WhatsAppWebhookState {
                    app: self,
                    ctx,
                    replay,
                }))
                .get(whatsapp_verify)
                .post(whatsapp_delivery),
        ))
    }
}

#[derive(Clone)]
struct WhatsAppWebhookState {
    app: Arc<WhatsAppApp>,
    ctx: Arc<MessageContext>,
    /// Bounded replay guard keyed on the platform `message.id`; a captured,
    /// validly signed event is accepted at most once inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn whatsapp_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<WhatsAppWebhookState>(depot, res) else {
        return;
    };
    webhook::meta_hub_verify(req, res, &state.app.verify_token);
}

#[handler]
async fn whatsapp_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<WhatsAppWebhookState>(depot, res) else {
        return;
    };
    let Some((_raw, body)) = webhook::meta_signed_json_body(req, res, &state.app.app_secret).await
    else {
        return;
    };

    // Respond 5xx if any message hit a transient failure so Meta redelivers the
    // batch; inbound dedup keeps the replay idempotent.
    let mut retry = false;
    for entry in body
        .get("entry")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for change in entry
            .get("changes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let value = change.get("value").unwrap_or(change);
            for message in value
                .get("messages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !message["timestamp"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(Duration::from_secs)
                    .is_some_and(webhook::signed_event_is_fresh)
                {
                    tracing::warn!("Skipping WhatsApp event outside the signed time window");
                    continue;
                }
                let from = webhook::string_at(message, "/from").unwrap_or_default();
                let Some(message_id) = webhook::non_empty_string_at(message, "/id") else {
                    tracing::warn!("WhatsApp message missing id; skipping");
                    continue;
                };

                if from.is_empty()
                    || value["metadata"]["phone_number_id"] != state.app.phone_number_id
                {
                    continue;
                }
                if message["type"] == "reaction" {
                    let Some(target) =
                        webhook::non_empty_string_at(message, "/reaction/message_id")
                    else {
                        continue;
                    };
                    let emoji = match webhook::str_at(message, "/reaction/emoji") {
                        Some("") => None,
                        Some(raw) => {
                            let Some(emoji) = ReactionEmoji::unicode(raw) else {
                                continue;
                            };
                            Some(emoji)
                        }
                        None => continue,
                    };
                    let outcome = webhook::submit_change_deduped(
                        &state.ctx,
                        "whatsapp",
                        &state.replay,
                        &message_id,
                        InboundAppChange {
                            app_channel: from.clone(),
                            app_user: from,
                            app_message_id: target,
                            source_event_id: Some(message_id.clone()),
                            change: AppMessageChange::SetReaction(emoji),
                        },
                    )
                    .await;
                    if outcome == webhook::SubmitResponseBody::Retry {
                        retry = true;
                    }
                    continue;
                }

                if let Some(text) = webhook::str_at(message, "/text/body") {
                    let outcome = webhook::submit_deduped(
                        state.ctx.clone(),
                        "whatsapp",
                        &state.replay,
                        InboundAppMessage {
                            mentioned_users: Vec::new(),
                            reply_to_id: webhook::non_empty_string_at(message, "/context/id"),
                            app_channel: from.clone(),
                            app_user: from,
                            app_message_id: message_id.clone(),
                            body: text.to_owned(),
                        },
                    )
                    .await;
                    retry |= outcome == webhook::SubmitResponseBody::Retry;
                    continue;
                }

                if let Some(media) = whatsapp_media_ref(message) {
                    retry |= webhook::submit_media_deduped(
                        &state.ctx,
                        "whatsapp",
                        &state.replay,
                        &from,
                        &from,
                        &message_id,
                        forward_whatsapp_media(state, &from, &message_id, media),
                    )
                    .await
                        == webhook::SubmitResponseBody::Retry;
                }
            }
        }
    }
    if retry {
        webhook::submission_retry(res);
    } else {
        webhook::ok_json(res, json!({ "ok": true }));
    }
}

struct WhatsAppMedia {
    id: String,
    mime: Option<String>,
    filename: Option<String>,
    caption: String,
    parent: Option<String>,
}
fn whatsapp_media_ref(message: &Value) -> Option<WhatsAppMedia> {
    let kind = message["type"].as_str()?;
    if !matches!(kind, "image" | "document" | "video" | "audio" | "sticker") {
        return None;
    }
    let media = &message[kind];
    let id = webhook::non_empty_string_at(media, "/id")?;
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(WhatsAppMedia {
        id,
        mime: webhook::non_empty_string_at(media, "/mime_type"),
        filename: webhook::non_empty_string_at(media, "/filename"),
        caption: webhook::string_at(media, "/caption").unwrap_or_default(),
        parent: webhook::non_empty_string_at(message, "/context/id"),
    })
}

async fn forward_whatsapp_media(
    state: &WhatsAppWebhookState,
    from: &str,
    message_id: &str,
    media: WhatsAppMedia,
) -> Result<String> {
    let WhatsAppMedia {
        id: media_id,
        mime,
        filename,
        caption,
        parent,
    } = media;
    let token = &state.app.access_token;
    let inbound = InboundAppMessage {
        mentioned_users: Vec::new(),
        reply_to_id: parent,
        app_channel: from.to_owned(),
        app_user: from.to_owned(),
        app_message_id: message_id.to_owned(),
        body: caption,
    };
    // Platform-specific: resolve the (short-lived) media URL. A lookup failure
    // gets the same inbound-failure audit the shared forwarder applies.
    let meta_url = format!(
        "https://graph.facebook.com/{}/{media_id}",
        state.app.graph_api_version
    );
    let meta = match send_json_expect_status(
        state.ctx.http.get(&meta_url)?.bearer_auth(token),
        "WhatsApp media lookup",
    )
    .await
    {
        Ok(meta) => meta,
        Err(e) => {
            state
                .ctx
                .report_inbound_failure("whatsapp", &inbound, &e)
                .await;
            return Err(e);
        }
    };
    let Some(url) = meta.get("url").and_then(Value::as_str) else {
        let e = BridgeError::App("WhatsApp media response has no url".to_owned());
        state
            .ctx
            .report_inbound_failure("whatsapp", &inbound, &e)
            .await;
        return Err(e);
    };
    let mime_hint = mime.or_else(|| {
        meta.get("mime_type")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });

    state
        .ctx
        .forward_external_media(
            "whatsapp",
            inbound,
            ExternalMediaRequest {
                url,
                authorization: Some(arkret_bridge_messaging::InboundMediaAuthorization::Bearer(
                    token.to_owned(),
                )),
                allowed_hosts: &[
                    "lookaside.fbsbx.com",
                    "lookaside.facebook.com",
                    "graph.facebook.com",
                    "mmg.whatsapp.net",
                ],
                mime_hint,
                filename,
            },
        )
        .await
}

#[test]
fn document_preserves_caption_and_parent() {
    let message = json!({"type":"document","context":{"id":"parent"},"document":{"id":"123","caption":"summary","filename":"brief.pdf","mime_type":"application/pdf"}});
    let media = whatsapp_media_ref(&message).unwrap();
    assert_eq!(media.caption, "summary");
    assert_eq!(media.filename.as_deref(), Some("brief.pdf"));
    assert_eq!(media.parent.as_deref(), Some("parent"));
}
