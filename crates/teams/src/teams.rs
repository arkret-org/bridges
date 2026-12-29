//! Microsoft Teams adapter (Bot Framework).
//!
//! - Outbound (arkret → Teams): message creation, edits, reactions and deletion use the Bot
//!   Framework Connector activity endpoints after fetching an AAD client-credentials access token.
//! - Inbound (Teams → arkret): the Bot Framework POSTs an Activity to the bot's `/api/messages` via
//!   an HTTPS webhook.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, InboundAppChange, InboundAppMessage, MessageBridge,
    MessageContext, OutboundAppMessage, ReactionChange, ReactionEmoji, SenderRenderStyle,
    VendorTokenCheck, fetch_vendor_token, send_json_expect_status, webhook,
};
use async_trait::async_trait;
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

/// Microsoft Teams bridge adapter.
pub struct TeamsApp {
    /// Bot Framework / AAD application (client) ID.
    pub(crate) app_id: String,
    /// Application secret (client secret).
    pub(crate) app_password: String,
    /// Bot Framework serviceUrl base address (used to assemble the outbound activities endpoint).
    pub(crate) service_url: String,
    inbound_jwt: Arc<webhook::JwtVerifier>,
    token_cache: TokenCache,
    pub(crate) graph: crate::evidence::GraphConfig,
    pub(crate) graph_cache: TokenCache,
    pub(crate) graph_base: String,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(TeamsApp, app_password);

impl TeamsApp {
    pub fn new(
        app_id: impl Into<String>,
        app_password: impl Into<String>,
        service_url: impl Into<String>,
        inbound_jwt: Arc<webhook::JwtVerifier>,
        token_cache: TokenCache,
        graph: crate::evidence::GraphConfig,
        graph_cache: TokenCache,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            app_password: app_password.into(),
            service_url: service_url.into(),
            inbound_jwt,
            token_cache,
            graph,
            graph_cache,
            graph_base: "https://graph.microsoft.com/v1.0".into(),
        }
    }

    /// Returns a Bot Framework access token, served from the cache until it
    /// nears the AAD-reported expiry, then re-fetched via client_credentials.
    pub(crate) async fn access_token(&self, ctx: &MessageContext) -> Result<String> {
        fetch_vendor_token(
            &self.token_cache,
            "Teams token",
            VendorTokenCheck::HttpStatus,
            "/access_token",
            "/expires_in",
            || {
                // The Bot Framework botframework.com multi-tenant login endpoint.
                const TOKEN_URL: &str =
                    "https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token";
                let parameters = [
                    ("grant_type", "client_credentials"),
                    ("client_id", self.app_id.as_str()),
                    ("client_secret", self.app_password.as_str()),
                    ("scope", "https://api.botframework.com/.default"),
                ];
                Ok(ctx.http.post(TOKEN_URL)?.form(&parameters))
            },
        )
        .await
    }
}

#[async_trait]
impl MessageBridge for TeamsApp {
    fn name(&self) -> &str {
        "teams"
    }

    fn supports_replies(&self) -> bool {
        true
    }
    fn replies_use_thread_root(&self) -> bool {
        true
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

        // app_channel is treated as the Bot Framework conversationId.
        // activities endpoint: {serviceUrl}/v3/conversations/{conversationId}/activities
        let root = self.root_message(&msg.app_channel)?;
        if let (Some(configured), Some(mapped)) = (root, msg.reply_to_id.as_deref())
            && configured != mapped
        {
            return Err(BridgeError::Rejected(
                "Teams reply is outside the configured thread".into(),
            ));
        }
        let parent = root.or(msg.reply_to_id.as_deref());
        let url = teams_activity_url(&self.service_url, &msg.app_channel, parent)?;

        let body = msg.rendered_body(SenderRenderStyle::MarkdownBold);
        let mut activity = json!({
            "type": "message",
            "text": body,
        });

        if let Some(parent) = parent {
            activity["replyToId"] = json!(parent);
        }
        let out = send_json_expect_status(
            ctx.http.post(url)?.bearer_auth(&token).json(&activity),
            "Teams send",
        )
        .await?;

        // Bot Framework returns { "id": "<activityId>" }.
        let id = webhook::non_empty_string_at(&out, "/id")
            .ok_or_else(|| BridgeError::App("Teams send returned no activity id".into()))?;
        Ok(AppMessageRef::Single(id))
    }

    async fn revise_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_message_id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let url = teams_activity_url(&self.service_url, &msg.app_channel, Some(app_message_id))?;
        let token = self.access_token(&ctx).await?;
        send_json_expect_status(
            ctx.http.put(url)?.bearer_auth(token).json(&json!({
                "type":"message", "id":app_message_id,
                "text":msg.rendered_body(SenderRenderStyle::MarkdownBold),
            })),
            "Teams edit",
        )
        .await?;
        Ok(())
    }

    async fn react_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let (add, emoji) = match change {
            ReactionChange::Add(e) => (true, e),
            ReactionChange::Remove(e) => (false, e),
        };
        let (kind, _) = TEAMS_REACTIONS
            .iter()
            .find(|(_, symbol)| *symbol == emoji.as_str())
            .ok_or_else(|| BridgeError::App("unsupported Teams reaction".into()))?;
        let mut url = teams_activity_url(&self.service_url, app_channel, Some(app_message_id))?;
        url.path_segments_mut()
            .map_err(|_| BridgeError::App("invalid Teams activity URL".into()))?
            .extend(["reactions", *kind]);
        let token = self.access_token(&ctx).await?;
        let request = if add {
            ctx.http.put(url)?
        } else {
            ctx.http.delete(url)?
        };
        let response = request.bearer_auth(token).send().await.map_err(|error| {
            let detail = format!("Teams reaction failed: {}", error.without_url());
            BridgeError::Runtime(detail)
        })?;
        if response.status().is_success() || (!add && response.status().as_u16() == 404) {
            return Ok(());
        }
        Err(arkret_bridge_messaging::vendor_response_error(
            &response,
            format!("Teams reaction failed: {}", response.status()),
        ))
    }

    async fn redact_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
    ) -> Result<()> {
        if app_channel.is_empty() || app_message_id.is_empty() {
            return Err(BridgeError::App(
                "Teams deletion requires conversation and activity ids".to_owned(),
            ));
        }
        let token = self.access_token(&ctx).await?;
        let url = teams_activity_url(&self.service_url, app_channel, Some(app_message_id))?;
        let response = ctx
            .http
            .delete(url)?
            .bearer_auth(token)
            .send()
            .await
            .map_err(|error| {
                BridgeError::Runtime(format!(
                    "Teams delete request failed: {}",
                    error.without_url()
                ))
            })?;
        let status = response.status();
        if matches!(status.as_u16(), 404 | 410) {
            // Deletion is replay-safe: a prior successful attempt may have
            // removed the activity before its Arkret delivery was acknowledged.
            return Ok(());
        }
        if !status.is_success() {
            return Err(arkret_bridge_messaging::vendor_response_error(
                &response,
                format!("Teams delete failed: {status}"),
            ));
        }
        Ok(())
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        let replay = ctx.replay_window(TEAMS_REPLAY_TTL);
        let state = TeamsWebhookState {
            ctx,
            app: self,
            replay,
        };
        Ok(Some(
            salvo::Router::with_path("api/messages")
                .hoop(affix_state::inject(state))
                .post(teams_delivery),
        ))
    }
}

/// Replay/dedupe TTL keyed on the Bot Framework activity `id` (contract G-4,
/// extended to every verification scheme without a per-body nonce): the Bearer
/// JWT does not bind the request body, so a captured request could otherwise
/// be replayed verbatim for the whole token lifetime (~1h). The TTL covers
/// that lifetime with margin.
const TEAMS_REPLAY_TTL: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone)]
struct TeamsWebhookState {
    ctx: Arc<MessageContext>,
    app: Arc<TeamsApp>,
    /// Durable replay guard keyed on the activity id; a captured, validly
    /// authenticated delivery is accepted at most once inside the window.
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn teams_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<TeamsWebhookState>(depot, res) else {
        return;
    };
    let authorization = req.header::<String>("authorization");
    let claims = match state
        .app
        .inbound_jwt
        .verify_for_channel(authorization.as_deref(), Some("msteams"))
        .await
    {
        Ok(claims) => claims,
        Err(error) => {
            if error == "JWT channel not endorsed" {
                res.status_code(StatusCode::FORBIDDEN);
                return;
            }
            webhook::unauthorized(res, "Teams JWT rejected");
            return;
        }
    };
    let Some(body) = webhook::json_body(req, res).await else {
        return;
    };
    // Bot Framework auth: the token's `serviceUrl` claim MUST be present and
    // MUST match the activity's serviceUrl. Bot Framework normally issues
    // service tokens with this claim; a token without it cannot be bound to
    // the activity, so it is rejected (fail closed) — accepting it would let a
    // stolen-but-valid token be replayed against a forged activity routed to a
    // different service URL.
    let Some(token_service_url) = claims.get("serviceUrl").and_then(Value::as_str) else {
        webhook::unauthorized(res, "Teams JWT is missing the serviceUrl claim");
        return;
    };
    let activity_service_url = body.get("serviceUrl").and_then(Value::as_str);
    if activity_service_url != Some(token_service_url) {
        webhook::unauthorized(
            res,
            "Teams activity serviceUrl does not match the JWT claim",
        );
        return;
    }
    if !matches!(
        body["type"].as_str(),
        Some("message" | "messageUpdate" | "messageReaction")
    ) {
        // A tombstone cannot establish who deleted a message.
        webhook::ok_json(res, json!({"ok":true}));
        return;
    }
    let Some(channel) = webhook::non_empty_string_at(&body, "/conversation/id") else {
        return webhook::bad_request(res, "Teams conversation missing");
    };
    match state.ctx.has_portal(&channel).await {
        Ok(true) => {}
        Ok(false) => return webhook::ok_json(res, json!({"ok":true})),
        Err(_) => return webhook::submission_retry(res),
    }
    // Only a creation has a stable id before Graph supplies the mutation version.
    let identity = if body["type"] == "message" {
        json!(["message", channel, body["id"], body["from"]["id"]])
    } else {
        json!(["change", body])
    };
    webhook::verified_delivery(&state.ctx, &state.replay, identity, res, async move |res| {
        let body = match state.app.verified_activity(&state.ctx, body).await {
            Ok(body) => body,
            Err(error) if error.is_retriable() => {
                webhook::submission_retry(res);
                return;
            }
            Err(_) => {
                webhook::unauthorized(res, "Teams activity could not be corroborated");
                return;
            }
        };
        match teams_inbound_changes(&body) {
            Err(message) => {
                webhook::bad_request(res, message);
                return;
            }
            Ok(Some(changes)) => {
                for (delivery, change) in changes {
                    let result = webhook::submit_change_deduped(
                        &state.ctx,
                        "teams",
                        &state.replay,
                        &delivery,
                        change,
                    )
                    .await;
                    if result == webhook::SubmitResponseBody::Retry {
                        webhook::submission_retry(res);
                        return;
                    }
                }
                webhook::ok_json(res, json!({"ok":true}));
                return;
            }
            Ok(None) => {}
        }
        let inbound = match teams_inbound_activity(&body) {
            Ok(Some(inbound)) => inbound,
            Ok(None) => {
                if let Some((channel, user, message_id, media_kind)) =
                    teams_unsupported_media(&body)
                    && webhook::unsupported_media_deduped(
                        &state.ctx,
                        &state.replay,
                        "teams",
                        channel,
                        user,
                        message_id,
                        media_kind,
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
            Err(message) => {
                webhook::bad_request(res, message);
                return;
            }
        };
        // Replay/dedupe on the stable activity id (contract G-4): the JWT does not
        // bind the body, so a captured request replays verbatim inside the token
        // lifetime without this guard.
        let outcome =
            webhook::submit_deduped(state.ctx.clone(), "teams", &state.replay, inbound).await;
        webhook::respond_submit(res, outcome);
    })
    .await;
}

fn teams_activity_url(
    service_url: &str,
    conversation_id: &str,
    activity_id: Option<&str>,
) -> Result<url::Url> {
    if matches!(conversation_id, "" | "." | "..") || matches!(activity_id, Some("" | "." | "..")) {
        return Err(BridgeError::App("invalid Teams activity resource".into()));
    }
    let mut url = url::Url::parse(service_url)
        .map_err(|error| BridgeError::App(format!("invalid Teams service URL: {error}")))?;
    let mut segments = url.path_segments_mut().map_err(|_| {
        BridgeError::App("Teams service URL cannot be used as an API base".to_owned())
    })?;
    segments
        .pop_if_empty()
        .extend(["v3", "conversations", conversation_id, "activities"]);
    if let Some(activity_id) = activity_id {
        segments.push(activity_id);
    }
    drop(segments);
    Ok(url)
}

// Connector reaction identifiers are vendor codes, not Unicode shortcodes.
pub(crate) const TEAMS_REACTIONS: &[(&str, &str)] = &[
    ("like", "👍"),
    ("heart", "❤️"),
    ("laugh", "😆"),
    ("sad", "🙁"),
    ("angry", "😠"),
    ("surprised", "😮"),
    ("smile", "🙂"),
    ("cry", "😢"),
    ("clap", "👏"),
    ("no", "👎"),
    ("1f44b_wavinghand", "👋"),
    ("brokenheart", "💔"),
];

type TeamsChanges = Vec<(String, InboundAppChange)>;

fn teams_inbound_changes(body: &Value) -> std::result::Result<Option<TeamsChanges>, &'static str> {
    let kind = webhook::str_at(body, "/type").unwrap_or_default();
    match kind {
        "messageUpdate"
            if webhook::str_at(body, "/channelData/eventType") == Some("editMessage") => {}
        "messageReaction" => {}
        _ => return Ok(None),
    }
    let channel = webhook::non_empty_string_at(body, "/conversation/id")
        .ok_or("Teams conversation id missing")?;
    let actor =
        webhook::non_empty_string_at(body, "/from/id").ok_or("Teams activity actor missing")?;
    let mut changes = Vec::new();
    if kind == "messageReaction" {
        let target = webhook::non_empty_string_at(body, "/replyToId")
            .ok_or("Teams reaction target missing")?;
        for (field, add) in [("reactionsRemoved", false), ("reactionsAdded", true)] {
            let Some(data) = body.get(field) else {
                continue;
            };
            for item in data.as_array().ok_or("invalid Teams reaction list")? {
                let code = webhook::str_at(item, "/type").ok_or("Teams reaction type missing")?;
                let Some(emoji) = TEAMS_REACTIONS
                    .iter()
                    .find(|(name, _)| *name == code)
                    .and_then(|(_, symbol)| ReactionEmoji::unicode(symbol))
                else {
                    tracing::debug!("unsupported Teams reaction type");
                    continue;
                };
                let reaction = if add {
                    ReactionChange::Add(emoji)
                } else {
                    ReactionChange::Remove(emoji)
                };
                changes.push((
                    format!(
                        "{}:{}:{}",
                        field,
                        code,
                        webhook::non_empty_string_at(item, "/graphVersion")
                            .ok_or("Teams verified reaction version missing")?
                    ),
                    InboundAppChange {
                        app_channel: channel.clone(),
                        app_user: actor.clone(),
                        app_message_id: target.clone(),
                        source_event_id: None,
                        change: AppMessageChange::Reaction(reaction),
                    },
                ));
            }
        }
    } else {
        let id = webhook::non_empty_string_at(body, "/id").ok_or("Teams activity id missing")?;
        // Edits carry the original message id and the verified Graph edit time.
        let timestamp = webhook::non_empty_string_at(body, "/timestamp")
            .ok_or("Teams change timestamp missing")?;
        let change = AppMessageChange::Revise {
            body: webhook::non_empty_string_at(body, "/text").ok_or("Teams edit text missing")?,
            mentioned_users: Vec::new(),
        };
        changes.push((
            format!("revision/{timestamp}"),
            InboundAppChange {
                app_channel: channel,
                app_user: actor,
                app_message_id: id,
                source_event_id: None,
                change,
            },
        ));
    }
    Ok(Some(changes))
}

fn teams_inbound_activity(
    body: &Value,
) -> std::result::Result<Option<InboundAppMessage>, &'static str> {
    if body.get("type").and_then(Value::as_str) != Some("message") {
        return Ok(None);
    }
    let text = webhook::str_at(body, "/text").unwrap_or_default();
    if text.is_empty() {
        return Ok(None);
    }
    let Some(message_id) = webhook::non_empty_string_at(body, "/id") else {
        return Err("Teams activity id missing");
    };
    Ok(Some(InboundAppMessage {
        mentioned_users: Vec::new(),
        reply_to_id: webhook::non_empty_string_at(body, "/replyToId"),
        app_channel: webhook::string_at(body, "/conversation/id").unwrap_or_default(),
        app_user: webhook::string_at(body, "/from/id").unwrap_or_default(),
        app_message_id: message_id,
        body: text.to_owned(),
    }))
}

fn teams_unsupported_media(body: &Value) -> Option<(String, String, String, &'static str)> {
    if body.get("type").and_then(Value::as_str) != Some("message") {
        return None;
    }
    let has_attachments = body
        .get("attachments")
        .and_then(Value::as_array)
        .is_some_and(|attachments| !attachments.is_empty());
    if !has_attachments
        || !webhook::str_at(body, "/text")
            .unwrap_or_default()
            .is_empty()
    {
        return None;
    }
    let message_id = webhook::non_empty_string_at(body, "/id")?;
    Some((
        webhook::string_at(body, "/conversation/id").unwrap_or_default(),
        webhook::string_at(body, "/from/id").unwrap_or_default(),
        message_id,
        "attachments",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teams_inbound_activity_extracts_message() {
        let body = json!({
            "type": "message",
            "id": "activity-id",
            "replyToId": "parent-id",
            "conversation": {"id": "conversation-id"},
            "from": {"id": "user-id"},
            "text": "hello"
        });
        let inbound = teams_inbound_activity(&body).unwrap().expect("message");
        assert_eq!(inbound.app_channel, "conversation-id");
        assert_eq!(inbound.app_user, "user-id");
        assert_eq!(inbound.reply_to_id.as_deref(), Some("parent-id"));
        assert_eq!(inbound.app_message_id, "activity-id");
        assert_eq!(inbound.body, "hello");
    }

    #[test]
    fn teams_changes_use_the_activity_target_and_per_action_identity() {
        let mut body = json!({
            "type":"messageUpdate", "id":"activity-id", "replyToId":"parent",
            "timestamp":"2026-01-01T00:00:01Z","channelData":{"eventType":"editMessage"},
            "conversation":{"id":"channel"},"from":{"id":"actor"},"text":"edited"
        });
        let edit = teams_inbound_changes(&body).unwrap().unwrap().remove(0).1;
        assert_eq!(edit.app_message_id, "activity-id");
        assert_eq!(
            edit.change,
            AppMessageChange::Revise {
                body: "edited".into(),
                mentioned_users: Vec::new()
            }
        );
        body["type"] = "messageReaction".into();
        body["reactionsRemoved"] = json!([{"type":"like","graphVersion":"2026-01-01T00:00:01Z"}]);
        body["reactionsAdded"] = json!([{"type":"heart","graphVersion":"2026-01-01T00:00:02Z"}]);
        let changes = teams_inbound_changes(&body).unwrap().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].1.app_message_id, "parent");
        assert_eq!(
            changes[0].1.change,
            AppMessageChange::Reaction(ReactionChange::Remove(
                ReactionEmoji::unicode("👍").unwrap()
            ))
        );
        assert_eq!(
            changes[1].1.change,
            AppMessageChange::Reaction(ReactionChange::Add(ReactionEmoji::unicode("❤️").unwrap()))
        );
    }

    #[test]
    fn teams_activity_url_targets_connector_delete_endpoint() {
        assert_eq!(
            teams_activity_url(
                "https://smba.trafficmanager.net/amer/",
                "conversation-id",
                Some("activity-id")
            )
            .unwrap()
            .as_str(),
            "https://smba.trafficmanager.net/amer/v3/conversations/conversation-id/activities/activity-id"
        );
    }

    #[test]
    fn teams_activity_url_encodes_path_segments() {
        assert_eq!(
            teams_activity_url(
                "https://smba.trafficmanager.net/amer",
                "conversation/with space",
                Some("activity/with space")
            )
            .unwrap()
            .as_str(),
            "https://smba.trafficmanager.net/amer/v3/conversations/conversation%2Fwith%20space/activities/activity%2Fwith%20space"
        );
    }

    #[test]
    fn teams_unsupported_media_extracts_attachment_message() {
        let body = json!({
            "type": "message",
            "id": "activity-id",
            "conversation": {"id": "conversation-id"},
            "from": {"id": "user-id"},
            "attachments": [{"contentType": "image/png"}]
        });
        let media = teams_unsupported_media(&body).expect("unsupported media");
        assert_eq!(media.0, "conversation-id");
        assert_eq!(media.1, "user-id");
        assert_eq!(media.2, "activity-id");
        assert_eq!(media.3, "attachments");
    }

    #[test]
    fn teams_inbound_activity_skips_non_message_and_requires_id() {
        assert!(
            teams_inbound_activity(&json!({
                "type": "conversationUpdate",
                "id": "activity-id"
            }))
            .unwrap()
            .is_none()
        );
        assert!(
            teams_inbound_activity(&json!({
                "type": "message",
                "text": ""
            }))
            .unwrap()
            .is_none()
        );
        assert!(
            teams_inbound_activity(&json!({
                "type": "message",
                "text": "no id"
            }))
            .is_err()
        );
    }
}
