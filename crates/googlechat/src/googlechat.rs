//! Google Chat adapter (Google Chat REST API, pure reqwest).
//!
//! - Inbound (Google Chat -> arkret): Google Chat pushes message events via `/webhooks/googlechat`.
//! - Outbound (arkret → Google Chat): [`MessageBridge::send_to_app`] uses `ctx.http` to POST `https://chat.googleapis.com/v1/{space}/messages`.

use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageRef, InboundAppMessage, MessageBridge, MessageContext, OutboundAppMessage,
    ReactionChange, SenderRenderStyle, VendorTokenCheck, fetch_vendor_token,
    send_json_expect_status, webhook,
};
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use salvo::affix_state;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Google Chat API base.
const CHAT_API_BASE: &str = "https://chat.googleapis.com/v1";
/// Google OAuth2 token endpoint for the JWT-bearer grant.
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// OAuth2 scope required to post Chat messages as a bot.
const CHAT_BOT_SCOPE: &str = "https://www.googleapis.com/auth/chat.bot";
/// Lifetime (seconds) of the self-signed JWT assertion (Google caps this at 1h).
const ASSERTION_TTL_SECS: u64 = 3600;
const ASSERTION_TTL: Duration = Duration::from_secs(ASSERTION_TTL_SECS);

/// A Google service-account JSON key (the relevant subset) used to mint
/// JWT-bearer assertions for the OAuth2 token endpoint.
#[derive(Clone, Deserialize)]
pub struct ServiceAccountKey {
    pub client_email: String,
    pub private_key: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_token_uri() -> String {
    GOOGLE_TOKEN_URL.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_lookup_binds_app_reactions_to_the_mapped_message() {
        let message = "spaces/team/messages/a.b";
        assert_eq!(
            google_message_url("spaces/team", message).unwrap(),
            format!("{CHAT_API_BASE}/{message}")
        );
        let page = json!({"reactions":[{
            "emoji":{"unicode":"👍"}, "user":{"type":"BOT"}, "name":"spaces/team/messages/a.b/reactions/x"
        }]});
        assert_eq!(
            google_reaction_name(&page, message, "👍").unwrap(),
            Some("spaces/team/messages/a.b/reactions/x")
        );
        assert!(google_message_url("spaces/other", message).is_err());
        assert!(google_reaction_name(&page, "spaces/team/messages/c.d", "👍").is_err());
    }

    #[test]
    fn default_token_uri_is_google_oauth_token_endpoint() {
        assert_eq!(default_token_uri(), "https://oauth2.googleapis.com/token");
    }
}

/// Google Chat bridge adapter.
pub struct GoogleChatApp {
    service_account: Box<ServiceAccountKey>,
    token_cache: TokenCache,
    inbound_jwt: Arc<webhook::JwtVerifier>,
}

#[derive(Serialize)]
struct JwtBearerClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

impl GoogleChatApp {
    pub fn new(
        service_account: Box<ServiceAccountKey>,
        inbound_jwt: Arc<webhook::JwtVerifier>,
        token_cache: TokenCache,
    ) -> Self {
        Self {
            service_account,
            token_cache,
            inbound_jwt,
        }
    }

    /// Mint and cache an OAuth2 access token for the Chat API.
    async fn bearer_token(&self, ctx: &Arc<MessageContext>) -> Result<String> {
        self.token_cache
            .get_or_try_refresh(|| fetch_service_account_token(ctx, self.service_account.as_ref()))
            .await
    }
}

/// Mint a JWT-bearer assertion from the service account key and exchange it at
/// the Google token endpoint for an access token + its TTL.
async fn fetch_service_account_token(
    ctx: &Arc<MessageContext>,
    key: &ServiceAccountKey,
) -> Result<(String, Duration)> {
    let now = arkret_canonical::Timestamp::now().as_second().max(0) as u64;
    let claims = JwtBearerClaims {
        iss: &key.client_email,
        scope: CHAT_BOT_SCOPE,
        aud: &key.token_uri,
        iat: now,
        exp: now + ASSERTION_TTL_SECS,
    };
    let encoding_key = EncodingKey::from_rsa_pem(key.private_key.as_bytes()).map_err(|e| {
        BridgeError::App(format!("Google service account private_key invalid: {e}"))
    })?;
    let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
        .map_err(|e| BridgeError::App(format!("Google JWT assertion signing failed: {e}")))?;

    fetch_vendor_token(
        ctx.http.post(&key.token_uri)?.form(&[
            (
                "grant_type",
                "urn:ietf:parameters:oauth:grant-type:jwt-bearer",
            ),
            ("assertion", &assertion),
        ]),
        "Google token exchange",
        VendorTokenCheck::HttpStatus,
        "/access_token",
        "/expires_in",
        ASSERTION_TTL,
    )
    .await
}

#[async_trait]
impl MessageBridge for GoogleChatApp {
    fn name(&self) -> &str {
        "googlechat"
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let space =
            google_space(&msg.app_channel).map_err(|e| BridgeError::Rejected(e.to_string()))?;
        let url = format!("{CHAT_API_BASE}/{space}/messages");
        let body = msg.rendered_body(SenderRenderStyle::Plain);
        let payload = json!({ "text": body });

        let token = self
            .bearer_token(&ctx)
            .await
            .map_err(BridgeError::before_send)?;
        let value = send_json_expect_status(
            ctx.http.post(&url)?.bearer_auth(token).json(&payload),
            "Google Chat send",
        )
        .await?;

        // The message resource name returned on success looks like spaces/AAA/messages/BBB.CCC.
        let name = webhook::str_at(&value, "/name").unwrap_or_default();
        google_message_url(space, name)?;
        Ok(AppMessageRef {
            app_message_id: name.to_owned(),
        })
    }

    async fn revise_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_message_id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let url = google_message_url(&msg.app_channel, app_message_id)?;
        let token = self.bearer_token(&ctx).await?;
        send_json_expect_status(
            ctx.http
                .patch(url)?
                .query(&[("updateMask", "text")])
                .bearer_auth(token)
                .json(&json!({"text":msg.rendered_body(SenderRenderStyle::Plain)})),
            "Google Chat edit",
        )
        .await?;
        Ok(())
    }

    async fn redact_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
    ) -> Result<()> {
        let url = google_message_url(app_channel, app_message_id)?;
        let token = self.bearer_token(&ctx).await?;
        google_delete(&ctx, &url, &token).await
    }

    async fn react_in_app(
        &self,
        ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let url = format!(
            "{}/reactions",
            google_message_url(app_channel, app_message_id)?
        );
        let token = self.bearer_token(&ctx).await?;
        let (add, emoji) = match change {
            ReactionChange::Add(e) => (true, e.as_str()),
            ReactionChange::Remove(e) => (false, e.as_str()),
        };
        // A reaction is its own resource. Only select the calling app's exact emoji.
        let filter = format!(r#"emoji.unicode = "{emoji}" AND user.name = "users/app""#);
        let page = send_json_expect_status(
            ctx.http
                .get(&url)?
                .bearer_auth(&token)
                .query(&[("filter", filter)]),
            "Google Chat list own reactions",
        )
        .await?;
        let existing = google_reaction_name(&page, app_message_id, emoji)?;
        match (add, existing) {
            (true, None) => {
                send_json_expect_status(
                    ctx.http
                        .post(url)?
                        .bearer_auth(token)
                        .json(&json!({"emoji":{"unicode":emoji}})),
                    "Google Chat add reaction",
                )
                .await?;
                Ok(())
            }
            (false, Some(name)) => {
                google_delete(&ctx, &format!("{CHAT_API_BASE}/{name}"), &token).await
            }
            _ => Ok(()),
        }
    }

    fn webhook_router(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        let replay = ctx.replay_window(GOOGLECHAT_REPLAY_TTL);
        Ok(Some(
            salvo::Router::with_path("webhooks/googlechat")
                .hoop(affix_state::inject(GoogleChatWebhookState {
                    ctx,
                    app: self,
                    replay,
                }))
                .post(googlechat_delivery),
        ))
    }
}

fn resource_segment(id: &str) -> bool {
    !matches!(id, "" | "." | "..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn google_space(channel: &str) -> Result<&str> {
    channel
        .strip_prefix("spaces/")
        .is_some_and(resource_segment)
        .then_some(channel)
        .ok_or_else(|| BridgeError::App("invalid Google Chat space resource name".into()))
}

fn google_message_url(channel: &str, name: &str) -> Result<String> {
    let space = google_space(channel)?;
    if !name
        .strip_prefix(&format!("{space}/messages/"))
        .is_some_and(resource_segment)
    {
        return Err(BridgeError::App(
            "Google Chat message does not belong to the mapped space".into(),
        ));
    }
    Ok(format!("{CHAT_API_BASE}/{name}"))
}

fn google_reaction_name<'a>(
    page: &'a Value,
    message: &str,
    emoji: &str,
) -> Result<Option<&'a str>> {
    let invalid = || BridgeError::App("ambiguous Google Chat app reaction".into());
    if !page.is_object() || webhook::non_empty_string_at(page, "/nextPageToken").is_some() {
        return Err(invalid());
    }
    let Some(items) = page.get("reactions") else {
        return Ok(None);
    };
    let items = items.as_array().ok_or_else(invalid)?;
    match items.as_slice() {
        [] => Ok(None),
        [item]
            if webhook::str_at(item, "/emoji/unicode") == Some(emoji)
                && webhook::str_at(item, "/user/type") == Some("BOT") =>
        {
            let name = webhook::str_at(item, "/name").ok_or_else(invalid)?;
            if !name
                .strip_prefix(&format!("{message}/reactions/"))
                .is_some_and(resource_segment)
            {
                return Err(invalid());
            }
            Ok(Some(name))
        }
        _ => Err(invalid()),
    }
}

async fn google_delete(ctx: &MessageContext, url: &str, token: &str) -> Result<()> {
    let response = ctx
        .http
        .delete(url)?
        .bearer_auth(token)
        .send()
        .await
        .map_err(|error| {
            BridgeError::Runtime(format!(
                "Google Chat delete failed: {}",
                error.without_url()
            ))
        })?;
    if response.status().is_success() || response.status().as_u16() == 404 {
        return Ok(());
    }
    Err(arkret_bridge_messaging::vendor_http_error(
        response.status().as_u16(),
        format!("Google Chat delete failed: {}", response.status()),
    ))
}

/// Replay/dedupe TTL keyed on the Chat `message.name` (contract G-4, extended
/// to every verification scheme without a per-body nonce): the Bearer JWT does
/// not bind the request body, so a captured request could otherwise be
/// replayed verbatim for the whole token lifetime (~1h). The TTL covers that
/// lifetime with margin.
const GOOGLECHAT_REPLAY_TTL: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone)]
struct GoogleChatWebhookState {
    ctx: Arc<MessageContext>,
    app: Arc<GoogleChatApp>,
    /// Durable replay guard keyed on the message resource name; a captured,
    /// validly authenticated delivery is accepted at most once inside the
    /// window.
    replay: Arc<webhook::ReplayWindow>,
}

#[handler]
async fn googlechat_delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<GoogleChatWebhookState>(depot, res) else {
        return;
    };
    let authorization = req.header::<String>("authorization");
    let Ok(claims) = state
        .app
        .inbound_jwt
        .verify_authorization(authorization.as_deref())
        .await
    else {
        webhook::unauthorized(res, "Google Chat JWT rejected");
        return;
    };
    if claims["iss"] != "chat@system.gserviceaccount.com"
        && (claims["email_verified"] != true
            || claims["email"] != "chat@system.gserviceaccount.com")
    {
        webhook::unauthorized(res, "Invalid Google Chat service account");
        return;
    }
    let Some(body) = webhook::json_body(req, res).await else {
        return;
    };
    if body.get("type").and_then(Value::as_str) != Some("MESSAGE") {
        webhook::ok_json(res, json!({ "ok": true }));
        return;
    }
    let (Some(channel), Some(message_id), Some(user)) = (
        webhook::non_empty_string_at(&body, "/space/name"),
        webhook::non_empty_string_at(&body, "/message/name"),
        webhook::non_empty_string_at(&body, "/user/name"),
    ) else {
        webhook::bad_request(res, "Google Chat identity missing");
        return;
    };
    let Ok(url) = google_message_url(&channel, &message_id) else {
        webhook::bad_request(res, "Invalid Google Chat message location");
        return;
    };
    // The webhook is only a lookup hint. Never publish unverified content.
    let lookup: Result<Value> = async {
        let token = state.app.bearer_token(&state.ctx).await?;
        send_json_expect_status(
            state.ctx.http.get(url)?.bearer_auth(token),
            "Google Chat message lookup",
        )
        .await
    }
    .await;
    let message = match lookup {
        Ok(value) => value,
        Err(error) if error.is_retriable() => {
            webhook::submission_retry(res);
            return;
        }
        Err(_) => {
            webhook::unauthorized(res, "Google Chat message unavailable");
            return;
        }
    };
    if message["name"] != message_id
        || message["space"]["name"] != channel
        || message["sender"]["name"] != user
        || message["sender"]["type"] != "HUMAN"
        || !message["deleteTime"].is_null()
        || message["text"] != body["message"]["text"]
        || body
            .pointer("/message/sender/name")
            .is_some_and(|v| v != &message["sender"]["name"])
        || body
            .pointer("/message/space/name")
            .is_some_and(|v| v != &message["space"]["name"])
    {
        webhook::unauthorized(res, "Google Chat message mismatch");
        return;
    }
    let message = &message;
    let Some(text) = webhook::str_at(message, "/text") else {
        if let Some((channel, user, message_id, media_kind)) =
            googlechat_unsupported_media(&body, message)
        {
            if webhook::unsupported_media_deduped(
                &state.ctx,
                &state.replay,
                "googlechat",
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
        }
        webhook::ok_json(res, json!({ "ok": true }));
        return;
    };
    // Replay/dedupe on the stable message resource name (contract G-4): the
    // JWT does not bind the body, so a captured request replays verbatim
    // inside the token lifetime without this guard.
    let outcome = webhook::submit_deduped(
        state.ctx.clone(),
        "googlechat",
        &state.replay,
        InboundAppMessage {
            app_channel: channel,
            app_user: user,
            app_message_id: message_id,
            body: text.to_owned(),
        },
    )
    .await;
    webhook::respond_submit(res, outcome);
}

fn googlechat_unsupported_media(
    body: &Value,
    message: &Value,
) -> Option<(String, String, String, &'static str)> {
    let has_attachments = message
        .get("attachment")
        .and_then(Value::as_array)
        .is_some_and(|attachments| !attachments.is_empty());
    if !has_attachments {
        return None;
    }
    Some((
        webhook::first_string_at(message, &["/space/name", "/thread/name"])
            .or_else(|| webhook::string_at(body, "/space/name"))
            .unwrap_or_default(),
        webhook::first_string_at(body, &["/user/name", "/sender/name"]).unwrap_or_default(),
        webhook::non_empty_string_at(message, "/name")?,
        "attachment",
    ))
}

#[cfg(test)]
mod media_tests {
    use super::*;

    #[test]
    fn googlechat_unsupported_media_extracts_attachment_message() {
        let body = json!({
            "type": "MESSAGE",
            "user": {"name": "users/123"},
            "message": {
                "name": "spaces/AAA/messages/BBB",
                "space": {"name": "spaces/AAA"},
                "attachment": [{"name": "attachments/1"}]
            }
        });
        let message = body.get("message").unwrap();
        let media = googlechat_unsupported_media(&body, message).expect("unsupported media");
        assert_eq!(media.0, "spaces/AAA");
        assert_eq!(media.1, "users/123");
        assert_eq!(media.2, "spaces/AAA/messages/BBB");
        assert_eq!(media.3, "attachment");
    }
}
