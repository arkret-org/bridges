//! Discord adapter (serenity).
//!
//! - Inbound (Discord → arkret): once the gateway `EventHandler::message` receives a message, it
//!   calls [`MessageContext::submit_app_message`].
//! - Outbound (arkret → Discord): [`MessageBridge::send_to_app`] uses the serenity HTTP client to
//!   send a message to the channel.

use std::sync::Arc;

use arkret_bridge_messaging::runtime::{BridgeError, CancellationToken, Result};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, ExternalMediaRequest, InboundAppChange, InboundAppMessage,
    MessageBridge, MessageBridgeCapabilities, MessageContext, OutboundAppMessage, ReactionChange,
    SenderRenderStyle,
};
use async_trait::async_trait;
use serenity::all::{
    ChannelId, CreateAttachment, CreateMessage, EditMessage, GatewayIntents, Http, Message,
    MessageId, MessageUpdateEvent,
};
use serenity::client::{Context as SerenityContext, EventHandler};

/// Discord bridge adapter.
pub struct DiscordApp {
    token: String,
    http: Arc<Http>,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(DiscordApp, token);

impl DiscordApp {
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        let http = Arc::new(Self::client(&token)?);
        Ok(Self { token, http })
    }

    fn client(token: &str) -> Result<Http> {
        let client =
            arkret_bridge_messaging::transport::bot_client(std::time::Duration::from_secs(30))?;
        Ok(serenity::http::HttpBuilder::new(token)
            .client(client)
            .build())
    }
}

// Serenity spawns gateway, queue and event tasks without returning their
// JoinHandles. A private executor also fences late startup and reconnects
// when the shard manager has no registered runner to stop yet.
async fn gateway_runtime<F>(stop: CancellationToken, run: F) -> Result<()>
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let _cancel_on_drop = stop.drop_guard();
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| BridgeError::Runtime("Discord executor unavailable".into()))?;
        let outcome = runtime.block_on(run);
        runtime.shutdown_timeout(std::time::Duration::from_secs(2));
        outcome
    })
    .await
    .map_err(|_| BridgeError::Runtime("Discord executor stopped unexpectedly".into()))?
}

#[cfg(test)]
#[tokio::test]
async fn gateway_shutdown_drops_detached_tasks_before_returning() {
    for fail in [false, true] {
        let stop = CancellationToken::new();
        let signal = stop.clone();
        let (done, mut wait) = tokio::sync::oneshot::channel::<()>();
        let result = gateway_runtime(stop, async move {
            tokio::spawn(async move {
                let _held = done;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            if fail {
                return Err(BridgeError::App("start failure".into()));
            }
            signal.cancel();
            signal.cancelled().await;
            Ok(())
        })
        .await;
        assert_eq!(result.is_err(), fail);
        assert!(matches!(
            wait.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
    }
}

#[async_trait]
impl MessageBridge for DiscordApp {
    const QUOTA: arkret_bridge_messaging::VendorQuota =
        arkret_bridge_messaging::VendorQuota::ChannelMethod;
    fn supports_ghost_mentions(&self) -> bool {
        true
    }
    fn supports_replies(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "discord"
    }

    fn capabilities(&self) -> MessageBridgeCapabilities {
        MessageBridgeCapabilities {
            max_native_attachments: 10,
        }
    }

    async fn run(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<()> {
        self.run_until_shutdown(ctx, CancellationToken::new()).await
    }

    async fn run_until_shutdown(
        self: Arc<Self>,
        ctx: Arc<MessageContext>,
        stop: CancellationToken,
    ) -> Result<()> {
        let stop = stop.child_token();
        gateway_runtime(stop.clone(), async move {
            let intents = GatewayIntents::GUILD_MESSAGES
                | GatewayIntents::DIRECT_MESSAGES
                | GatewayIntents::MESSAGE_CONTENT;
            let build =
                serenity::client::ClientBuilder::new_with_http(Self::client(&self.token)?, intents)
                    .event_handler(Handler { ctx });
            let mut client = tokio::select! {
                _ = stop.cancelled() => return Ok(()),
                result = async { build.await } => {
                    result.map_err(|e| discord_error("Serenity client setup", e))?
                }
            };
            let manager = client.shard_manager.clone();
            let result = tokio::select! {
                _ = stop.cancelled() => Ok(()),
                result = client.start() => result.map_err(|e| discord_error("serenity client", e)),
            };
            if tokio::time::timeout(std::time::Duration::from_secs(8), manager.shutdown_all())
                .await
                .is_err()
            {
                tracing::warn!("Discord shard shutdown timed out");
            }
            result
        })
        .await
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let channel = parse_discord_channel_id(&msg.app_channel)
            .map_err(|e| BridgeError::Rejected(e.to_string()))?;
        let mut body = msg.rendered_body(SenderRenderStyle::MarkdownBold);
        let mut users = Vec::new();
        for raw in &msg.mentioned_users {
            if let Ok(id) = raw.parse::<u64>()
                && id > 0
                && id.to_string() == *raw
            {
                users.push(serenity::all::UserId::new(id));
                body.push_str(&format!(" <@{id}>"));
            }
        }
        let allowed = serenity::all::CreateAllowedMentions::new()
            .users(users)
            .replied_user(false);

        let mut message = CreateMessage::new()
            .content(body)
            .allowed_mentions(allowed)
            .nonce(serenity::all::Nonce::String(msg.retry_nonce(&ctx)))
            .enforce_nonce(true);
        if let Some(parent) = msg.reply_to_id.as_deref() {
            let id = parse_discord_message_id(parent)
                .map_err(|err| BridgeError::Rejected(err.to_string()))?;
            message = message.reference_message((channel, id));
        }

        // Serenity owns every part until send. Count duplicate slots against
        // the same expanded budget before materializing any of the files.
        let mut remaining = arkret_bridge_messaging::MAX_EXTERNAL_MEDIA_BYTES;
        for attachment in &msg.attachments {
            if let Some(media) = &attachment.plaintext {
                remaining = remaining.checked_sub(media.len()).ok_or_else(|| {
                    BridgeError::Rejected(
                        "Discord multipart body exceeds the local media budget".into(),
                    )
                })?;
            }
        }
        // Retain the staged files and their shared permit through the HTTP response.
        for att in &msg.attachments {
            let bytes = att.plaintext.as_ref().ok_or_else(|| {
                BridgeError::App("native attachment plaintext is unavailable".into())
            })?;
            let filename = att.filename.clone().unwrap_or_else(|| "file".to_owned());
            let file = CreateAttachment::bytes(
                bytes
                    .clone()
                    .into_bytes()
                    .await
                    .map_err(BridgeError::before_send)?,
                filename,
            );
            message = message.add_file(file);
        }

        let sent = channel
            .send_message(self.http.as_ref(), message)
            .await
            .map_err(|e| discord_error("Discord send", e))?;
        Ok(AppMessageRef::Single(sent.id.to_string()))
    }

    async fn revise_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        app_message_id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let channel = parse_discord_channel_id(&msg.app_channel)?;
        let message = parse_discord_message_id(app_message_id)?;
        let edit = EditMessage::new()
            .content(msg.rendered_body(SenderRenderStyle::MarkdownBold))
            .allowed_mentions(serenity::all::CreateAllowedMentions::new().replied_user(false));
        channel
            .edit_message(self.http.as_ref(), message, edit)
            .await
            .map_err(|e| discord_error("Discord edit", e))?;
        Ok(())
    }

    async fn react_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let channel = parse_discord_channel_id(app_channel)?;
        let message = parse_discord_message_id(app_message_id)?;
        match change {
            ReactionChange::Add(emoji) => {
                channel
                    .create_reaction(
                        self.http.as_ref(),
                        message,
                        serenity::all::ReactionType::Unicode(emoji.as_str().to_owned()),
                    )
                    .await
            }
            ReactionChange::Remove(emoji) => {
                channel
                    .delete_reaction(
                        self.http.as_ref(),
                        message,
                        None,
                        serenity::all::ReactionType::Unicode(emoji.as_str().to_owned()),
                    )
                    .await
            }
        }
        .map_err(|e| discord_error("Discord reaction", e))
    }

    async fn redact_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        app_channel: &str,
        app_message_id: &str,
    ) -> Result<()> {
        let channel = parse_discord_channel_id(app_channel)?;
        let message = parse_discord_message_id(app_message_id)?;
        match channel.delete_message(self.http.as_ref(), message).await {
            Err(serenity::Error::Http(error))
                if error
                    .status_code()
                    .is_some_and(|status| status.as_u16() == 404) =>
            {
                Ok(())
            }
            result => result.map_err(|e| discord_error("Discord delete", e)),
        }
    }
}

fn discord_error(operation: &str, error: serenity::Error) -> BridgeError {
    use serenity::gateway::GatewayError;
    use serenity::http::HttpError;
    match error {
        serenity::Error::Http(HttpError::UnsuccessfulRequest(response)) => {
            arkret_bridge_messaging::vendor_http_error(
                response.status_code.as_u16(),
                format!(
                    "{operation} failed: HTTP {}, Discord code {}",
                    response.status_code, response.error.code
                ),
            )
        }
        serenity::Error::Http(HttpError::Request(error)) => {
            let status = error.status();
            let local = error.is_builder();
            let connect = error.is_connect();
            let detail = format!("{operation} failed: {}", error.without_url());
            if let Some(status) = status {
                arkret_bridge_messaging::vendor_http_error(status.as_u16(), detail)
            } else if connect {
                BridgeError::NotSent(detail)
            } else if local {
                BridgeError::Rejected(detail)
            } else {
                BridgeError::Runtime(detail)
            }
        }
        serenity::Error::Io(_)
        | serenity::Error::Tungstenite(_)
        | serenity::Error::Gateway(
            GatewayError::Closed(_)
            | GatewayError::HeartbeatFailed
            | GatewayError::ReconnectFailure
            | GatewayError::ExpectedHello,
        )
        | serenity::Error::Http(HttpError::RateLimitI64F64 | HttpError::RateLimitUtf8) => {
            BridgeError::Runtime(format!("{operation} transport or rate-limit failure"))
        }
        other => BridgeError::App(format!("{operation} failed: {other}")),
    }
}

fn parse_discord_channel_id(channel: &str) -> Result<ChannelId> {
    let channel_raw: u64 = channel
        .parse::<std::num::NonZeroU64>()
        .map(std::num::NonZeroU64::get)
        .map_err(|_| BridgeError::App(format!("invalid Discord channel id: {channel}")))?;
    Ok(ChannelId::new(channel_raw))
}

fn parse_discord_message_id(message: &str) -> Result<MessageId> {
    let message_raw: u64 = message
        .parse::<std::num::NonZeroU64>()
        .map(std::num::NonZeroU64::get)
        .map_err(|_| BridgeError::App(format!("invalid Discord message id: {message}")))?;
    Ok(MessageId::new(message_raw))
}

/// Gateway event handling: forward inbound Discord messages to the core.
struct Handler {
    ctx: Arc<MessageContext>,
}

#[async_trait]
impl EventHandler for Handler {
    async fn message_update(
        &self,
        _c: SerenityContext,
        old: Option<Message>,
        new: Option<Message>,
        event: MessageUpdateEvent,
    ) {
        // Gateway updates also cover embeds, pins and other non-content fields.
        let (Some(body), Some(edited)) = (event.content, event.edited_timestamp) else {
            return;
        };
        let Some(author) = event
            .author
            .as_ref()
            .or_else(|| new.as_ref().map(|m| &m.author))
            .or_else(|| old.as_ref().map(|m| &m.author))
        else {
            return;
        };
        if author.bot || body.is_empty() || old.as_ref().is_some_and(|m| m.content == body) {
            return;
        }
        let delivery = format!("revision/{edited}");
        let change = InboundAppChange {
            app_channel: event.channel_id.to_string(),
            app_user: author.id.to_string(),
            app_message_id: event.id.to_string(),
            source_event_id: None,
            change: AppMessageChange::Revise {
                body,
                mentioned_users: event
                    .mentions
                    .into_iter()
                    .flatten()
                    .filter(|u| !u.bot)
                    .map(|u| u.id.to_string())
                    .collect(),
            },
        };
        if let Err(error) = self
            .ctx
            .submit_app_change_delivery(change.clone(), &delivery)
            .await
        {
            self.ctx
                .report_inbound_failure(
                    "discord",
                    &InboundAppMessage {
                        mentioned_users: Vec::new(),
                        reply_to_id: None,
                        app_channel: change.app_channel,
                        app_user: change.app_user,
                        app_message_id: change.app_message_id,
                        body: String::new(),
                    },
                    &error,
                )
                .await;
        }
    }

    async fn message(&self, _c: SerenityContext, m: Message) {
        if m.author.bot {
            return;
        }
        let channel = m.channel_id.to_string();
        let user = m.author.id.to_string();

        let inbound = InboundAppMessage {
            mentioned_users: m
                .mentions
                .iter()
                .filter(|u| !u.bot)
                .map(|u| u.id.to_string())
                .collect(),
            reply_to_id: m
                .message_reference
                .as_ref()
                .filter(|r| {
                    m.kind == serenity::all::MessageType::InlineReply
                        && r.channel_id == m.channel_id
                })
                .and_then(|r| r.message_id)
                .map(|id| id.to_string()),
            app_channel: channel,
            app_user: user,
            app_message_id: m.id.to_string(),
            body: m.content,
        };
        if m.attachments.is_empty() {
            if !inbound.body.is_empty()
                && let Err(e) = self.ctx.submit_app_message(inbound.clone()).await
            {
                self.ctx
                    .report_inbound_failure("discord", &inbound, &e)
                    .await;
            }
            return;
        }
        let requests = m
            .attachments
            .iter()
            .map(|att| ExternalMediaRequest {
                url: &att.url,
                authorization: None,
                allowed_hosts: &["cdn.discordapp.com", "media.discordapp.net"],
                mime_hint: att.content_type.clone(),
                filename: Some(att.filename.clone()),
            })
            .collect();
        let _ = self
            .ctx
            .forward_external_media_batch("discord", inbound, requests)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_transport_failures_can_be_retried() {
        let failure = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(discord_error("Discord send", serenity::Error::Io(failure)).is_retriable());
        let denied =
            serenity::Error::Gateway(serenity::gateway::GatewayError::InvalidAuthentication);
        assert!(!discord_error("Gateway", denied).is_retriable());
    }

    #[test]
    fn discord_channel_id_parser_accepts_numeric_ids() {
        assert_eq!(parse_discord_channel_id("123456").unwrap().get(), 123456);
    }

    #[test]
    fn discord_channel_id_parser_rejects_non_numeric_ids() {
        assert!(parse_discord_channel_id("general").is_err());
        assert!(parse_discord_channel_id("").is_err());
    }

    #[test]
    fn discord_message_id_parser_accepts_numeric_ids() {
        assert_eq!(parse_discord_message_id("987654").unwrap().get(), 987654);
    }

    #[test]
    fn discord_message_id_parser_rejects_non_numeric_ids() {
        assert!(parse_discord_message_id("not-a-message").is_err());
        assert!(parse_discord_message_id("").is_err());
    }
}
