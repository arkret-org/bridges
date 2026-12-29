//! Telegram adapter (Telegram Bot API long polling).
//!
//! - Inbound (Telegram → arkret): once Bot API long polling receives a text message, it calls
//!   [`MessageContext::submit_app_message`].
//! - Outbound (arkret → Telegram): [`MessageBridge::send_to_app`] uses the Bot HTTP `send_message`
//!   to deliver to the corresponding chat.

use std::sync::Arc;

use arkret_bridge_messaging::runtime::{BridgeError, Result, redact_sensitive_url_values};
use arkret_bridge_messaging::{
    AppMessageChange, AppMessageRef, ExternalMediaRequest, InboundAppChange, InboundAppMessage,
    MessageBridge, MessageBridgeCapabilities, MessageContext, OutboundAppMessage, ReactionChange,
    ReactionEmoji, SenderRenderStyle, webhook,
};
use async_trait::async_trait;
use teloxide_core::prelude::*;
use teloxide_core::types::{
    AllowedUpdate, ChatId, FileId, InputFile, InputMedia, InputMediaDocument, Message, MessageId,
    ParseMode, ReactionType, Update, UpdateKind,
};

/// Telegram bridge adapter.
pub struct TelegramApp {
    token: String,
    /// A single `Bot` (which owns a reqwest client) cached for reuse across the
    /// receive loop and every outbound send, rather than rebuilt per message.
    bot: Bot,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(TelegramApp, token);

impl TelegramApp {
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        let client =
            arkret_bridge_messaging::transport::bot_client(std::time::Duration::from_secs(60))?;
        let bot = Bot::with_client(&token, client);
        Ok(Self { token, bot })
    }
}

#[async_trait]
impl MessageBridge for TelegramApp {
    fn supports_ghost_mentions(&self) -> bool {
        true
    }

    fn supports_replies(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "telegram"
    }

    fn capabilities(&self) -> MessageBridgeCapabilities {
        MessageBridgeCapabilities {
            max_native_attachments: 10,
        }
    }

    async fn run(self: Arc<Self>, ctx: Arc<MessageContext>) -> Result<()> {
        let bot = self.bot.clone();
        let token = self.token.clone();
        let mut offset = None;
        let mut poll = arkret_bridge_messaging::runtime::backoff::ReceiveBackoff::default();

        loop {
            let mut request = bot.get_updates().timeout(30).allowed_updates([
                AllowedUpdate::Message,
                AllowedUpdate::EditedMessage,
                AllowedUpdate::MessageReaction,
            ]);
            if let Some(offset) = offset {
                request = request.offset(offset);
            }
            match request.await {
                Ok(updates) => {
                    if updates.is_empty() {
                        poll.reset();
                    }
                    for update in updates {
                        let next = next_update_offset(&update)?;
                        let outcome = match update.kind {
                            UpdateKind::Message(message) => {
                                process_message(&bot, &ctx, &token, message).await
                            }
                            kind => process_change(&ctx, update.id.0, &kind).await,
                        };
                        if outcome == webhook::SubmitResponseBody::Retry {
                            poll.wait().await;
                            break;
                        }
                        offset = Some(next);
                        poll.reset();
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        error = %redact_sensitive_url_values(error.to_string()),

                        "Telegram getUpdates failed"
                    );
                    poll.wait().await;
                }
            }
        }
    }

    fn single_reaction_per_message(&self) -> bool {
        true
    }

    async fn revise_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        id: &str,
        msg: OutboundAppMessage,
    ) -> Result<()> {
        let chat = parse_telegram_chat_id(&msg.app_channel)?;
        let id = telegram_message_id(id)?;
        let body = telegram_html(&msg);
        if msg.media_caption {
            self.bot
                .edit_message_caption(chat, id)
                .caption(body)
                .parse_mode(ParseMode::Html)
                .await
                .map_err(telegram_error)?;
        } else {
            self.bot
                .edit_message_text(chat, id, body)
                .parse_mode(ParseMode::Html)
                .await
                .map_err(telegram_error)?;
        }
        Ok(())
    }

    async fn redact_group_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        channel: &str,
        ids: &[String],
    ) -> Result<()> {
        let messages = ids
            .iter()
            .map(|s| telegram_message_id(s))
            .collect::<Result<Vec<_>>>()?;
        self.bot
            .delete_messages(parse_telegram_chat_id(channel)?, messages)
            .await
            .map_err(telegram_error)?;
        Ok(())
    }

    async fn react_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        channel: &str,
        id: &str,
        change: ReactionChange,
    ) -> Result<()> {
        let reactions = match change {
            ReactionChange::Add(emoji) => vec![ReactionType::Emoji {
                emoji: emoji.as_str().to_owned(),
            }],
            ReactionChange::Remove(_) => Vec::new(),
        };
        self.bot
            .set_message_reaction(parse_telegram_chat_id(channel)?, telegram_message_id(id)?)
            .reaction(reactions)
            .await
            .map_err(telegram_error)?;
        Ok(())
    }

    async fn send_to_app(
        &self,
        _ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let chat = parse_telegram_chat_id(&msg.app_channel)
            .map_err(|e| BridgeError::Rejected(e.to_string()))?;
        let bot = &self.bot;
        let body = telegram_html(&msg);

        // The native runtime supplies already verified and decrypted bytes.
        let reply = msg
            .reply_to_id
            .as_deref()
            .map(telegram_message_id)
            .transpose()
            .map_err(|e| BridgeError::Rejected(e.to_string()))?
            .map(teloxide_core::types::ReplyParameters::new);
        let mut files = msg
            .attachments
            .into_iter()
            .map(telegram_file)
            .collect::<Result<Vec<_>>>()?;
        if files.is_empty() {
            let mut request = bot.send_message(chat, body).parse_mode(ParseMode::Html);
            if let Some(reply) = reply {
                request = request.reply_parameters(reply);
            }
            let sent = request.await.map_err(telegram_error)?;
            if sent.chat.id != chat || sent.id.0 <= 0 {
                return Err(BridgeError::DeliveryUnknown);
            }
            return Ok(AppMessageRef::Single(sent.id.0.to_string()));
        }
        if files.len() == 1 {
            let mut request = bot
                .send_document(chat, files.pop().unwrap())
                .caption(body)
                .parse_mode(ParseMode::Html);
            if let Some(reply) = reply {
                request = request.reply_parameters(reply);
            }
            let sent = request.await.map_err(telegram_error)?;
            if sent.chat.id != chat || sent.id.0 <= 0 {
                return Err(BridgeError::DeliveryUnknown);
            }
            return Ok(AppMessageRef::Media(vec![sent.id.0.to_string()]));
        }
        let expected = files.len();
        let media = files.into_iter().enumerate().map(|(i, file)| {
            let mut doc = InputMediaDocument::new(file);
            if i == 0 {
                doc = doc.caption(&body).parse_mode(ParseMode::Html);
            }
            InputMedia::Document(doc)
        });
        let mut request = bot.send_media_group(chat, media);
        if let Some(reply) = reply {
            request = request.reply_parameters(reply);
        }
        let sent = request.await.map_err(telegram_error)?;
        let group = sent.first().and_then(Message::media_group_id);
        if sent.len() != expected
            || group.is_none()
            || sent
                .iter()
                .any(|m| m.chat.id != chat || m.id.0 <= 0 || m.media_group_id() != group)
        {
            return Err(BridgeError::DeliveryUnknown);
        }
        Ok(AppMessageRef::Media(
            sent.iter().map(|m| m.id.0.to_string()).collect(),
        ))
    }
}

fn telegram_file(att: arkret_bridge_messaging::Attachment) -> Result<InputFile> {
    let bytes = att
        .plaintext
        .ok_or_else(|| BridgeError::Rejected("native attachment unavailable".into()))?;
    Ok(InputFile::read(bytes.reader()).file_name(att.filename.unwrap_or_else(|| "file".into())))
}

fn telegram_html(msg: &OutboundAppMessage) -> String {
    let mut body = msg.rendered_body(SenderRenderStyle::TelegramHtml);
    for user in &msg.mentioned_users {
        if let Ok(id) = user.parse::<u64>()
            && id != 0
            && id.to_string() == *user
        {
            body.push_str(&format!(r#" <a href="tg://user?id={id}">@{id}</a>"#));
        }
    }
    body
}

fn telegram_error(error: teloxide_core::RequestError) -> BridgeError {
    use teloxide_core::RequestError;
    match error {
        RequestError::RetryAfter(delay) => BridgeError::RateLimited(Some(delay.duration())),
        RequestError::Network(e) if e.is_connect() => {
            BridgeError::NotSent("Telegram connection unavailable".into())
        }
        RequestError::Api(_) | RequestError::MigrateToChatId(_) => {
            BridgeError::Rejected("Telegram rejected request".into())
        }
        _ => BridgeError::Runtime("Telegram outcome unavailable".into()),
    }
}

fn telegram_message_id(raw: &str) -> Result<MessageId> {
    raw.parse::<i32>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == raw)
        .map(MessageId)
        .ok_or_else(|| BridgeError::App("invalid Telegram message ID".into()))
}

async fn process_message(
    bot: &Bot,
    ctx: &Arc<MessageContext>,
    token: &str,
    msg: Message,
) -> webhook::SubmitResponseBody {
    // Defense-in-depth loop guard, aligning with the other gateway
    // bridges (Discord `author.bot`, Slack `bot_id`, Zulip
    // `sender_email`): skip messages authored by any bot, including
    // this bot's own echoes. Telegram's privacy mode usually hides
    // these, but a group with privacy off (or multiple bots) can
    // surface them. The authoritative loop guard remains in the
    // shared layer (`on_native_content`).
    let Some(sender) = msg
        .from
        .as_ref()
        .filter(|u| !u.is_bot && msg.sender_chat.is_none())
    else {
        return webhook::SubmitResponseBody::Accepted;
    };
    let channel = msg.chat.id.0.to_string();
    let user = sender.id.0.to_string();

    if let Some(text) = msg.text() {
        let inbound = InboundAppMessage {
            mentioned_users: telegram_mentions(msg.entities()),
            reply_to_id: msg
                .reply_to_message()
                .filter(|p| p.chat.id == msg.chat.id)
                .map(|p| p.id.0.to_string()),
            app_channel: channel.clone(),
            app_user: user.clone(),
            app_message_id: msg.id.0.to_string(),
            body: text.to_owned(),
        };
        return webhook::submit(ctx.clone(), "telegram", inbound).await;
    }

    if let Some((file_id, filename, mime)) = telegram_media(&msg)
        && let Err(error) = forward_media(
            bot, ctx, token, &channel, &user, &msg, file_id, filename, mime,
        )
        .await
        && error.is_retriable()
    {
        return webhook::SubmitResponseBody::Retry;
    }
    webhook::SubmitResponseBody::Accepted
}

fn reaction_delta(old: &[ReactionType], new: &[ReactionType]) -> Vec<ReactionChange> {
    let emoji = |list: &[ReactionType]| {
        list.iter()
            .filter_map(|r| ReactionEmoji::unicode(r.emoji()?))
            .collect::<Vec<_>>()
    };
    let old = emoji(old);
    let new = emoji(new);
    old.iter()
        .filter(|e| !new.contains(e))
        .copied()
        .map(ReactionChange::Remove)
        .chain(
            new.iter()
                .filter(|e| !old.contains(e))
                .copied()
                .map(ReactionChange::Add),
        )
        .collect()
}

fn telegram_mentions(entities: Option<&[teloxide_core::types::MessageEntity]>) -> Vec<String> {
    entities
        .into_iter()
        .flatten()
        .filter_map(|entity| match &entity.kind {
            teloxide_core::types::MessageEntityKind::TextMention { user } if !user.is_bot => {
                Some(user.id.0.to_string())
            }
            _ => None,
        })
        .collect()
}

async fn process_change(
    ctx: &MessageContext,
    update_id: u32,
    kind: &UpdateKind,
) -> webhook::SubmitResponseBody {
    use webhook::SubmitResponseBody::{Accepted, Retry};
    let (channel, target, user, changes) = match kind {
        UpdateKind::EditedMessage(message) if message.sender_chat.is_none() => {
            let Some(user) = message.from.as_ref().filter(|u| !u.is_bot) else {
                return Accepted;
            };
            let Some(body) = message.text() else {
                return Accepted;
            };
            (
                message.chat.id,
                message.id,
                user,
                vec![AppMessageChange::Revise {
                    body: body.to_owned(),
                    mentioned_users: telegram_mentions(message.entities()),
                }],
            )
        }
        UpdateKind::MessageReaction(reaction) => {
            let Some(user) = reaction.user().filter(|u| !u.is_bot) else {
                return Accepted;
            };
            let changes = reaction_delta(&reaction.old_reaction, &reaction.new_reaction)
                .into_iter()
                .map(AppMessageChange::Reaction)
                .collect();
            (reaction.chat.id, reaction.message_id, user, changes)
        }
        _ => return Accepted,
    };
    for change in changes {
        let action = InboundAppChange {
            app_channel: channel.0.to_string(),
            app_user: user.id.0.to_string(),
            app_message_id: target.0.to_string(),
            source_event_id: Some(update_id.to_string()),
            change,
        };
        if webhook::submit_change(ctx, "telegram", action).await == Retry {
            return Retry;
        }
    }
    Accepted
}

fn next_update_offset(update: &Update) -> Result<i32> {
    let update_id = i32::try_from(update.id.0).map_err(|_| {
        BridgeError::App("Telegram update id exceeds the Bot API offset range".into())
    })?;
    update_id.checked_add(1).ok_or_else(|| {
        BridgeError::App("Telegram update id exceeds the Bot API offset range".into())
    })
}

fn parse_telegram_chat_id(channel: &str) -> Result<ChatId> {
    let chat_raw: i64 = channel
        .parse()
        .map_err(|_| BridgeError::App(format!("invalid Telegram chat id: {channel}")))?;
    Ok(ChatId(chat_raw))
}

/// Extract a downloadable media reference from a Telegram message, if any:
/// `(file_id, filename, mime_type)`. Documents are preferred; otherwise the
/// largest photo size is used.
fn telegram_media(msg: &Message) -> Option<(FileId, Option<String>, Option<String>)> {
    if let Some(doc) = msg.document() {
        return Some((
            doc.file.id.clone(),
            doc.file_name.clone(),
            doc.mime_type.as_ref().map(|m| m.to_string()),
        ));
    }
    if let Some(photo) = msg.photo().and_then(<[_]>::last) {
        return Some((photo.file.id.clone(), None, Some("image/jpeg".to_owned())));
    }
    None
}

/// Resolve the Telegram file download URL via `get_file` (platform-specific
/// step), then hand off to the shared
/// [`MessageContext::forward_external_media`] skeleton (download → blob upload
/// → media message + failure audit).
#[allow(clippy::too_many_arguments)]
async fn forward_media(
    bot: &Bot,
    ctx: &Arc<MessageContext>,
    token: &str,
    channel: &str,
    user: &str,
    msg: &Message,
    file_id: FileId,
    filename: Option<String>,
    mime: Option<String>,
) -> Result<String> {
    let caption = msg.caption().unwrap_or_default().to_owned();
    let inbound = InboundAppMessage {
        mentioned_users: telegram_mentions(msg.caption_entities()),
        reply_to_id: msg
            .reply_to_message()
            .filter(|p| p.chat.id == msg.chat.id)
            .map(|p| p.id.0.to_string()),
        app_channel: channel.to_owned(),
        app_user: user.to_owned(),
        app_message_id: msg.id.0.to_string(),
        // The caption becomes the media message body/attachment caption.
        body: caption,
    };
    let file = match bot.get_file(file_id).await {
        Ok(file) => file,
        Err(e) => {
            let e = telegram_error(e);
            // Platform-specific pre-step failures get the same inbound-failure
            // audit the shared forwarder applies.
            ctx.report_inbound_failure("telegram", &inbound, &e).await;
            return Err(e);
        }
    };
    let url = telegram_file_download_url(token, &file.path);
    ctx.forward_external_media(
        "telegram",
        inbound,
        ExternalMediaRequest {
            url: &url,
            authorization: None,
            allowed_hosts: &["api.telegram.org"],
            mime_hint: mime,
            filename,
        },
    )
    .await
}

fn telegram_file_download_url(token: &str, file_path: &str) -> String {
    format!("https://api.telegram.org/file/bot{token}/{file_path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_reaction_delta_preserves_unchanged_entries_and_orders_replacement() {
        let emoji = |s: &str| ReactionType::Emoji {
            emoji: s.to_owned(),
        };
        let delta = reaction_delta(
            &[emoji("👍"), emoji("🔥")],
            &[emoji("🔥"), emoji("🎉"), emoji("👀")],
        );
        assert_eq!(
            delta,
            [
                ReactionChange::Remove(ReactionEmoji::unicode("👍").unwrap()),
                ReactionChange::Add(ReactionEmoji::unicode("🎉").unwrap()),
                ReactionChange::Add(ReactionEmoji::unicode("👀").unwrap()),
            ]
        );
    }

    #[test]
    fn telegram_chat_id_parser_accepts_signed_numeric_ids() {
        assert_eq!(parse_telegram_chat_id("12345").unwrap().0, 12345);
        assert_eq!(parse_telegram_chat_id("-10012345").unwrap().0, -10012345);
    }

    #[test]
    fn telegram_chat_id_parser_rejects_non_numeric_ids() {
        assert!(parse_telegram_chat_id("@channel").is_err());
        assert!(parse_telegram_chat_id("").is_err());
    }

    #[test]
    fn telegram_file_download_url_uses_bot_file_endpoint() {
        assert_eq!(
            telegram_file_download_url("TOKEN", "documents/file.dat"),
            "https://api.telegram.org/file/botTOKEN/documents/file.dat"
        );
    }
}
