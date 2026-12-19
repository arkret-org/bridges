//! Message-shaped value types exchanged between the app adapter and the bridge.

/// An inbound message from an external app into Arkret.
#[derive(Clone, Debug)]
pub struct InboundAppMessage {
    /// Explicit user references supplied by the provider, never parsed from text.
    pub mentioned_users: Vec<String>,
    /// Parent message identifier in the same external channel.
    pub reply_to_id: Option<String>,
    pub app_channel: String,
    pub app_user: String,
    pub app_message_id: String,
    pub body: String,
}

/// An external action on an existing mapped message.
#[derive(Clone, Debug)]
pub struct InboundAppChange {
    pub app_channel: String,
    pub app_user: String,
    pub app_message_id: String,
    /// Identity of the change itself, independent of the target.
    pub source_event_id: Option<String>,
    pub change: AppMessageChange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppMessageChange {
    Redact(AppDeleteReason),
    Revise {
        body: String,
        mentioned_users: Vec<String>,
    },
    Reaction(crate::ReactionChange),
    /// Platforms that report a single desired value, not an add/remove delta.
    SetReaction(Option<crate::ReactionEmoji>),
}

/// App deletion causes split by whether they are user-visible recalls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppDeleteReason {
    UserDeleted,
    ModeratorDeleted,
    AppRecall,
    DisappearingExpiry,
    RetentionExpiry,
    SystemExpiry,
    DroppedByBridge,
    Unknown,
}

impl AppDeleteReason {
    pub fn redaction_reason(self) -> Option<&'static str> {
        match self {
            Self::UserDeleted => Some("external_user_delete"),
            Self::ModeratorDeleted => Some("external_moderator_delete"),
            Self::AppRecall => Some("external_recall"),
            Self::DisappearingExpiry
            | Self::RetentionExpiry
            | Self::SystemExpiry
            | Self::DroppedByBridge
            | Self::Unknown => None,
        }
    }

    pub fn ignored_reason_code(self) -> &'static str {
        match self {
            Self::DisappearingExpiry => "app_delete_disappearing_expiry_not_redaction",
            Self::RetentionExpiry => "app_delete_retention_expiry_not_redaction",
            Self::SystemExpiry => "app_delete_system_expiry_not_redaction",
            Self::DroppedByBridge => "app_delete_bridge_drop_not_redaction",
            Self::Unknown => "app_delete_unknown_not_forwarded",
            Self::UserDeleted | Self::ModeratorDeleted | Self::AppRecall => {
                "app_delete_not_ignored"
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppChangeOutcome {
    Submitted {
        event_id: String,
        target_event_id: String,
    },
    Ignored {
        reason_code: &'static str,
    },
}

/// Static capabilities declared by an app adapter and enforced by the shared
/// message bridge driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageBridgeCapabilities {
    /// The adapter sends Arkret media attachments as native app attachments.
    /// When zero, the shared outbound guard downgrades attachments into a text
    /// notice before the adapter sees the message.
    pub max_native_attachments: usize,
}

impl MessageBridgeCapabilities {
    pub const fn text_only() -> Self {
        Self {
            max_native_attachments: 0,
        }
    }
}

impl Default for MessageBridgeCapabilities {
    fn default() -> Self {
        Self::text_only()
    }
}

/// An outbound message from Arkret to an external app.
#[derive(Clone, Debug)]
pub struct OutboundAppMessage {
    pub media_caption: bool,
    pub parts: Vec<DisplayPart>,
    /// Explicitly authorized users for this destination only.
    pub mentioned_users: Vec<String>,
    /// Parent resolved to a native message identifier in this exact channel.
    pub reply_to_id: Option<String>,
    /// Stable origin for vendor idempotency keys.
    pub event_id: String,
    pub app_channel: String,
    pub sender_display: String,
    /// Verified local media, ready for the adapter to re-send to the app.
    pub attachments: Vec<Attachment>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SenderRenderStyle {
    Plain,
    SingleAsterisk,
    MarkdownBold,
    TelegramHtml,
}

impl OutboundAppMessage {
    // Length-prefix every component. Neither mutable display settings nor
    // content may change the key for a retry of the same originating event.
    fn retry_digest(&self, ctx: &crate::MessageContext) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let cfg = &ctx.core().config;
        let mut hash = Sha256::new();
        hash.update(b"arkret.bridge.vendor-create.v1");
        for part in [
            crate::ghost::bridge_protocol(cfg).as_str(),
            crate::ghost::bridge_tenant(cfg).as_str(),
            cfg.arkret.applet_id.as_str(),
            self.app_channel.as_str(),
            self.event_id.as_str(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        hash.finalize().into()
    }

    /// RFC 9562 UUIDv8 with application-defined SHA-256 payload.
    pub fn retry_uuid(&self, ctx: &crate::MessageContext) -> String {
        let mut bytes = self.retry_digest(ctx);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let raw = hex::encode(&bytes[..16]);
        format!(
            "{}-{}-{}-{}-{}",
            &raw[..8],
            &raw[8..12],
            &raw[12..16],
            &raw[16..20],
            &raw[20..]
        )
    }

    /// 144 bits as 24 URL-safe characters, within Discord's nonce limit.
    pub fn retry_nonce(&self, ctx: &crate::MessageContext) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.retry_digest(ctx)[..18])
    }
}
/// Ordered leaves of a verified Content Block. Composite summaries are
/// excluded so they never duplicate the actual text and captions.
#[derive(Clone, Debug)]
pub enum DisplayPart {
    Text(String),
    Markdown(String),
    Code {
        language: String,
        code: String,
    },
    Media {
        index: usize,
        filename: String,
        caption: String,
    },
}

/// The app-side message reference returned after the adapter sends.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum AppMessageRef {
    Single(String),
    /// One document or a vendor album; the first member carries its caption.
    Media(Vec<String>),
}

impl AppMessageRef {
    pub(crate) fn ids(&self) -> &[String] {
        match self {
            Self::Single(id) => std::slice::from_ref(id),
            Self::Media(ids) => ids,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        let ids = self.ids();
        (1..=10).contains(&ids.len())
            && ids.iter().all(|id| !id.trim().is_empty())
            && ids.iter().collect::<std::collections::HashSet<_>>().len() == ids.len()
    }
}

/// Local media view retaining the immutable ciphertext resource identity.
#[derive(Clone, Debug)]
pub struct Attachment {
    pub blob_ref: String,
    pub media_type: Option<String>,
    pub filename: Option<String>,
    pub size: Option<u64>,
    /// Caption / display text for the media event (may be empty).
    pub caption: String,
    /// Filled only after native MLS and attachment verification.
    pub plaintext: Option<crate::runtime::managed_device::VerifiedMedia>,
}

pub struct DownloadedMedia {
    pub bytes: crate::runtime::managed_device::VerifiedMedia,
    pub content_type: Option<String>,
}

pub const MAX_EXTERNAL_MEDIA_BYTES: usize = 32 * 1024 * 1024;

/// Default Meta Graph API version used by the WhatsApp and Messenger bridges
/// when `config.app.graph_api_version` is not set. Meta deprecates versions on a
/// rolling quarterly cadence, so this is configurable per bridge; the shared
/// default keeps the two Meta bridges on the same version.
pub const DEFAULT_GRAPH_API_VERSION: &str = "v20.0";

/// Default media MIME used when an inbound attachment carries no declared
/// content type. Shared across the media-capable bridges so the fallback (and
/// any future content-sniffing) lives in one place rather than being a bare
/// literal in each adapter.
pub const DEFAULT_MEDIA_MIME: &str = "application/octet-stream";
