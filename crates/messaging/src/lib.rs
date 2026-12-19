//! Messaging helper layer for chat/social Arkret Applet bridges.
//!
//! This crate sits on top of `arkret-bridge-runtime`. It owns the
//! message-shaped contract shared by the social bridge adapters:
//!
//! - app channel/message/user mapping tables (location ↔ `(realm_id, strand_id)` per
//!   applet-integration §10.1),
//! - spec-shaped `ak.message.create` payload assembly (`{strand_id, track_name, content,
//!   blob_refs}`) and parsing,
//! - portal strand acquisition/creation (`ak.strand.create`),
//! - `MessageBridge` and `run_message_bridge`,
//! - `external_ref` provenance for upstream channel/user/message ids.

mod content;
mod ghost;
mod media;
mod mentions;
mod models;
mod render;
mod schema;
mod store;
mod token;
mod types;
pub mod webhook;

use std::sync::Arc;
use std::time::Duration;

use arkret::{AppletId, ContentBlock, EventKind, MessageId, MessageRedactPayload, RealmId};
pub use arkret_bridge_runtime as runtime;
use arkret_bridge_runtime::app::{BridgeApp, BridgeContext};
use arkret_bridge_runtime::db::{DbReplayGuardStore, DbTokenStore};
use arkret_bridge_runtime::{BridgeError, ReplayGuardStore, Result, TokenCache, TokenStore};
use arkret_event_draft::{AppletBridgeErrorBuilder, EventPayloadExt};
use arkret_models_applet::AppletBridgeVisibilityScope;
use async_trait::async_trait;
use content::{extract_attachments, media_content_block, text_content_block};
use ghost::{
    MessageChannel, bridge_error_class, bridge_error_code, bridge_protocol, bridge_tenant,
    external_id_object_ref_digest, external_ref_for_change, external_ref_for_message,
    portal_location_ref, provision_ghost_actor,
};
pub use media::InboundMediaAuthorization;
use media::{
    HttpInboundMediaFetcher, InboundMediaFetchPolicy, InboundMediaFetcher, InboundMediaReference,
};
pub use runtime::managed_device::{ReactionChange, ReactionEmoji};
pub use runtime::salvo;
use serde_json::{Value, json};
use store::{MessageResolver, MessageStore};
pub use token::{VendorTokenCheck, fetch_vendor_token};
pub use types::{
    AppChangeOutcome, AppDeleteReason, AppMessageChange, AppMessageRef, Attachment,
    DEFAULT_GRAPH_API_VERSION, DisplayPart, InboundAppChange, InboundAppMessage,
    MAX_EXTERNAL_MEDIA_BYTES, MessageBridgeCapabilities, OutboundAppMessage, SenderRenderStyle,
};
use types::{DEFAULT_MEDIA_MIME, DownloadedMedia};

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelRealmMappingConfig {
    app_channel: String,
    realm_id: String,
    #[serde(default)]
    alias: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessagingConfig {
    #[serde(default)]
    mappings: Vec<ChannelRealmMappingConfig>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessagingBridgeConfig {
    #[serde(default)]
    disable_deletion_forwarding: bool,
    /// Explicit independent provisioning without a disclosure grant.
    #[serde(default)]
    ghost_creation_only_realms: Vec<RealmId>,
    #[serde(default)]
    forward_ghost_mentions: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MessageDirection {
    Inbound,
    Outbound,
    InboundMedia,
}

impl MessageDirection {
    fn as_label(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::InboundMedia => "inbound_media",
        }
    }
}

fn record_bridge_message(bridge: &str, direction: MessageDirection, result: &'static str) {
    runtime::increment_counter(
        "arkret_bridge_messages_total",
        [
            ("bridge", bridge.to_owned()),
            ("direction", direction.as_label().to_owned()),
            ("result", result.to_owned()),
        ],
    );
}

fn messaging_config(config: &runtime::Config) -> Result<MessagingConfig> {
    serde_json::from_value(Value::Object(config.extensions.clone()))
        .map_err(|error| BridgeError::Config(format!("invalid messaging configuration: {error}")))
}

fn messaging_bridge_config(config: &runtime::Config) -> Result<MessagingBridgeConfig> {
    serde_json::from_value(Value::Object(config.bridge.extensions.clone())).map_err(|error| {
        BridgeError::Config(format!("invalid messaging bridge configuration: {error}"))
    })
}

// Not a `ak.`-prefixed id: the `ak.` namespace is reserved for spec-registered
// protocol objects/operations/schemas. This is a bridge-private (applet-side)
// provenance schema id, so it uses a reverse-domain product prefix to avoid
// colliding with any future spec-defined messaging external_ref schema.
pub(crate) const EXTERNAL_REF_SCHEMA: &str = "org.arkret.bridge.external_ref.messaging.v1";

pub fn json_scalar_id_string(value: &Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        (!s.is_empty()).then(|| s.to_owned())
    } else if let Some(n) = value.as_i64() {
        Some(n.to_string())
    } else {
        value.as_u64().map(|n| n.to_string())
    }
}

/// Preserve the exact opaque platform identifier, including any whitespace.
pub fn external_id(value: Option<String>) -> Option<String> {
    value.filter(|id| !id.is_empty())
}

/// Trim an optional platform string field to an owned value, treating an empty
/// result as absent. Shared by adapters whose payloads carry the same value
/// under several alternative fields.
pub fn non_empty_owned(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Strand §4.3 and v1 `message_create_payload.track_name` allow only discussion.
/// Profile and primary-track choices cannot override the Message schema.
pub(crate) const PORTAL_STRAND_TRACK: &str = "discussion";

/// `message_id` is the single registered target carrier of
/// `message_redact_payload`; the create Event token is retyped to
/// `ak:message:` per `common-fields.md` §6.0.
pub(crate) fn redaction_payload_for_app_delete(
    target_event_id: &str,
    reason: AppDeleteReason,
) -> Result<Option<MessageRedactPayload>> {
    let Some(reason) = reason.redaction_reason() else {
        return Ok(None);
    };
    let event_id = arkret_wire::EventId::new(target_event_id.to_owned())?;
    Ok(Some(MessageRedactPayload {
        message_id: MessageId::from_event_id(&event_id),
        track_name: None,
        reason: Some(reason.to_owned()),
        preserve: None,
    }))
}

/// Runtime context handed to a [`MessageBridge`].
pub struct MessageContext {
    inner: Arc<BridgeContext>,
    store: Arc<MessageStore>,
    ghost_senders: runtime::queue::ChannelQueue,
    /// Shared durable store backing every [`webhook::ReplayWindow`] this bridge
    /// builds (bridge contract G-4 replay guards survive restarts and are
    /// shared across replicas).
    replay_guard: Arc<dyn ReplayGuardStore>,
    /// Shared durable store backing every [`TokenCache`] this bridge builds
    /// (one live vendor token across replicas).
    token_store: Arc<dyn TokenStore>,
    managed_devices: Arc<runtime::managed_device::ManagedDeviceRuntime>,
    pub http: runtime::VendorHttp,
    inbound_markdown: bool,
    media_fetcher: HttpInboundMediaFetcher,
}

impl MessageContext {
    fn new(
        inner: Arc<BridgeContext>,
        store: Arc<MessageStore>,
        inbound_markdown: bool,
    ) -> Result<Self> {
        let http = inner.http.clone();
        let replay_guard: Arc<dyn ReplayGuardStore> =
            Arc::new(DbReplayGuardStore::new(inner.db.clone()));
        let token_store: Arc<dyn TokenStore> = Arc::new(DbTokenStore::new(inner.db.clone()));
        let managed_devices = Arc::new(runtime::managed_device::ManagedDeviceRuntime::new(
            inner.edge.clone(),
        )?);
        Ok(Self {
            inner,
            store,
            replay_guard,
            ghost_senders: Default::default(),
            token_store,
            managed_devices,
            http,
            inbound_markdown,
            media_fetcher: HttpInboundMediaFetcher::new()?,
        })
    }

    pub fn core(&self) -> &Arc<BridgeContext> {
        &self.inner
    }

    /// Build a durable webhook replay window (bridge contract G-4) with the
    /// given acceptance TTL, backed by the shared bridge database so the guard
    /// holds across restarts and horizontally scaled replicas.
    pub fn replay_window(&self, ttl: Duration) -> Arc<webhook::ReplayWindow> {
        Arc::new(webhook::ReplayWindow::new(self.replay_guard.clone(), ttl))
    }

    /// Build a persistent vendor access-token cache under `cache_key` (unique
    /// per purpose, e.g. `wechat_access_token`), backed by the shared bridge
    /// database so all replicas observe the most recently fetched token.
    pub fn token_cache(&self, cache_key: &str) -> TokenCache {
        {
            let cfg = &self.inner.config;
            let scope = serde_json::to_vec(&(bridge_protocol(cfg), bridge_tenant(cfg), cache_key))
                .expect("serializable token scope");
            TokenCache::new(
                self.token_store.clone(),
                arkret_canonical::canonical::sha256_digest(scope),
            )
        }
    }

    /// Emit a `ak.applet.bridge_error` Event for a failed inbound (app → arkret)
    /// submission so the failure is durable and visible to realm admins, rather
    /// than only logged (applet-integration §14 SHOULD, §16 bindings;
    /// `ak.profile.applet_bridge.v1` "bridge error event visibility" test item).
    ///
    /// Per §16 the bridge MUST NOT inline unauthorized external plaintext: the
    /// payload binds only the external `protocol`/`network_id`/`location_id` and
    /// the external event id (used as `failed_transaction_ref`) — never the
    /// message body. When the app channel has no realm mapping yet (provisioning
    /// or mapping gap) there is no realm to bind the error to, so emission is
    /// skipped (the failure is still logged by the caller). This is best-effort:
    /// a failure to emit the bridge error must not mask the original failure.
    pub async fn report_inbound_bridge_error(
        &self,
        msg: &InboundAppMessage,
        error: &BridgeError,
        retriable: bool,
    ) {
        // §16: no realm to bind to ⇒ nothing durable to emit. (Provisioning /
        // mapping-gap failures fall here; the caller already logged them.)
        let realm_id = match self
            .store
            .clone()
            .portal_for_channel_async(msg.app_channel.clone())
            .await
        {
            Ok(Some(row)) => row.arkret_realm_id,
            Ok(None) => return,
            Err(lookup_err) => {
                tracing::warn!(error = %lookup_err, "bridge_error realm lookup failed; skipping emit");
                return;
            }
        };
        if let Err(emit_err) = self
            .emit_bridge_error(&realm_id, msg, error, retriable)
            .await
        {
            tracing::warn!(error = %emit_err, "failed to emit ak.applet.bridge_error event");
        }
    }

    async fn emit_bridge_error(
        &self,
        realm_id: &str,
        msg: &InboundAppMessage,
        error: &BridgeError,
        retriable: bool,
    ) -> Result<()> {
        let edge = &self.inner.edge;
        let realm = RealmId::new(realm_id.to_owned())?;
        // `failed_transaction_ref` points at the source external event, never the
        // body. external_ref carries only network coordinates (no plaintext).
        let failed_ref = external_id_object_ref_digest(&msg.app_message_id);
        let external_ref = portal_location_ref(&self.inner.config, &msg.app_channel);
        let builder = AppletBridgeErrorBuilder::new(
            realm.clone(),
            AppletId::new(edge.applet_id().to_owned())?,
            arkret::ActorId::service(edge.service_actor_id().clone()),
            failed_ref.clone(),
            bridge_error_class(error),
            bridge_error_code(error),
            retriable,
            AppletBridgeVisibilityScope::RealmAdmins,
        )
        .with_external_ref(external_ref);
        let builder = match error {
            BridgeError::RateLimited(Some(delay)) if retriable => {
                builder.with_retry_after_ms(delay.as_millis().try_into().unwrap_or(u64::MAX))
            }
            _ => builder,
        };
        match edge.submit_bridge_error(&realm, builder).await {
            Err(BridgeError::AuditUnauthorized) => {
                self.audit_locally(realm_id, &msg.app_channel, &failed_ref, error, retriable)
                    .await
            }
            result => result.map(|_| ()),
        }
    }

    /// Collapse the three-step inbound-failure audit shared by the gateway /
    /// long-poll bridges (Discord, Telegram, Slack, Zulip): classify retriability,
    /// `warn!`-log the failure with a bridge label, and best-effort emit a durable
    /// `ak.applet.bridge_error`. Returns whether the failure is retriable so each
    /// adapter can signal its own upstream in the bridge-specific way (teloxide
    /// `RequestError::Io`, Slack ack suppression, Zulip poll break). The pure
    /// webhook bridges reuse the equivalent collapse inside [`webhook::submit`].
    pub async fn report_inbound_failure(
        &self,
        label: &str,
        inbound: &InboundAppMessage,
        error: &BridgeError,
    ) -> bool {
        let retriable = error.is_retriable();
        tracing::warn!(%error, bridge = label, retriable, "inbound bridge submission failed");
        self.report_inbound_bridge_error(inbound, error, retriable)
            .await;
        retriable
    }

    /// Record a deterministic inbound media rejection for adapters that have
    /// not implemented a safe platform media download path yet. Long-poll
    /// adapters may use the returned retriable classification; webhook adapters
    /// can ignore it when they intentionally accept-with-audit.
    pub async fn report_unsupported_inbound_media(
        &self,
        label: &str,
        app_channel: impl Into<String>,
        app_user: impl Into<String>,
        app_message_id: impl Into<String>,
        media_kind: impl AsRef<str>,
    ) -> bool {
        let inbound = InboundAppMessage {
            mentioned_users: Vec::new(),
            reply_to_id: None,
            app_channel: app_channel.into(),
            app_user: app_user.into(),
            app_message_id: app_message_id.into(),
            body: String::new(),
        };
        let error = BridgeError::App(format!(
            "{label} inbound media is not supported yet: {}",
            media_kind.as_ref()
        ));
        self.report_inbound_failure(label, &inbound, &error).await
    }

    /// Emit a `ak.applet.bridge_error` Event for a failed outbound (arkret → app)
    /// delivery so the failure is durable and visible to realm admins, mirroring
    /// the inbound path ([`MessageContext::report_inbound_bridge_error`]). The
    /// failed arkret `event_id` is the `failed_transaction_ref`; `external_ref`
    /// binds only the target external location (no message body). Best-effort: a
    /// failure to emit must not mask the original delivery failure.
    pub async fn report_outbound_bridge_error(
        &self,
        realm_id: &str,
        app_channel: &str,
        failed_event_id: &str,
        error: &BridgeError,
        retriable: bool,
    ) {
        if let Err(emit_err) = self
            .emit_outbound_bridge_error(realm_id, app_channel, failed_event_id, error, retriable)
            .await
        {
            tracing::warn!(error = %emit_err, "failed to emit outbound ak.applet.bridge_error event");
        }
    }

    async fn emit_outbound_bridge_error(
        &self,
        realm_id: &str,
        app_channel: &str,
        failed_event_id: &str,
        error: &BridgeError,
        retriable: bool,
    ) -> Result<()> {
        let edge = &self.inner.edge;
        let realm = RealmId::new(realm_id.to_owned())?;
        let external_ref = portal_location_ref(&self.inner.config, app_channel);
        let builder = AppletBridgeErrorBuilder::new(
            realm.clone(),
            AppletId::new(edge.applet_id().to_owned())?,
            arkret::ActorId::service(edge.service_actor_id().clone()),
            failed_event_id.to_owned(),
            bridge_error_class(error),
            bridge_error_code(error),
            retriable,
            AppletBridgeVisibilityScope::RealmAdmins,
        )
        .with_external_ref(external_ref);
        let builder = match error {
            BridgeError::RateLimited(Some(delay)) if retriable => {
                builder.with_retry_after_ms(delay.as_millis().try_into().unwrap_or(u64::MAX))
            }
            _ => builder,
        };
        match edge.submit_bridge_error(&realm, builder).await {
            Err(BridgeError::AuditUnauthorized) => {
                self.audit_locally(realm_id, app_channel, failed_event_id, error, retriable)
                    .await
            }
            result => result.map(|_| ()),
        }
    }

    // A revoked or ungranted Service cannot publish a new Realm audit.
    // Persist the failure locally before allowing a terminal delivery to ACK.
    async fn audit_locally(
        &self,
        realm: &str,
        channel: &str,
        failed: &str,
        error: &BridgeError,
        retriable: bool,
    ) -> Result<()> {
        let code = bridge_error_code(error);
        let location = MessageChannel::configured(&self.inner.config, channel)?;
        let key = external_id_object_ref_digest(&serde_json::to_string(&(
            self.inner.edge.applet_id(),
            realm,
            location,
            failed,
            code,
            retriable,
        ))?);
        self.store
            .record_deployment_audit(&key, realm, failed, code, retriable)
            .await?;
        tracing::warn!(%realm,%code,%key,"no active Realm audit grant; recorded deployment audit");
        Ok(())
    }
}

mod inbound;

/// Where to fetch external media and how to describe it; see
/// [`MessageContext::forward_external_media`].
pub struct ExternalMediaRequest<'a> {
    /// The https download URL.
    pub url: &'a str,
    /// Optional registered transport authorization sent with the request.
    pub authorization: Option<InboundMediaAuthorization>,
    /// Host allowlist enforced on the download URL.
    pub allowed_hosts: &'a [&'a str],
    /// Platform-declared MIME type; preferred over the download response's
    /// `Content-Type` when present.
    pub mime_hint: Option<String>,
    /// Attachment filename, when the platform provides one.
    pub filename: Option<String>,
}

mod vendor;
pub use vendor::*;

/// Scope of a provider's retry instruction when no finer bucket is available.
#[derive(Clone, Copy)]
pub enum VendorQuota {
    Instance,
    Method,
    ChannelMethod,
}

#[async_trait]
pub trait MessageBridge: Send + Sync + 'static {
    const QUOTA: VendorQuota = VendorQuota::Instance;
    /// The provider supplies original Markdown source for creates and edits.
    const INBOUND_MARKDOWN: bool = false;
    fn name(&self) -> &str;

    /// Static adapter capabilities. The default is intentionally conservative:
    /// text-only bridges get a shared outbound attachment downgrade instead of
    /// receiving an attachment they would silently ignore.
    fn capabilities(&self) -> MessageBridgeCapabilities {
        MessageBridgeCapabilities::default()
    }

    /// The app-side receive loop. Pure webhook bridges (whose inbound path is the
    /// salvo `webhook_router`) can rely on the default keep-alive loop and only
    /// need to override `webhook_router`. Gateway / long-poll bridges (Discord,
    /// Telegram, Slack, Zulip) override this with their own connection loop.
    async fn run(self: Arc<Self>, _ctx: Arc<MessageContext>) -> Result<()> {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    }

    async fn send_to_app(
        &self,
        ctx: Arc<MessageContext>,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef>;

    async fn revise_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        _app_message_id: &str,
        _msg: OutboundAppMessage,
    ) -> Result<()> {
        Err(BridgeError::App("outbound editing is unsupported".into()))
    }

    fn supports_ghost_mentions(&self) -> bool {
        false
    }

    fn supports_replies(&self) -> bool {
        false
    }

    /// Platforms whose reply API always addresses the thread starter.
    fn replies_use_thread_root(&self) -> bool {
        false
    }

    /// Select one active emoji when the app exposes a single bot reaction slot.
    fn single_reaction_per_message(&self) -> bool {
        false
    }

    async fn react_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        _app_channel: &str,
        _app_message_id: &str,
        _change: ReactionChange,
    ) -> Result<()> {
        Err(BridgeError::App(
            "outbound reactions are unsupported".into(),
        ))
    }

    /// Forward a Arkret message redaction as an app-side deletion. The driver
    /// (`on_native_content`) already resolves the target `app_message_id` and
    /// invokes this with the channel/message pair most app delete APIs require;
    /// the default is a structured rejection so an unsupported adapter can
    /// never acknowledge a deletion it did not perform.
    async fn redact_group_in_app(
        &self,
        ctx: Arc<MessageContext>,
        channel: &str,
        ids: &[String],
    ) -> Result<()> {
        let [id] = ids else {
            return Err(BridgeError::Rejected(
                "adapter lacks grouped deletion".into(),
            ));
        };
        self.redact_in_app(ctx, channel, id).await
    }

    async fn redact_in_app(
        &self,
        _ctx: Arc<MessageContext>,
        _app_channel: &str,
        _app_message_id: &str,
    ) -> Result<()> {
        Err(BridgeError::App(
            "outbound deletion is not supported by this adapter".to_owned(),
        ))
    }

    /// Public callback routes, no-webhook selection, or a configuration error.
    /// Callback adapters must report missing credentials as an error.
    fn webhook_router(self: Arc<Self>, _ctx: Arc<MessageContext>) -> Result<Option<salvo::Router>> {
        Ok(None)
    }
}

struct MessageAdapter<M: MessageBridge> {
    user: Arc<M>,
    ctx: Arc<MessageContext>,
}

mod outbound;

mod cli;
pub use cli::*;

#[cfg(test)]
mod tests;
