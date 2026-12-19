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
mod models;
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
use content::{
    extract_attachment, extract_plain_body, extract_strand_id, media_content_block,
    text_content_block,
};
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
    DEFAULT_GRAPH_API_VERSION, InboundAppChange, InboundAppMessage, MessageBridgeCapabilities,
    OutboundAppMessage, SenderRenderStyle,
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

/// The strand track bridged messages write into. Applet-integration §10.1
/// requires bridge messages to use the `discussion` track; the v1
/// `message_create_payload.track_name` schema constrains it to that value.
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
    /// Shared durable store backing every [`webhook::ReplayWindow`] this bridge
    /// builds (bridge contract G-4 replay guards survive restarts and are
    /// shared across replicas).
    replay_guard: Arc<dyn ReplayGuardStore>,
    /// Shared durable store backing every [`TokenCache`] this bridge builds
    /// (one live vendor token across replicas).
    token_store: Arc<dyn TokenStore>,
    managed_devices: Arc<runtime::managed_device::ManagedDeviceRuntime>,
    pub http: runtime::VendorHttp,
    media_fetcher: HttpInboundMediaFetcher,
}

impl MessageContext {
    fn new(inner: Arc<BridgeContext>, store: Arc<MessageStore>) -> Result<Self> {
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
            token_store,
            managed_devices,
            http,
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
        TokenCache::new(self.token_store.clone(), cache_key)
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

    /// Download app-hosted media with HTTPS, host allow-list and a hard byte
    /// cap. Use this for all inbound media fetches before uploading to Arkret blob
    /// storage.
    pub(crate) async fn download_external_media(
        &self,
        url: &str,
        authorization: Option<InboundMediaAuthorization>,
        allowed_hosts: &[&str],
    ) -> Result<DownloadedMedia> {
        let reference = InboundMediaReference {
            url: url.to_owned(),
            authorization,
            allowed_hosts: allowed_hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
        };
        self.media_fetcher
            .fetch(&reference, InboundMediaFetchPolicy::default())
            .await
    }

    /// Forward one piece of inbound external media into arkret with the shared
    /// skeleton: download (https + host allowlist + byte cap) → MIME fallback
    /// (`mime_hint` → download `Content-Type` → [`DEFAULT_MEDIA_MIME`]) → blob
    /// native Device encryption/upload → original message publication.
    ///
    /// On any step failing, the shared inbound-failure audit
    /// ([`Self::report_inbound_failure`]: warn log + best-effort durable
    /// `ak.applet.bridge_error`) has already run before the `Err` is returned —
    /// callers only translate `err.is_retriable()` into their platform's retry
    /// signal. Bridges keep only the platform-specific "resolve the download
    /// URL / credentials" step (BRG-DRY-02).
    pub async fn forward_external_media(
        &self,
        label: &str,
        inbound: InboundAppMessage,
        request: ExternalMediaRequest<'_>,
    ) -> Result<String> {
        let result = self.forward_external_media_inner(&inbound, request).await;
        if let Err(err) = &result {
            self.report_inbound_failure(label, &inbound, err).await;
        }
        result
    }

    async fn forward_external_media_inner(
        &self,
        inbound: &InboundAppMessage,
        request: ExternalMediaRequest<'_>,
    ) -> Result<String> {
        let media = self
            .download_external_media(request.url, request.authorization, request.allowed_hosts)
            .await?;
        let mime = request
            .mime_hint
            .or(media.content_type)
            .unwrap_or_else(|| DEFAULT_MEDIA_MIME.to_owned());
        let result = self
            .submit_content(
                inbound,
                text_content_block(&inbound.body)?,
                Some((media.bytes, mime, request.filename)),
            )
            .await;
        self.record_message_metric(MessageDirection::InboundMedia, &result);
        result
    }

    /// Resolve the portal strand for an app channel following the §10.1
    /// acquisition order: persisted mapping → projection scan over the portal
    /// realm (match by external location) → `ak.strand.create`. The result is
    /// cached in the channel↔realm mapping. Serialized per channel so
    /// concurrent first messages cannot double-create.
    pub async fn ensure_portal_strand(&self, app_channel: &str, realm_id: &str) -> Result<String> {
        self.ensure_portal_strand_for_actor(app_channel, realm_id, None)
            .await
    }

    async fn ensure_portal_strand_for_actor(
        &self,
        app_channel: &str,
        realm_id: &str,
        actor: Option<&arkret::ActorId>,
    ) -> Result<String> {
        let queue_key = MessageChannel::configured(&self.inner.config, app_channel)?
            .queue_key("portal_strand")?;
        self.inner
            .queue
            .run(&queue_key, || {
                let store = self.store.clone();
                let config = self.inner.config.clone();
                let devices = self.managed_devices.clone();
                let actor = actor.cloned();
                let app_channel = app_channel.to_owned();
                let realm_id = realm_id.to_owned();
                async move {
                    // §10.1 step 1: the persisted location ↔ (realm_id, strand_id)
                    // mapping.
                    let row = store
                        .clone()
                        .portal_for_channel_async(app_channel.clone())
                        .await?;
                    let alias = row.as_ref().and_then(|row| row.portal_alias.clone());
                    if let Some(row) = row
                        && row.arkret_realm_id == realm_id
                        && let Some(strand_id) = row
                            .portal_strand_id
                            .filter(|strand_id| !strand_id.trim().is_empty())
                    {
                        return Ok::<String, BridgeError>(strand_id);
                    }
                    let location = portal_location_ref(&config, &app_channel);
                    let realm = RealmId::new(realm_id.clone())?;
                    let actor = match actor {
                        Some(actor) => actor,
                        None => devices.gateway_for_realm(&realm).await?,
                    };
                    // §10.1 step 2: look for an existing portal strand.
                    let strand_id = match devices
                        .find_portal_strand(&actor, &realm, &location)
                        .await?
                    {
                        Some(strand_id) => strand_id,
                        // §10.1 step 3: create it.
                        None => {
                            let scope = arkret::ScopeRef::Realm {
                                realm_id: realm.clone(),
                            };
                            let title = alias
                                .as_deref()
                                .filter(|title| !title.trim().is_empty())
                                .unwrap_or(&app_channel);
                            devices
                                .submit_portal_strand(&actor, &scope, title, &location)
                                .await?;
                            // A concurrent creator can precede our own accepted create.
                            devices
                                .find_portal_strand(&actor, &realm, &location)
                                .await?
                                .ok_or_else(|| {
                                    BridgeError::Arkret(
                                        "accepted portal create is absent from verified history"
                                            .into(),
                                    )
                                })?
                        }
                    }
                    .to_string();
                    store
                        .set_channel_portal_strand_async(
                            app_channel,
                            realm.to_string(),
                            strand_id.clone(),
                        )
                        .await?;
                    Ok(strand_id)
                }
            })
            .await
    }

    /// The metrics `bridge` label for this context (the configured bridge id).
    fn metrics_bridge_label(&self) -> &str {
        &self.inner.config.bridge.bridge_id
    }

    /// Record the outcome of one bridged message flow for `/metrics`.
    fn record_message_metric(&self, direction: MessageDirection, result: &Result<impl Sized>) {
        let label = if result.is_ok() { "ok" } else { "error" };
        record_bridge_message(self.metrics_bridge_label(), direction, label);
    }

    /// Submit an inbound text message as a `ak.message.create` event.
    pub async fn submit_app_message(&self, msg: InboundAppMessage) -> Result<String> {
        let content = text_content_block(&msg.body)?;
        let result = self.submit_content(&msg, content, None).await;
        self.record_message_metric(MessageDirection::Inbound, &result);
        result
    }

    async fn ghost_for_sender(
        &self,
        realm: &RealmId,
        user: &str,
    ) -> Result<arkret_wire::GhostActorId> {
        let config = &self.inner.config;
        let applet = AppletId::new(config.arkret.applet_id.clone())?;
        let protocol = bridge_protocol(config);
        let tenant = bridge_tenant(config);
        let lookup = || {
            self.store.clone().ghost_actor_for_app_user_async(
                applet.clone(),
                realm.clone(),
                protocol.clone(),
                tenant.clone(),
                user.to_owned(),
            )
        };
        let mapping = if let Some(mapping) = lookup().await? {
            mapping
        } else {
            let provisioned = provision_ghost_actor(
                &self.inner.edge,
                self.store.clone(),
                self.inner.actor_manager.as_ref(),
                applet.clone(),
                realm.clone(),
                arkret_models_applet::GhostExternalTuple {
                    protocol: protocol.clone(),
                    instance_id: tenant.clone(),
                    external_id: user.to_owned(),
                },
            )
            .await?;
            self.store
                .clone()
                .upsert_user_async(
                    applet.clone(),
                    realm.clone(),
                    protocol.clone(),
                    tenant.clone(),
                    user.to_owned(),
                    provisioned.actor_id,
                    provisioned.creation_ref,
                    Some(provisioned.display_name),
                )
                .await?;
            lookup()
                .await?
                .ok_or_else(|| BridgeError::Database("Ghost mapping was not persisted".into()))?
        };
        if &mapping.arkret_actor_id.realm_ghost_id().realm_id != realm {
            return Err(BridgeError::App(
                "Ghost mapping belongs to another Realm".into(),
            ));
        }
        Ok(mapping.arkret_actor_id)
    }

    /// Replay windows may see several independent emoji deltas in one
    /// delivery. Keep the same partitioning as the durable publication.
    pub fn change_replay_key(&self, change: &InboundAppChange, delivery_id: &str) -> String {
        let (action, key) = match &change.change {
            AppMessageChange::Reaction(ReactionChange::Add(emoji)) => ("add", emoji.as_str()),
            AppMessageChange::Reaction(ReactionChange::Remove(emoji)) => ("remove", emoji.as_str()),
            AppMessageChange::SetReaction(_) => ("set", ""),
            AppMessageChange::Revise(_) => ("revise", ""),
            AppMessageChange::Redact(_) => ("redact", ""),
        };
        let bytes = serde_json::to_vec(&(
            bridge_protocol(&self.inner.config),
            bridge_tenant(&self.inner.config),
            &change.app_channel,
            &change.app_user,
            &change.app_message_id,
            delivery_id,
            action,
            key,
        ))
        .expect("string coordinates are serializable");
        format!(
            "change/{}",
            arkret_canonical::canonical::sha256_digest(bytes)
        )
    }

    /// Resolve an instance-wide external target when its webhook omits the channel.
    pub async fn channel_for_app_message(&self, target: &str) -> Result<Option<String>> {
        self.store
            .clone()
            .channel_for_app_message(
                bridge_protocol(&self.inner.config),
                bridge_tenant(&self.inner.config),
                target.to_owned(),
            )
            .await
    }

    pub async fn submit_app_change(&self, change: InboundAppChange) -> Result<AppChangeOutcome> {
        let delivery = match &change.source_event_id {
            Some(source) => source.clone(),
            None if matches!(&change.change, AppMessageChange::Redact(_)) => {
                change.app_message_id.clone()
            }
            None => return Err(BridgeError::App("missing external change identity".into())),
        };
        self.submit_app_change_delivery(change, &delivery).await
    }

    /// Keep a transport retry key separate from optional signed provenance.
    /// All mutations serialize with creates on the same channel.
    pub async fn submit_app_change_delivery(
        &self,
        change: InboundAppChange,
        delivery_id: &str,
    ) -> Result<AppChangeOutcome> {
        if let AppMessageChange::Redact(reason) = &change.change {
            if reason.redaction_reason().is_none() {
                return Ok(AppChangeOutcome::Ignored {
                    reason_code: reason.ignored_reason_code(),
                });
            }
        }
        if delivery_id.is_empty()
            || change
                .source_event_id
                .as_deref()
                .is_some_and(|id| id != delivery_id)
        {
            return Err(BridgeError::App("missing external change identity".into()));
        }
        let external_target_event_id = change.app_message_id.clone();
        if external_target_event_id.is_empty() {
            return Err(BridgeError::App(
                "inbound app_message_id is required for change target lookup".into(),
            ));
        }
        let external_actor_id = change.app_user.clone();
        arkret_wire::validate_bounded_non_typed_identifier(&external_actor_id, 256)
            .map_err(|reason| BridgeError::App(reason.into()))?;
        let realm = self
            .store
            .clone()
            .portal_for_channel_async(change.app_channel.clone())
            .await?
            .map(|row| row.arkret_realm_id)
            .ok_or_else(|| {
                BridgeError::App(format!(
                    "channel {} has no realm mapping; cannot forward app change",
                    change.app_channel
                ))
            })?;
        let message_channel = MessageChannel::configured(&self.inner.config, &change.app_channel)?;
        self.inner
            .queue
            .run(&message_channel.queue_key("message")?, || {
                let managed_devices = self.managed_devices.clone();
                let store = self.store.clone();
                let message_channel = message_channel.clone();
                let external_target_event_id = external_target_event_id.clone();
                let external_actor_id = external_actor_id.clone();
                let realm_for_submit = realm.clone();
                let change = change.clone();
                async move {
                    let Some(target_event_id) = store
                        .clone()
                        .event_for_channel_message_target_async(
                            message_channel,
                            realm_for_submit.clone(),
                            external_target_event_id.clone(),
                        )
                        .await?
                    else {
                        return Ok::<AppChangeOutcome, BridgeError>(AppChangeOutcome::Ignored {
                            reason_code: "app_change_unmapped_target",
                        });
                    };
                    let realm = RealmId::new(realm_for_submit.clone())?;
                    let ghost = self.ghost_for_sender(&realm, &external_actor_id).await?;
                    let gateway_actor = managed_devices.gateway_for_realm(&realm).await?;
                    let scope = arkret::ScopeRef::Realm { realm_id: realm };
                    let origin = external_ref_for_change(&self.inner.config, &change)?;
                    let target = || {
                        arkret_wire::EventId::new(target_event_id.clone())
                            .map(|id| MessageId::from_event_id(&id))
                    };
                    let event_id = match change.change {
                        AppMessageChange::Redact(reason) => {
                            let payload =
                                redaction_payload_for_app_delete(&target_event_id, reason)?
                                    .expect("redaction reason checked before queue submission");
                            managed_devices
                                .submit_ghost_redaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    payload,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                        }
                        AppMessageChange::Revise(body) => {
                            let payload = arkret::MessageRevisePayload {
                                message_id: target()?,
                                content: Some(text_content_block(&body)?),
                                track_name: None,
                                encrypted_content: None,
                                metadata: None,
                                encrypted_metadata: None,
                                reason: None,
                                participant_authority_digest: None,
                                audience_revision: None,
                            };
                            managed_devices
                                .submit_ghost_revision(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    payload,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                        }
                        AppMessageChange::SetReaction(desired) => {
                            let Some(id) = managed_devices
                                .submit_ghost_single_reaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    target()?,
                                    desired,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                            else {
                                return Ok(AppChangeOutcome::Ignored {
                                    reason_code: "app_reaction_unchanged",
                                });
                            };
                            id
                        }
                        AppMessageChange::Reaction(reaction) => {
                            managed_devices
                                .submit_ghost_reaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    target()?,
                                    reaction,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                        }
                    };
                    Ok(AppChangeOutcome::Submitted {
                        event_id,
                        target_event_id,
                    })
                }
            })
            .await
    }

    /// Shared submit path: resolve the portal `(realm_id, strand_id)`, assemble
    /// the spec `message_create_payload`, attach provenance, submit on the
    /// per-channel serial queue, and record the message mapping.
    async fn submit_content(
        &self,
        msg: &InboundAppMessage,
        content: ContentBlock,
        media: Option<(Vec<u8>, String, Option<String>)>,
    ) -> Result<String> {
        let external_event_id = msg.app_message_id.clone();
        if external_event_id.is_empty() {
            return Err(BridgeError::App(
                "inbound app_message_id is required for external event deduplication".into(),
            ));
        }

        let realm = self
            .store
            .clone()
            .portal_for_channel_async(msg.app_channel.clone())
            .await?
            .map(|row| row.arkret_realm_id)
            .ok_or_else(|| {
                BridgeError::App(format!(
                    "channel {} has no realm mapping; create an explicit channel-realm mapping",
                    msg.app_channel
                ))
            })?;
        let external_user_id = msg.app_user.clone();
        arkret_wire::validate_bounded_non_typed_identifier(&external_user_id, 256)
            .map_err(|reason| BridgeError::App(reason.into()))?;

        let message_channel = MessageChannel::configured(&self.inner.config, &msg.app_channel)?;
        let event_id = self
            .inner
            .queue
            .run(&message_channel.queue_key("message")?, || {
                let managed_devices = self.managed_devices.clone();
                let store = self.store.clone();
                let external_ref = external_ref_for_message(&self.inner.config, msg);
                let message_channel = message_channel.clone();
                let external_event_id = external_event_id.clone();
                let external_user_id = external_user_id.clone();
                let realm_for_submit = realm.clone();
                let realm_for_record = realm.clone();
                async move {
                    if let Some(existing_event_id) = store
                        .clone()
                        .event_for_channel_message_async(
                            message_channel.clone(),
                            external_event_id.clone(),
                            external_user_id.clone(),
                        )
                        .await?
                    {
                        return Ok::<String, BridgeError>(existing_event_id);
                    }
                    let external_ref = external_ref?;
                    let realm = RealmId::new(realm_for_submit.clone())?;
                    let ghost = self.ghost_for_sender(&realm, &external_user_id).await?;
                    let gateway_actor = managed_devices.gateway_for_realm(&realm).await?;
                    // Resolve custody first: first contact must not depend on
                    // a Service identity being able to read native history.
                    let strand_id = self
                        .ensure_portal_strand_for_actor(
                            &msg.app_channel,
                            &realm_for_submit,
                            Some(&gateway_actor),
                        )
                        .await?;
                    let scope = arkret::ScopeRef::Realm { realm_id: realm };
                    let (content, blob_refs) = if let Some((bytes, mime, filename)) = media {
                        let descriptor = managed_devices
                            .upload_attachment(
                                &gateway_actor,
                                &scope,
                                &serde_json::to_string(&(&ghost, &external_ref))?,
                                &bytes,
                                &mime,
                            )
                            .await?;
                        let reference = descriptor.blob_ref().to_string();
                        let attachment = Attachment {
                            blob_ref: reference.clone(),
                            media_type: Some(mime),
                            filename,
                            size: Some(bytes.len() as u64),
                            caption: content.body.clone(),
                            plaintext: None,
                        };
                        let mut block = media_content_block(&attachment)?;
                        block.extra.insert(
                            "attachments".into(),
                            serde_json::to_value(vec![descriptor])?,
                        );
                        (block, vec![reference])
                    } else {
                        (content, Vec::new())
                    };
                    let payload =
                        content::build_message_create_payload(&strand_id, content, blob_refs)?;
                    let event_id = managed_devices
                        .submit_ghost_message(
                            &gateway_actor,
                            &ghost,
                            &scope,
                            payload,
                            external_ref,
                            &external_event_id,
                        )
                        .await?;
                    store
                        .record_message_async(
                            message_channel,
                            external_event_id,
                            external_user_id,
                            event_id.clone(),
                            realm_for_record,
                        )
                        .await?;
                    Ok::<String, BridgeError>(event_id)
                }
            })
            .await?;
        Ok(event_id)
    }
}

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

/// Send an outbound vendor API request, parse the JSON response, apply the
/// vendor-specific success predicate, and wrap every failure as
/// `BridgeError::App` with the message sensitive-value-redacted.
///
/// This collapses the `send → .json::<Value>() → success check → redacted error`
/// skeleton shared by the HTTP outbound bridges (Slack `ok==true`, Feishu/WeChat
/// `code/errcode==0`, Zulip `result=="success"`, …). The per-bridge differences
/// — the success flag key and the path the caller reads the message id from —
/// stay with the caller: `is_success` expresses the success rule, and the caller
/// extracts the id from the returned [`Value`]. `label` names the call for error
/// messages (e.g. `"Slack chat.postMessage"`).
pub async fn send_json_expect(
    request: reqwest::RequestBuilder,
    label: &str,
    is_success: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let body = send_json_expect_status(request, label).await?;
    if !is_success(&body) {
        return Err(BridgeError::App(format!(
            "{label} did not acknowledge the request"
        )));
    }
    Ok(body)
}

/// Keep credentials and arbitrary vendor response bodies out of audit records.
pub async fn send_json_expect_status(
    request: reqwest::RequestBuilder,
    label: &str,
) -> Result<Value> {
    send_json_accept_status(request, label, |_, _| false).await
}

/// Decode a platform-specific acknowledgement (for example, a duplicate
/// request with a matching vendor acceptance header) with the same size cap.
pub async fn send_json_accept_status(
    request: reqwest::RequestBuilder,
    label: &str,
    accept: impl Fn(reqwest::StatusCode, &reqwest::header::HeaderMap) -> bool,
) -> Result<Value> {
    let response = request.send().await.map_err(|e| {
        let detail = format!(
            "{label} request failed: {}",
            e.status().map_or_else(
                || "transport error".to_string(),
                |status| status.to_string()
            )
        );
        if e.is_connect() {
            BridgeError::NotSent(detail)
        } else if e.is_builder() {
            BridgeError::Rejected(detail)
        } else {
            BridgeError::Runtime(detail)
        }
    })?;
    let status = response.status();
    let accepted = status.is_success() || accept(status, response.headers());
    // A refusal is already conclusive, even if reading its diagnostic
    // body would fail. Do not wait on that body or log vendor payloads.
    if !accepted {
        return Err(vendor_http_error(
            status.as_u16(),
            format!("{label} failed status={status}"),
        ));
    }
    let mut response = response;
    const MAX_BYTES: usize = 1024 * 1024;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        BridgeError::Runtime(format!("{label} response interrupted (status={status})"))
    })? {
        if chunk.len() > MAX_BYTES - bytes.len() {
            return Err(BridgeError::Schema(format!(
                "{label} JSON response exceeds {MAX_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        BridgeError::Schema(format!("{label} invalid JSON response (status={status})"))
    })
}

/// Preserve transient delivery failures for the next worker attempt.
pub fn vendor_http_error(status: u16, detail: String) -> BridgeError {
    match status {
        401 => BridgeError::Authentication,
        408 => BridgeError::NotSent(detail),
        429 => BridgeError::RateLimited,
        400..=499 => BridgeError::Rejected(detail),
        500..=599 => BridgeError::Runtime(detail),
        _ => BridgeError::App(detail),
    }
}

#[async_trait]
pub trait MessageBridge: Send + Sync + 'static {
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

impl<M: MessageBridge> MessageAdapter<M> {
    async fn apply_outbound_capability_guard(
        &self,
        realm_id: &str,
        event_id: &str,
        out: &mut OutboundAppMessage,
    ) {
        if self.user.capabilities().outbound_native_attachments {
            return;
        }
        let Some(downgrade) = out.downgrade_attachment_to_text() else {
            return;
        };
        tracing::warn!(
            bridge = self.user.name(),
            realm = %realm_id,
            app_channel = %out.app_channel.as_str(),
            attachment_blob_ref = %downgrade.blob_ref.as_str(),
            attachment_filename = downgrade.filename.as_deref().unwrap_or("<none>"),
            attachment_media_type = downgrade.media_type.as_deref().unwrap_or("<unknown>"),
            attachment_size_bytes = ?downgrade.size,
            "outbound attachment downgraded to text because bridge lacks native attachment capability"
        );
        let error = BridgeError::App(downgrade.audit_message());
        self.ctx
            .report_outbound_bridge_error(realm_id, &out.app_channel, event_id, &error, false)
            .await;
    }
}

impl<M: MessageBridge> MessageAdapter<M> {
    async fn handle_content(
        &self,
        recipient: &runtime::managed_device::NativeContentRecipient,
        native: &runtime::managed_device::NativeContent,
    ) -> Result<()> {
        let event = &native.original().event;
        let arkret::ScopeRef::Realm { realm_id } = &event.scope_ref else {
            return Ok(());
        };
        let realm = realm_id;
        let realm_id = realm.to_string();
        let Some(channel_realm) = self
            .ctx
            .store
            .clone()
            .channel_for_realm_async(realm_id.clone())
            .await?
        else {
            return Ok(());
        };
        if self.ctx.managed_devices.gateway_for_realm(realm).await? != *recipient.actor_id() {
            // Other locally managed Bots have independent private streams.
            return Ok(());
        }
        let channel = channel_realm.app_channel_id.clone();
        let message_channel = MessageChannel::configured(&self.ctx.core().config, &channel)?;
        // Loop prevention: skip events this bridge itself submitted (app ->
        // arkret), which the server echoes back. Only signature-covered fields
        // are consulted for Service events. Native Device publications are
        // recognized from their exact frozen local originals before decryption
        // by the native stream consumer, including mapping-write races.
        let service_actor =
            arkret::ActorId::service(self.ctx.core().edge.service_actor_id().clone());
        if event.executed_by.as_ref() == Some(&service_actor) {
            return Ok(());
        }
        if event.actor_id == service_actor {
            return Ok(());
        }
        if event.kind != EventKind::MessageCreate {
            let target = match event.kind {
                EventKind::MessageRedact => {
                    if messaging_bridge_config(&self.ctx.core().config)?.disable_deletion_forwarding
                    {
                        return Ok(());
                    }
                    event.as_message_redact()?.message_id
                }
                EventKind::MessageRevise => event.as_message_revise()?.message_id,
                EventKind::ReactionAdd => MessageId::new(event.as_reaction_add()?.target_ref)?,
                EventKind::ReactionRemove => {
                    MessageId::new(event.as_reaction_remove()?.target_ref)?
                }
                _ => return Ok(()),
            };
            let Some(mapping) = self
                .ctx
                .store
                .clone()
                .app_message_for_event_async(
                    message_channel,
                    realm_id.clone(),
                    target.event_id().to_string(),
                )
                .await?
            else {
                return Ok(());
            };
            let id = &mapping.app_message_id;
            let result = match event.kind {
                EventKind::MessageRedact => {
                    self.user
                        .redact_in_app(self.ctx.clone(), &channel, id)
                        .await
                }
                EventKind::MessageRevise => {
                    let Some(body) = native.revised_body() else {
                        return Ok(());
                    };
                    let msg = OutboundAppMessage {
                        event_id: event.event_id.to_string(),
                        app_channel: channel.clone(),
                        sender_display: sender_display_for_event(
                            self.ctx.store.clone(),
                            event.actor_id.clone(),
                            event.executed_by.clone(),
                        )
                        .await?,
                        body: body.to_owned(),
                        attachment: None,
                    };
                    self.user.revise_in_app(self.ctx.clone(), id, msg).await
                }
                _ => {
                    match recipient
                        .reaction_change(native, self.user.single_reaction_per_message())
                        .await
                    {
                        Ok(Some(change)) => {
                            self.user
                                .react_in_app(self.ctx.clone(), &channel, id, change)
                                .await
                        }
                        Ok(None) => return Ok(()),
                        Err(error) => Err(error),
                    }
                }
            };
            if let Err(error) = &result {
                if !error.is_retriable() {
                    // A deterministic vendor refusal must have a durable
                    // admin-visible outcome before it can leave the queue.
                    return self
                        .ctx
                        .emit_outbound_bridge_error(
                            &realm_id,
                            &channel,
                            event.event_id.as_str(),
                            error,
                            false,
                        )
                        .await;
                }
                self.ctx
                    .report_outbound_bridge_error(
                        &realm_id,
                        &channel,
                        event.event_id.as_str(),
                        error,
                        error.is_retriable(),
                    )
                    .await;
            }
            return result;
        }
        let event_id = event.event_id.to_string();
        if self
            .ctx
            .store
            .clone()
            .app_message_for_event_async(
                message_channel.clone(),
                realm_id.clone(),
                event_id.clone(),
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
        // §10.1: the external location maps to (realm_id, strand_id), not the
        // bare realm — only messages on the portal strand cross the bridge.
        let portal_strand = match channel_realm
            .portal_strand_id
            .filter(|f| !f.trim().is_empty())
        {
            Some(strand_id) => strand_id,
            None => self.ctx.ensure_portal_strand(&channel, &realm_id).await?,
        };
        let payload = native
            .message()
            .ok_or_else(|| BridgeError::Arkret("verified native message body is absent".into()))?;
        if extract_strand_id(payload) != Some(portal_strand.as_str()) {
            tracing::debug!(
                realm = %realm_id,
                portal_strand = %portal_strand,
                "message is not on the portal strand, dropping"
            );
            return Ok(());
        }
        let body = extract_plain_body(payload)?;
        let mut attachment = extract_attachment(payload)?;
        if self.user.capabilities().outbound_native_attachments
            && let Some(attachment) = &mut attachment
        {
            attachment.plaintext = Some(
                native
                    .attachment_bytes(&attachment.blob_ref)
                    .ok_or_else(|| {
                        BridgeError::App("attachment has no verified local plaintext".into())
                    })?
                    .to_vec(),
            );
        }
        let sender_display = sender_display_for_event(
            self.ctx.store.clone(),
            event.actor_id.clone(),
            event.executed_by.clone(),
        )
        .await?;
        let mut out = OutboundAppMessage {
            event_id: event.event_id.to_string(),
            app_channel: channel.clone(),
            sender_display,
            body,
            attachment,
        };
        self.apply_outbound_capability_guard(&realm_id, &event_id, &mut out)
            .await;
        use store::Claim;
        let store = &self.ctx.store;
        let claim = store
            .claim_outbound(
                &message_channel,
                &event_id,
                &realm_id,
                &event.actor_id.to_string(),
            )
            .await?;
        let decision = match claim {
            Claim::Send(attempt) => {
                let result = tokio::time::timeout(
                    store::SEND_TIMEOUT,
                    self.user.send_to_app(self.ctx.clone(), out),
                )
                .await
                .unwrap_or_else(|_| Err(BridgeError::Runtime("outbound send timed out".into())));
                let (state, receipt, decision) = match result {
                    Ok(sent) if sent.app_message_id.trim().is_empty() => {
                        ("unmapped", None, Claim::Unmapped)
                    }
                    Ok(sent) => (
                        "accepted",
                        Some(sent.app_message_id.clone()),
                        Claim::Accepted(sent.app_message_id),
                    ),
                    Err(error @ (BridgeError::NotSent(_) | BridgeError::RateLimited)) => {
                        store
                            .complete_outbound(&message_channel, &event_id, attempt, "retry", None)
                            .await?;
                        self.ctx
                            .report_outbound_bridge_error(
                                &realm_id, &channel, &event_id, &error, true,
                            )
                            .await;
                        return Err(error);
                    }
                    Err(BridgeError::Authentication) => {
                        ("authentication", None, Claim::Authentication)
                    }
                    Err(BridgeError::Rejected(_) | BridgeError::Config(_)) => {
                        ("rejected", None, Claim::Rejected)
                    }
                    Err(_) => ("unknown", None, Claim::Unknown),
                };
                store
                    .complete_outbound(
                        &message_channel,
                        &event_id,
                        attempt,
                        state,
                        receipt.as_deref(),
                    )
                    .await?;
                decision
            }
            saved => saved,
        };
        let app_message_id = match decision {
            Claim::Accepted(id) => id,
            // Some vendors acknowledge successful delivery without exposing a
            // message ID. Preserve that receipt without fabricating a mapping.
            Claim::Unmapped => {
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "ok",
                );
                return Ok(());
            }
            Claim::Rejected | Claim::Authentication | Claim::Unknown => {
                let error = if matches!(decision, Claim::Authentication) {
                    BridgeError::Authentication
                } else if matches!(decision, Claim::Rejected) {
                    BridgeError::Rejected("vendor rejected outbound message".into())
                } else {
                    tracing::error!(%event_id,%channel,"outbound receipt requires reconciliation");
                    BridgeError::DeliveryUnknown
                };
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "error",
                );
                return self
                    .ctx
                    .emit_outbound_bridge_error(&realm_id, &channel, &event_id, &error, false)
                    .await;
            }
            Claim::Send(_) => unreachable!(),
        };
        self.ctx
            .store
            .clone()
            .record_message_async(
                message_channel,
                app_message_id,
                event.actor_id.to_string(),
                event.event_id.to_string(),
                realm_id,
            )
            .await
            .inspect_err(|_| {
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "error",
                )
            })?;
        record_bridge_message(
            &self.ctx.core().config.bridge.bridge_id,
            MessageDirection::Outbound,
            "ok",
        );
        Ok(())
    }
}

async fn sender_display_for_event(
    store: Arc<MessageStore>,
    actor_id: arkret::ActorId,
    executed_by: Option<arkret::ActorId>,
) -> Result<String> {
    let actor_id_text = actor_id.to_string();
    let actor_json = arkret::canonical::canonical_json_string(&actor_id)?;
    let mut display = match store.user_by_actor_json_async(actor_json).await? {
        Some(row) => row
            .display_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(row.external_user_id),
        None => actor_id_text,
    };
    if let Some(executed_by) = executed_by
        && executed_by != actor_id
    {
        display = format!("{display} via {executed_by}");
    }
    Ok(display)
}

#[async_trait]
impl<M: MessageBridge> BridgeApp for MessageAdapter<M> {
    fn native_attachments(&self) -> bool {
        self.user.capabilities().outbound_native_attachments
    }
    fn name(&self) -> &str {
        self.user.name()
    }

    async fn run(self: Arc<Self>, _ctx: Arc<BridgeContext>) -> Result<()> {
        self.user.clone().run(self.ctx.clone()).await
    }

    async fn on_native_content(
        &self,
        _ctx: Arc<BridgeContext>,
        recipient: &runtime::managed_device::NativeContentRecipient,
        content: &runtime::managed_device::NativeContent,
    ) -> Result<()> {
        self.handle_content(recipient, content).await
    }

    fn webhook_router(self: Arc<Self>, _ctx: Arc<BridgeContext>) -> Result<Option<salvo::Router>> {
        self.user.clone().webhook_router(self.ctx.clone())
    }
}

pub async fn run_message_bridge<M, F>(config: runtime::Config, factory: F) -> Result<()>
where
    M: MessageBridge,
    F: FnOnce(Arc<MessageContext>) -> Result<M>,
{
    runtime::run_bridge(config, move |core_ctx: Arc<BridgeContext>| {
        let store = Arc::new(MessageStore::new(core_ctx.db.clone())?);
        let messaging_config = messaging_config(&core_ctx.config)?;
        // Apply any static channel↔realm mappings from configuration so a bridge
        // is operable out of the box without hand-written SQL.
        for mapping in &messaging_config.mappings {
            store.upsert_channel_realm(
                &mapping.app_channel,
                &mapping.realm_id,
                mapping.alias.as_deref(),
            )?;
        }
        // Install DB-backed actor/realm resolution before the web service starts.
        core_ctx.set_resolver(Arc::new(MessageResolver {
            store: store.clone(),
        }));
        let ctx = Arc::new(MessageContext::new(core_ctx, store)?);
        let user = Arc::new(factory(ctx.clone())?);
        Ok(MessageAdapter { user, ctx })
    })
    .await
}

/// Unified executable entry point for message-bridge binaries.
///
/// Factors out the per-bridge `main.rs` boilerplate: CLI parsing (a single
/// `--config` flag), [`runtime::Config::load`], logging init, strongly typed
/// `config.app` deserialization into `C`, and [`run_message_bridge`]. A bridge
/// binary reduces to its `AppConfig` definition plus a factory closure:
///
/// ```ignore
/// #[derive(serde::Deserialize)]
/// struct AppConfig { bot_token: String }
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     arkret_bridge_messaging::bridge_main("arkret <-> Example bridge", |app: AppConfig, _ctx| {
///         Ok(ExampleApp::new(app.bot_token))
///     })
///     .await
/// }
/// ```
pub async fn bridge_main<C, M, F>(about: &str, factory: F) -> anyhow::Result<()>
where
    C: serde::de::DeserializeOwned,
    M: MessageBridge,
    F: FnOnce(C, Arc<MessageContext>) -> Result<M>,
{
    // Use the invoked binary name (e.g. `arkret-bridge-slack`) for help/version
    // output instead of hardcoding one shared name here.
    let bin_name = std::env::args()
        .next()
        .as_deref()
        .map(std::path::Path::new)
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("arkret-bridge")
        .to_owned();
    let matches = clap::Command::new(bin_name)
        .version(env!("CARGO_PKG_VERSION"))
        .about(about.to_owned())
        .arg(
            clap::Arg::new("config")
                .short('c')
                .long("config")
                .value_name("FILE")
                .help("Configuration file path (.yaml)")
                .default_value("config.yaml"),
        )
        .subcommand(
            clap::Command::new("reconcile")
                .about("Resolve one outbound attempt offline using a verified vendor decision")
                .arg(clap::Arg::new("channel").required(true))
                .arg(clap::Arg::new("event").required(true))
                .arg(
                    clap::Arg::new("attempt")
                        .required(true)
                        .value_parser(clap::value_parser!(i64)),
                )
                .arg(
                    clap::Arg::new("receipt")
                        .long("receipt")
                        .value_name("APP_MESSAGE_ID"),
                )
                .arg(
                    clap::Arg::new("rejected")
                        .long("rejected")
                        .action(clap::ArgAction::SetTrue),
                )
                .group(
                    clap::ArgGroup::new("resolution")
                        .args(["receipt", "rejected"])
                        .required(true),
                ),
        )
        .get_matches();
    let config_path = matches
        .get_one::<String>("config")
        .expect("config has a default value");

    let config = runtime::Config::load(config_path)?;
    runtime::logging::init(&config.logging);
    if let Some(args) = matches.subcommand_matches("reconcile") {
        let channel =
            MessageChannel::configured(&config, args.get_one::<String>("channel").unwrap())?;
        let event = args.get_one::<String>("event").unwrap();
        let attempt = *args.get_one::<i64>("attempt").unwrap();
        let receipt = args.get_one::<String>("receipt").map(String::as_str);
        anyhow::ensure!(
            attempt > 0 && !receipt.is_some_and(|r| r.trim().is_empty()),
            "invalid attempt or receipt"
        );
        let store = runtime::run_blocking(move || {
            let db = runtime::db::DatabaseManager::connect(&config.database)?;
            MessageStore::new(Arc::new(db))
        })
        .await?;
        Arc::new(store)
            .reconcile(channel, event, attempt, receipt)
            .await?;
        return Ok(());
    }

    // `config.app` defaults to JSON null when the section is omitted; map that
    // to an empty object so serde reports each missing field by name.
    let app = match config.app.clone() {
        Value::Null => json!({}),
        value => value,
    };
    let app_config: C =
        serde_json::from_value(app).map_err(|e| anyhow::anyhow!("config.app is invalid: {e}"))?;

    run_message_bridge(config, move |ctx| factory(app_config, ctx)).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
