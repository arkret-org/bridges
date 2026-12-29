//! Configuration loading (YAML). The top-level structure is
//! `bridge` / `arkret` / `database` / `logging` plus a per-adapter `app`
//! section.

use std::fmt;
use std::path::{Path, PathBuf};

use arkret::Did;
use arkret::signatures::PublicKeyMaterial;
use arkret_models_applet::AppletWireNamespaces;
use arkret_wire::DidUrl;
use serde::{Deserialize, Serialize};

use crate::error::{BridgeError, Result};

/// Top-level configuration.
#[derive(Clone, Deserialize)]
pub struct Config {
    pub bridge: BridgeConfig,
    pub arkret: ArkretConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Each app adapter's own configuration section (`auth`, tokens, etc.),
    /// kept as raw JSON and `deserialize`d into a strong type by the specific
    /// bridge.
    #[serde(default)]
    pub app: serde_json::Value,
    /// Product-layer extensions retained without giving the generic runtime
    /// ownership of their semantics.
    #[serde(default, flatten)]
    pub extensions: serde_json::Map<String, serde_json::Value>,
}

/// The bridge's own general configuration.
#[derive(Clone, Debug, Deserialize)]
pub struct BridgeConfig {
    /// The bridge identifier (e.g. `discord`), used for applet_id / namespace
    /// prefixes.
    pub bridge_id: String,
    /// Stable upstream instance identifier. Required by messaging adapters.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Public webhook listen port. The webhook plane (`/webhooks/*`, plus the
    /// Teams Bot Framework `/api/messages`) binds here; it must be reachable by
    /// the external platforms that call back into the bridge.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Public webhook bind address. Defaults to `0.0.0.0` because this plane is
    /// expected to face the platform callbacks (behind a reverse proxy).
    #[serde(default = "default_webhook_bind")]
    pub webhook_bind: String,
    /// Station-facing Applet protocol listener. Defaults to port + 1000.
    #[serde(default)]
    pub admin_port: Option<u16>,
    /// Internal bind address for the applet protocol plane.
    /// Defaults to `127.0.0.1` (loopback) so these planes are not reachable from
    /// the public network unless an operator explicitly opens them.
    #[serde(default = "default_admin_bind")]
    pub admin_bind: String,
    /// Health, metrics and operator commands are always loopback-only.
    #[serde(default)]
    pub ops_port: Option<u16>,
    /// Per-source-IP rate limiting on the public webhook plane. Enabled by
    /// default with a deliberately generous quota; disable or widen it when a
    /// fronting reverse proxy already rate-limits, or when a platform's
    /// redelivery storms arrive from few source IPs.
    #[serde(default)]
    pub webhook_rate_limit: WebhookRateLimitConfig,
    /// Product-layer bridge extensions retained for the owning adapter layer.
    #[serde(default, flatten)]
    pub extensions: serde_json::Map<String, serde_json::Value>,
}

/// Per-source-IP rate limit settings for the public webhook plane.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRateLimitConfig {
    /// Master switch; `true` by default ("isolated by default" extends to
    /// "rate-limited by default").
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
    /// Requests allowed per source IP per window. The default (600/min, i.e. a
    /// sustained 10 rps per IP) is far above any legitimate per-tenant webhook
    /// rate while still bounding a single-source flood.
    #[serde(default = "default_rate_limit_requests")]
    pub max_request_count: usize,
    /// Window length in seconds.
    #[serde(default = "default_rate_limit_window_secs")]
    pub window_secs: u16,
    #[cfg(feature = "runtime")]
    #[serde(default)]
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl Default for WebhookRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: default_rate_limit_enabled(),
            max_request_count: default_rate_limit_requests(),
            window_secs: default_rate_limit_window_secs(),
            #[cfg(feature = "runtime")]
            trusted_proxies: Vec::new(),
        }
    }
}

fn default_rate_limit_enabled() -> bool {
    true
}
fn default_rate_limit_requests() -> usize {
    600
}
fn default_rate_limit_window_secs() -> u16 {
    60
}

fn listener_addr(bind: &str, port: u16) -> String {
    if let Ok(ip) = bind.parse::<std::net::IpAddr>() {
        std::net::SocketAddr::new(ip, port).to_string()
    } else {
        format!("{bind}:{port}")
    }
}

impl BridgeConfig {
    #[cfg(feature = "runtime")]
    pub(crate) fn listener_ports(&self, webhook: bool) -> Result<(u16, u16)> {
        let admin = self
            .admin_port
            .or_else(|| self.port.checked_add(1000))
            .ok_or_else(|| BridgeError::Config("configure bridge.admin_port explicitly".into()))?;
        let ops = self
            .ops_port
            .or_else(|| self.port.checked_add(2000))
            .ok_or_else(|| BridgeError::Config("configure bridge.ops_port explicitly".into()))?;
        if self.admin_bind.trim().is_empty()
            || admin == 0
            || ops == 0
            || admin == ops
            || (webhook
                && (self.webhook_bind.trim().is_empty()
                    || self.port == 0
                    || self.port == admin
                    || self.port == ops))
        {
            return Err(BridgeError::Config(
                "active listeners require a bind address and distinct nonzero ports".into(),
            ));
        }
        let quota = &self.webhook_rate_limit;
        if webhook && quota.enabled && (quota.max_request_count == 0 || quota.window_secs == 0) {
            return Err(BridgeError::Config(
                "enabled webhook limits require positive quota and window".into(),
            ));
        }
        Ok((admin, ops))
    }

    /// The public webhook plane listen address (`webhook_bind:port`).
    pub fn webhook_addr(&self) -> String {
        listener_addr(&self.webhook_bind, self.port)
    }

    /// The effective internal admin/edge port. When `admin_port` is unset it
    /// falls back to `port + 1000` (saturating), keeping the applet protocol
    /// plane on a distinct, predictable internal port so the
    /// default loopback bind does not collide with the public webhook plane.
    pub fn effective_admin_port(&self) -> u16 {
        self.admin_port
            .unwrap_or_else(|| self.port.saturating_add(1000))
    }

    /// The internal admin/edge plane listen address (`admin_bind:admin_port`).
    pub fn admin_addr(&self) -> String {
        listener_addr(&self.admin_bind, self.effective_admin_port())
    }
}

/// arkret protocol-side integration parameters (server URL, service DID,
/// applet id, signing material).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArkretConfig {
    /// The arkret edge/home server base URL (used for events_submit / blob /
    /// directory).
    pub server_url: String,
    /// Public HTTPS management URL bound by the accepted Applet epoch.
    #[serde(default)]
    pub applet_base_url: String,
    /// The service DID of this bridge acting as an Applet.
    pub service_did: Did,
    /// Complete public native history for this Service, exported by its identity
    /// provisioner. HTTP hosts require it; outbound-only embedding may publish
    /// the Service through a separately configured identity host.
    #[serde(default)]
    pub service_resolution: Option<arkret::AuthenticatedServiceResolution>,
    /// Explicitly opt into development mode (`ServiceDescribe.development_mode=true`).
    /// Defaults to `false` so production deployments fail closed without
    /// authenticated `service_resolution`.
    #[serde(default)]
    pub development_mode: bool,
    /// Trust domain advertised by the applet service description.
    pub trust_domain: arkret::TrustDomainId,
    /// This bridge's applet id (`ak:applet:<uuidv7>`).
    pub applet_id: String,
    /// The event signing private key seed (32 bytes, hexadecimal).
    pub signing_key_seed_hex: String,
    /// The signing verification method id (the kid on the DID).
    #[serde(default = "default_kid")]
    pub verification_method_fragment: String,
    /// Bootstrap Station identity for outbound authoring. Inbound signed calls
    /// use the locally accepted source keys and verified Realm governance.
    pub trusted_server_did: Did,
    /// Explicit Station service-ID to domain bindings. The bootstrap Station
    /// and keys pinned under this Bridge's own domain are local unless listed.
    /// A newly discovered governance Station requires a binding here.
    #[serde(default)]
    pub trusted_station_domains:
        std::collections::BTreeMap<arkret::DidCoreId, arkret::TrustDomainId>,
    /// Static DID verification-method public keys accepted for HTTP message
    /// signatures and event envelope proofs on transaction pushes.
    #[serde(default)]
    pub trusted_verification_methods: Vec<TrustedVerificationMethodConfig>,
    /// Exact namespace claims from the installed canonical Applet package.
    /// There is no service-DID-derived fallback: omitting this field is a
    /// startup configuration error.
    pub applet_namespaces: AppletWireNamespaces,
    /// Applet-owned managed-actor identity authoring and key-custody settings.
    /// Messaging bridges require this because a first-seen external user must
    /// be materialized as a real Ghost actor before its Event can be submitted.
    pub managed_actor_authoring: ManagedActorAuthoringConfig,
}

/// Durable Applet-managed actor identity configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActorAuthoringConfig {
    /// Separate 32-byte hexadecimal key for encrypted endpoint custody.
    pub key_encryption_key_hex: String,
    /// Explicit native Device permissions for this host's Realm actors.
    /// Omission leaves Device bootstrap under the host's direct API control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<ManagedDeviceBootstrapConfig>,
    /// One explicitly designated managed gateway per Realm for Ghost delivery.
    /// A designation never substitutes for an accepted channel grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_actors: Vec<arkret_wire::RealmActorId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDeviceBootstrapConfig {
    pub actions: Vec<arkret_wire::CapabilityActionId>,
    pub lifetime_seconds: u64,
    /// Maintain native MLS KeyPackages and consume the Device's scoped Welcome queue.
    #[serde(default)]
    pub mls: bool,
    #[serde(default = "default_key_package_inventory_target")]
    /// Desired single-use inventory; each worker cycle prepares at most twenty.
    pub key_package_inventory_target: usize,
}

impl ManagedDeviceBootstrapConfig {
    #[cfg(feature = "managed-authoring")]
    pub(crate) fn normalized(
        &self,
    ) -> Result<(Vec<arkret_wire::CapabilityActionId>, jiff::SignedDuration)> {
        self.validate()?;
        let seconds = i64::try_from(self.lifetime_seconds).map_err(|_| {
            BridgeError::Config("managed Device lifetime exceeds the clock range".into())
        })?;
        let mut actions = self.actions.clone();
        actions.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        actions.dedup();
        Ok((actions, jiff::SignedDuration::from_secs(seconds)))
    }

    /// Validate shared local host settings before any Device operation starts.
    pub fn validate(&self) -> Result<()> {
        if self.actions.is_empty() || self.lifetime_seconds == 0 {
            return Err(BridgeError::Config(
                "managed Device bootstrap needs explicit actions and a finite lifetime".into(),
            ));
        }
        if self.mls && !(1..=1000).contains(&self.key_package_inventory_target) {
            return Err(BridgeError::Config(
                "MLS inventory target must be 1..=1000".into(),
            ));
        }
        Ok(())
    }
}

fn default_key_package_inventory_target() -> usize {
    8
}

impl ManagedActorAuthoringConfig {
    pub fn key_encryption_key(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(&self.key_encryption_key_hex).map_err(|_| {
            BridgeError::Config(
                "managed_actor_authoring.key_encryption_key_hex must be hexadecimal".into(),
            )
        })?;
        bytes.try_into().map_err(|_| {
            BridgeError::Config(
                "managed_actor_authoring.key_encryption_key_hex must encode exactly 32 bytes"
                    .to_owned(),
            )
        })
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bridge_id", &self.bridge.bridge_id)
            .finish_non_exhaustive()
    }
}

crate::zeroize_on_drop!(ManagedActorAuthoringConfig, key_encryption_key_hex);
crate::zeroize_on_drop!(ArkretConfig, signing_key_seed_hex);

impl fmt::Debug for ManagedActorAuthoringConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedActorAuthoringConfig")
            .field("key_encryption_key_hex", &"<redacted>")
            .field("device", &self.device)
            .field("gateway_actors", &self.gateway_actors)
            .finish()
    }
}

impl ArkretConfig {
    pub(crate) fn station_domain(
        &self,
        station: &arkret::DidCoreId,
    ) -> Result<&arkret::TrustDomainId> {
        if let Some(domain) = self.trusted_station_domains.get(station) {
            return Ok(domain);
        }
        if arkret::project_did_to_core_id(&self.trusted_server_did)? == *station {
            return Ok(&self.trust_domain);
        }
        for pin in &self.trusted_verification_methods {
            let did = arkret::verification_method_did(pin.verification_method.as_str())
                .map_err(|error| BridgeError::Config(error.to_string()))?;
            if arkret::project_did_to_core_id(&did)? == *station {
                return Ok(&self.trust_domain);
            }
        }
        Err(BridgeError::Config(format!(
            "no trusted Station domain for {station}"
        )))
    }

    /// The `#fragment` of the configured signing verification method.
    ///
    /// `verification_method_fragment` is configured as a bare fragment (`#key-1`) of
    /// this Applet service DID. Ghost key custody belongs to the separately
    /// installed Applet-managed authoring provider.
    pub fn verification_method_fragment(&self) -> Result<&str> {
        let (_, fragment) = self
            .verification_method_fragment
            .rsplit_once('#')
            .ok_or_else(|| {
                BridgeError::Config(
                    "verification_method_fragment must contain a #key fragment".to_owned(),
                )
            })?;
        if fragment.trim().is_empty() {
            return Err(BridgeError::Config(
                "verification_method_fragment key fragment must not be empty".to_owned(),
            ));
        }
        Ok(fragment)
    }

    /// The absolute signing DID URL for `actor`.
    ///
    /// `DidUrl` is the wire type for `verification_method`
    /// (`did-usage-and-verification.md` §2.2); a bare DID or a bare `#fragment`
    /// is rejected at construction rather than travelling as a `String`.
    pub fn verification_method_for(&self, actor: &Did) -> Result<DidUrl> {
        let fragment = self.verification_method_fragment()?;
        DidUrl::new(format!("{}#{fragment}", actor.as_str())).map_err(|err| {
            BridgeError::Config(format!(
                "verification_method_fragment does not form a valid DID URL for `{actor}`: {err}"
            ))
        })
    }
}

/// A configured verification method and its Ed25519 public key material.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedVerificationMethodConfig {
    pub verification_method: DidUrl,
    pub public_key: PublicKeyMaterial,
}

impl fmt::Debug for ArkretConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArkretConfig")
            .field("server_url", &self.server_url)
            .field("service_did", &self.service_did)
            .field("development_mode", &self.development_mode)
            .field("trust_domain", &self.trust_domain)
            .field("applet_id", &self.applet_id)
            .field("signing_key_seed_hex", &"<redacted>")
            .field(
                "verification_method_fragment",
                &self.verification_method_fragment,
            )
            .field("trusted_server_did", &self.trusted_server_did)
            .field(
                "trusted_verification_methods",
                &self.trusted_verification_methods,
            )
            .field("applet_namespaces", &self.applet_namespaces)
            .field("managed_actor_authoring", &self.managed_actor_authoring)
            .finish()
    }
}

/// Database configuration. `url` looks like `sqlite://bridge.db` /
/// `postgres://...`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    #[serde(default = "default_db_url")]
    pub url: String,
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("pool_size", &self.pool_size)
            .finish_non_exhaustive()
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_db_url(),
            pool_size: default_pool_size(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

fn default_port() -> u16 {
    9100
}
fn default_webhook_bind() -> String {
    "0.0.0.0".to_owned()
}
fn default_admin_bind() -> String {
    "127.0.0.1".to_owned()
}
fn default_kid() -> String {
    "#key-1".to_owned()
}
fn default_db_url() -> String {
    "sqlite://bridge.db".to_owned()
}
fn default_pool_size() -> u32 {
    8
}
fn default_log_level() -> String {
    "info".to_owned()
}
fn default_log_format() -> String {
    "pretty".to_owned()
}

impl Config {
    /// Load a YAML configuration file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| BridgeError::Config(format!("reading {}: {e}", path.display())))?;
        Self::from_yaml_with_base_dir(&text, path.parent())
    }

    fn from_yaml_with_base_dir(text: &str, base_dir: Option<&Path>) -> Result<Self> {
        let mut value: serde_json::Value = serde_saphyr::from_str(text)
            .map_err(|_| BridgeError::Config("invalid configuration YAML".into()))?;
        resolve_config_references(&mut value, base_dir)?;
        serde_json::from_value(value).map_err(|e| {
            // Only missing-field diagnostics contain exclusively static schema names.
            let reason = e.to_string();
            BridgeError::Config(if reason.starts_with("missing field ") {
                reason
            } else {
                "invalid configuration field or type".into()
            })
        })
    }

    #[cfg(feature = "runtime")]
    pub fn validate_runtime(&self) -> Result<()> {
        let id = &self.bridge.bridge_id;
        if id.trim().is_empty() || id.trim() != id || id.contains("CHANGE_ME") {
            return Err(BridgeError::Config("invalid bridge.bridge_id".into()));
        }
        if self.database.url.trim().is_empty() || self.database.pool_size == 0 {
            return Err(BridgeError::Config(
                "database.url and a positive database.pool_size are required".into(),
            ));
        }
        self.bridge.listener_ports(false)?;
        self.signing_seed()?;
        if self.arkret.managed_actor_authoring.key_encryption_key()? == [0; 32] {
            return Err(BridgeError::Config(
                "managed actor encryption key must not be all-zero".into(),
            ));
        }
        Ok(())
    }

    /// Decode the signing seed into 32 bytes.
    ///
    /// Rejects the all-zero seed: it appears verbatim in the sample configs, so
    /// an operator who copies a sample without changing it would otherwise run
    /// with a publicly predictable signing key.
    pub fn signing_seed(&self) -> Result<[u8; 32]> {
        let bytes = hex_decode(&self.arkret.signing_key_seed_hex).ok_or_else(|| {
            BridgeError::Config("signing_key_seed_hex is not valid hexadecimal".into())
        })?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BridgeError::Config("signing_key_seed_hex must be 32 bytes".into()))?;
        if seed == [0u8; 32] {
            return Err(BridgeError::Config(
                "signing_key_seed_hex must not be all-zero (replace the sample placeholder)".into(),
            ));
        }
        Ok(seed)
    }
}

fn resolve_config_references(value: &mut serde_json::Value, base_dir: Option<&Path>) -> Result<()> {
    match value {
        serde_json::Value::String(s) => {
            *s = resolve_config_string(s, base_dir)?;
        }
        serde_json::Value::Array(items) => {
            for item in items {
                resolve_config_references(item, base_dir)?;
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                resolve_config_references(value, base_dir)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

fn resolve_config_string(value: &str, base_dir: Option<&Path>) -> Result<String> {
    let value = interpolate_env_vars(value)?;
    if let Some(name) = value.strip_prefix("env:") {
        let name = name.trim();
        if name.is_empty() {
            return Err(BridgeError::Config("empty env: reference".to_owned()));
        }
        return std::env::var(name).map_err(|err| {
            BridgeError::Config(format!("environment variable {name} is not set: {err}"))
        });
    }
    if let Some(path) = value.strip_prefix("file:") {
        let path = path.trim();
        if path.is_empty() {
            return Err(BridgeError::Config("empty file: reference".to_owned()));
        }
        let path = resolve_config_file_path(path, base_dir);
        let text = std::fs::read_to_string(&path)
            .map_err(|_| BridgeError::Config("cannot read referenced configuration file".into()))?;
        return Ok(text.trim_end_matches(['\r', '\n']).to_owned());
    }
    Ok(value)
}

fn resolve_config_file_path(path: &str, base_dir: Option<&Path>) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        path
    } else if let Some(base_dir) = base_dir {
        base_dir.join(path)
    } else {
        path
    }
}

fn interpolate_env_vars(value: &str) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find('}') else {
            return Err(BridgeError::Config(
                "unterminated ${...} reference".to_owned(),
            ));
        };
        let name = after_start[..end].trim();
        if name.is_empty() {
            return Err(BridgeError::Config("empty ${...} reference".to_owned()));
        }
        let replacement = std::env::var(name).map_err(|err| {
            BridgeError::Config(format!("environment variable {name} is not set: {err}"))
        })?;
        out.push_str(&replacement);
        rest = &after_start[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    // Operate on bytes (not the str) so multi-byte UTF-8 input cannot panic on a
    // non-char-boundary slice; non-ASCII hex digits simply fail `from_str_radix`.
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_publishers_need_only_the_requested_actions() {
        use arkret_wire::CapabilityActionId as Action;
        for publisher in [Action::MessageCreate, Action::StrandCreate] {
            let actions = vec![publisher];
            let config = ManagedDeviceBootstrapConfig {
                actions,
                lifetime_seconds: 600,
                mls: true,
                key_package_inventory_target: 8,
            };
            config.validate().unwrap();
            assert_eq!(config.actions, [publisher]);
        }
    }

    #[test]
    fn mls_receivers_do_not_acquire_backup_capabilities() {
        let config = ManagedDeviceBootstrapConfig {
            actions: vec![arkret_wire::CapabilityActionId::EventRead],
            lifetime_seconds: 600,
            mls: true,
            key_package_inventory_target: 8,
        };
        config.validate().unwrap();
        assert_eq!(config.actions, [arkret_wire::CapabilityActionId::EventRead]);
    }

    fn minimal_config(extra: &str) -> String {
        format!(
            r##"
bridge:
  bridge_id: test
arkret:
  server_url: "https://example.test"
  service_did: "did:webvh:bridge.example"
  trust_domain: "ak:trust_domain:example.net"
  applet_id: "ak:applet:01904100-0000-7000-8000-000000000001"
  signing_key_seed_hex: "1111111111111111111111111111111111111111111111111111111111111111"
  verification_method_fragment: "#key-1"
  trusted_server_did: "did:webvh:server.example"
  applet_namespaces:
    realms: []
    handles: []
  managed_actor_authoring:
    key_encryption_key_hex: "2222222222222222222222222222222222222222222222222222222222222222"
{extra}
"##
        )
    }

    #[test]
    fn debug_does_not_disclose_app_database_or_signing_credentials() {
        let yaml = minimal_config(
            "app:\n  secret: sensitive\ndatabase:\n  url: postgres://user:sensitive@localhost/db",
        );
        let cfg = Config::from_yaml_with_base_dir(&yaml, None).unwrap();
        let printed = format!("{cfg:?} {:?} {:?}", cfg.database, cfg.arkret);
        for forbidden in ["sensitive", &"11".repeat(32), &"22".repeat(32)] {
            assert!(!printed.contains(forbidden));
        }
    }

    #[test]
    fn unknown_station_cannot_select_a_domain_with_headers() {
        let yaml = minimal_config(
            "  trusted_station_domains:\n    'ak:did_core:webvh:zother': 'ak:trust_domain:other.example'",
        );
        let config = Config::from_yaml_with_base_dir(&yaml, None).unwrap().arkret;
        let other = arkret::DidCoreId::new("ak:did_core:webvh:zother").unwrap();
        assert_eq!(
            config.station_domain(&other).unwrap().as_str(),
            "ak:trust_domain:other.example"
        );
        let unknown = arkret::DidCoreId::new("ak:did_core:webvh:zunknown").unwrap();
        assert!(config.station_domain(&unknown).is_err());
    }

    #[test]
    fn config_resolves_file_references() {
        let path = std::env::temp_dir().join(format!(
            "arkret-bridge-config-secret-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "from-file\n").unwrap();
        let yaml_path = path.to_string_lossy().replace('\\', "/");

        let text = minimal_config(&format!("app:\n  webhook_secret: \"file:{yaml_path}\"\n",));
        let config = Config::from_yaml_with_base_dir(&text, None).unwrap();

        assert_eq!(config.app["webhook_secret"], "from-file");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn config_resolves_env_references_inside_strings() {
        let Some(path) = std::env::var_os("PATH") else {
            return;
        };
        let expected = path.to_string_lossy();
        let text = minimal_config("app:\n  path_copy: \"${PATH}\"\n");
        let config = Config::from_yaml_with_base_dir(&text, None).unwrap();

        assert_eq!(config.app["path_copy"], expected.as_ref());
    }

    #[test]
    fn config_rejects_missing_env_references() {
        let text = minimal_config("app:\n  secret: \"env:ARKRET_BRIDGE_TEST_MISSING_ENV\"\n");
        let err = Config::from_yaml_with_base_dir(&text, None).unwrap_err();

        assert!(format!("{err}").contains("ARKRET_BRIDGE_TEST_MISSING_ENV"));
    }

    #[test]
    fn webhook_rate_limit_config_rejects_misspelled_security_keys() {
        let error = serde_saphyr::from_str::<WebhookRateLimitConfig>(
            "enabled: true\nmax_request: 10\nwindow_secs: 60\n",
        )
        .expect_err("a misspelled rate-limit key must not silently use the default");

        assert!(error.to_string().contains("unknown field `max_request`"));
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn listener_validation_catches_collisions_overflow_and_disabled_planes() {
        let mut b = Config::from_yaml_with_base_dir(&minimal_config(""), None)
            .unwrap()
            .bridge;
        b.webhook_bind = "::1".into();
        assert!(b.webhook_addr().starts_with("[::1]:"));
        b.ops_port = Some(b.port);
        assert!(b.listener_ports(true).is_err());
        assert!(b.listener_ports(false).is_ok());
        b.ops_port = Some(b.effective_admin_port());
        assert!(b.listener_ports(false).is_err());
        b.ops_port = None;
        b.webhook_rate_limit.window_secs = 0;
        assert!(b.listener_ports(true).is_err());
        b.port = u16::MAX;
        assert!(b.listener_ports(false).is_err());
    }

    #[test]
    fn configuration_errors_do_not_echo_yaml_or_typed_values() {
        for raw in [
            "token: [private-token",
            "bridge:\n  bridge_id: test\n  port: private-token",
        ] {
            let err = Config::from_yaml_with_base_dir(raw, None).unwrap_err();
            assert!(!err.to_string().contains("private-token"));
        }
    }

    #[test]
    fn config_requires_explicit_applet_namespaces() {
        let text = minimal_config("").replace(
            "  applet_namespaces:\n    realms: []\n    handles: []\n",
            "",
        );
        let error = Config::from_yaml_with_base_dir(&text, None)
            .expect_err("missing canonical Applet namespaces must fail closed");

        assert!(error.to_string().contains("applet_namespaces"));
    }
}
