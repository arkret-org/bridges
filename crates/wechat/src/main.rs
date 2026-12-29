//! arkret-bridge-wechat executable entry point.

mod wechat;

use serde::Deserialize;

use crate::wechat::WechatApp;

/// WeChat Work and Official Accounts both use the bridge-owned canonical
/// `credential_id` / `credential_secret` configuration fields. The adapter
/// maps them to the external API parameter names selected by `agent_id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    credential_id: String,
    credential_secret: String,
    /// WeChat Work requires agent_id to send app messages (Official Account
    /// customer-service messages do not).
    agent_id: Option<i64>,
    /// Callback Token used to verify the inbound `signature` (required, fail closed).
    webhook_token: String,
    /// Required for body authentication on both account types.
    encoding_aes_key: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> WeChat bridge",
    "webhooks/wechat",
    |app: AppConfig, ctx| {
        let cache = ctx.token_cache(&format!("wechat:{}:{:?}", app.credential_id, app.agent_id));
        WechatApp::new(
            app.credential_id,
            app.credential_secret,
            app.agent_id,
            app.webhook_token,
            app.encoding_aes_key,
            cache,
        )
    }
);
