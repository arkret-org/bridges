//! arkret-bridge-feishu executable entry point.

mod feishu;

use serde::Deserialize;

use crate::feishu::FeishuApp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    app_id: String,
    app_secret: String,
    /// Event-subscription Verification Token (required, fail closed).
    verification_token: String,
    /// Encrypt Key (required for production). Enables encrypted callback mode so
    /// Feishu signs every delivery with `X-Lark-Signature`; the bridge enforces
    /// per-delivery signature + freshness + replay checks. When unset the webhook
    /// router is not mounted (plaintext callbacks have no per-delivery signature,
    /// so they are refused — fail closed).
    encrypt_key: Option<String>,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Feishu bridge",
    "webhooks/feishu",
    |app: AppConfig, ctx| {
        let cache = ctx.token_cache(&format!("feishu:{}", app.app_id));
        Ok(FeishuApp::new(
            app.app_id,
            app.app_secret,
            app.verification_token,
            app.encrypt_key,
            cache,
        ))
    }
);
