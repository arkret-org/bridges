//! arkret-bridge-line executable entry point.

mod line;

use serde::Deserialize;

use crate::line::LineApp;

/// LINE Messaging API credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// Used to push messages (Bearer).
    channel_access_token: String,
    /// Used for webhook signature verification (inbound onboarding).
    channel_secret: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> LINE bridge",
    "webhooks/line",
    |app: AppConfig, _ctx| { Ok(LineApp::new(app.channel_access_token, app.channel_secret)) }
);
