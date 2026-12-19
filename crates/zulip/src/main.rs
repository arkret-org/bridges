//! arkret-bridge-zulip executable entry point.

mod zulip;

use serde::Deserialize;

use crate::zulip::ZulipApp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// Zulip server base URL (trailing slashes are trimmed).
    site: String,
    bot_email: String,
    api_key: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Zulip bridge",
    |app: AppConfig, _ctx| {
        Ok(ZulipApp::new(
            app.site.trim_end_matches('/').to_owned(),
            app.bot_email,
            app.api_key,
        ))
    }
);
