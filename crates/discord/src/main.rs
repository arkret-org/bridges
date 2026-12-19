//! arkret-bridge-discord executable entry point.

mod discord;

use serde::Deserialize;

use crate::discord::DiscordApp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// Discord bot token used by the serenity gateway client.
    bot_token: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Discord bridge",
    |app: AppConfig, _ctx| { Ok(DiscordApp::new(app.bot_token)) }
);
