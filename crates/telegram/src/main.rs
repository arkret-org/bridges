//! arkret-bridge-telegram executable entry point.

mod telegram;

use serde::Deserialize;

use crate::telegram::TelegramApp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// Telegram bot token used by the teloxide long-polling client.
    bot_token: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Telegram bridge",
    |app: AppConfig, _ctx| { Ok(TelegramApp::new(app.bot_token)) }
);
