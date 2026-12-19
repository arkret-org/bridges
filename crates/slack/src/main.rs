//! arkret-bridge-slack executable entry point.

mod slack;

use serde::Deserialize;

use crate::slack::SlackApp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// The `xoxb-` token used to authenticate the Web API (chat.postMessage).
    bot_token: String,
    /// The `xapp-` token used to establish the socket mode connection.
    app_token: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Slack bridge",
    |app: AppConfig, _ctx| { Ok(SlackApp::new(app.bot_token, app.app_token)) }
);
