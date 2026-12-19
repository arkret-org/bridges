//! arkret-bridge-imessage executable entry point.

mod imessage;

use serde::Deserialize;

use crate::imessage::IMessageApp;

/// Local BlueBubbles server and dedicated loopback callback.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    gateway_url: String,
    password: String,
    callback_port: u16,
    callback_key: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> iMessage bridge",
    |app: AppConfig, _ctx| {
        IMessageApp::new(
            app.gateway_url,
            app.password,
            app.callback_port,
            app.callback_key,
        )
    }
);
