//! arkret-bridge-dingtalk executable entry point.

#![recursion_limit = "256"]

mod dingtalk;

use serde::Deserialize;

use crate::dingtalk::DingTalkApp;

/// DingTalk enterprise internal app credentials: `app_key`/`app_secret` are
/// used to obtain an access_token; `robot_code` identifies the robot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    app_key: String,
    app_secret: String,
    robot_code: String,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> DingTalk bridge",
    |app: AppConfig, ctx| {
        let cache = ctx.token_cache(&format!("dingtalk:{}", app.app_key));
        Ok(DingTalkApp::new(
            app.app_key,
            app.app_secret,
            app.robot_code,
            cache,
        ))
    }
);
