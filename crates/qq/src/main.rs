//! arkret-bridge-qq executable entry point.

mod official;
mod qq;

use serde::Deserialize;

use crate::qq::QqApp;

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum AppConfig {
    Official {
        app_id: String,
        app_secret: String,
    },
    OneBot {
        onebot_url: String,
        access_token: Option<String>,
        signing_secret: String,
    },
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> QQ bridge",
    "webhooks/qq",
    |app: AppConfig, ctx| {
        let config = &ctx.core().config.bridge;
        match app {
            AppConfig::Official { app_id, app_secret }
                if config.bridge_id == "qq-official"
                    && config.tenant_id.as_deref() == Some(app_id.as_str()) =>
            {
                Ok(QqApp::Official(official::Official::new(
                    &ctx, app_id, app_secret,
                )?))
            }
            AppConfig::OneBot {
                onebot_url,
                access_token,
                signing_secret,
            } if config.bridge_id == "qq" => Ok(QqApp::OneBot(qq::OneBot::new(
                onebot_url,
                access_token,
                signing_secret,
            )?)),
            _ => Err(arkret_bridge_messaging::runtime::BridgeError::Config(
                "QQ official requires bridge_id qq-official and tenant_id app_id; OneBot uses qq"
                    .into(),
            )),
        }
    }
);
