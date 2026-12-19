//! arkret-bridge-googlechat executable entry point.

mod googlechat;

use std::sync::Arc;

use arkret_bridge_messaging::bridge_main;
use arkret_bridge_messaging::webhook::{JwtAuthConfig, JwtVerifier};
use serde::Deserialize;

use crate::googlechat::{GoogleChatApp, ServiceAccountKey};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    /// Service account key used for auto-refreshing OAuth2 access tokens.
    service_account_json: ServiceAccountKey,
    /// Inbound webhook Bearer JWT verification (issuer/audience/JWKS).
    inbound_jwt: JwtAuthConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    bridge_main("arkret <-> Google Chat bridge", |app: AppConfig, ctx| {
        let policy=&app.inbound_jwt;
        let valid=match policy.issuer.as_str(){
            "chat@system.gserviceaccount.com" => policy.jwks_url=="https://www.googleapis.com/service_accounts/v1/jwk/chat@system.gserviceaccount.com"
                && !policy.audience.is_empty() && policy.audience.bytes().all(|b|b.is_ascii_digit()),
            "https://accounts.google.com"|"accounts.google.com"=> policy.jwks_url=="https://www.googleapis.com/oauth2/v3/certs" && policy.audience.starts_with("https://"),
            _=>false,
        };
        if !valid || app.service_account_json.token_uri!="https://oauth2.googleapis.com/token"{
            return Err(arkret_bridge_messaging::runtime::BridgeError::Config("Invalid Google Chat issuer, audience, key set or OAuth endpoint".into()));
        }
        Ok(GoogleChatApp::new(
            Box::new(app.service_account_json),
            Arc::new(JwtVerifier::new(app.inbound_jwt, ctx.http.clone())),
            ctx.token_cache("googlechat_chat_api_token"),
        ))
    })
    .await
}
