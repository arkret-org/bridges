//! arkret-bridge-googlechat executable entry point.

mod googlechat;

use std::sync::Arc;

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

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Google Chat bridge",
    "webhooks/googlechat",
    |app: AppConfig, ctx| {
        let policy = &app.inbound_jwt;
        let valid = match policy.issuer.as_str() {
            "chat@system.gserviceaccount.com" => {
                policy.jwks_url
                    == "https://www.googleapis.com/service_accounts/v1/jwk/chat@system.gserviceaccount.com"
                    && !policy.audience.is_empty()
                    && policy.audience.bytes().all(|b| b.is_ascii_digit())
            }
            "https://accounts.google.com" | "accounts.google.com" => {
                policy.jwks_url == "https://www.googleapis.com/oauth2/v3/certs"
                    && url::Url::parse(&policy.audience).is_ok_and(|uri| {
                        uri.scheme() == "https"
                            && uri.host().is_some()
                            && uri.username().is_empty()
                            && uri.password().is_none()
                            && uri.fragment().is_none()
                    })
            }
            _ => false,
        };
        if !valid || app.service_account_json.token_uri != "https://oauth2.googleapis.com/token" {
            return Err(arkret_bridge_messaging::runtime::BridgeError::Config(
                "Invalid Google Chat issuer, audience, key set or OAuth endpoint".into(),
            ));
        }
        let cache = ctx.token_cache(&format!(
            "googlechat:{}",
            app.service_account_json.client_email
        ));
        Ok(GoogleChatApp::new(
            Box::new(app.service_account_json),
            Arc::new(JwtVerifier::new(app.inbound_jwt, ctx.http.clone())),
            cache,
        ))
    }
);
