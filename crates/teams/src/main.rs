//! arkret-bridge-teams executable entry point.

mod evidence;
mod teams;

use std::sync::Arc;

use arkret_bridge_messaging::webhook::{JwtAuthConfig, JwtVerifier};
use serde::Deserialize;

use crate::teams::TeamsApp;

/// Bot Framework application credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    app_id: String,
    app_password: String,
    /// The Bot Framework serviceUrl assembled when sending outbound messages
    /// (e.g. https://smba.trafficmanager.net/...).
    service_url: String,
    /// Inbound webhook Bearer JWT verification (issuer/audience/JWKS).
    inbound_jwt: JwtAuthConfig,
    graph: evidence::GraphConfig,
}

arkret_bridge_messaging::declare_bridge!(
    AppConfig,
    "arkret <-> Microsoft Teams bridge",
    "api/messages",
    |app: AppConfig, ctx| {
        evidence::validate(&app)?;
        let graph_cache = ctx.token_cache(&format!(
            "teams_graph_{}_{}",
            app.app_id, app.graph.tenant_id
        ));
        let cache = ctx.token_cache(&format!("teams-bot:{}", app.app_id));
        Ok(TeamsApp::new(
            app.app_id,
            app.app_password,
            app.service_url,
            Arc::new(JwtVerifier::new(app.inbound_jwt, ctx.http.clone())),
            cache,
            app.graph,
            graph_cache,
        ))
    },
);
