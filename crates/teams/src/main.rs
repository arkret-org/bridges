//! arkret-bridge-teams executable entry point.

mod evidence;
mod teams;

use std::sync::Arc;

use arkret_bridge_messaging::bridge_main;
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    bridge_main(
        "arkret <-> Microsoft Teams bridge",
        |app: AppConfig, ctx| {
            evidence::validate(&app)?;
            let graph_cache = ctx.token_cache(&format!(
                "teams_graph_{}_{}",
                app.app_id, app.graph.tenant_id
            ));
            Ok(TeamsApp::new(
                app.app_id,
                app.app_password,
                app.service_url,
                Arc::new(JwtVerifier::new(app.inbound_jwt, ctx.http.clone())),
                ctx.token_cache("teams_botframework_token"),
                app.graph,
                graph_cache,
            ))
        },
    )
    .await
}
