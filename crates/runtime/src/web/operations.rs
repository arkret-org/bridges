use super::*;

/// Start the web service and run it blocking. `extra` is each app adapter's
/// webhook routes (optional).
#[cfg(feature = "runtime")]
pub async fn serve(
    ctx: Arc<BridgeContext>,
    extra: Option<Router>,
    internal: Option<Router>,
) -> Result<()> {
    prometheus_handle()
        .map_err(|err| BridgeError::Runtime(format!("metrics recorder init failed: {err}")))?;
    counter!(
        "arkret_bridge_runtime_starts_total",
        "bridge_id" => ctx.config.bridge.bridge_id.clone()
    )
    .increment(1);

    // The inbound path carries no DID resolver at all: `DidAuthority` owns the
    // accepted-binding store and nothing else. The trusted server's
    // HTTP-signature keys are accepted from configuration at startup, so
    // authenticating an inbound push costs zero network calls even on the very
    // first request, and an unconfigured key fails closed rather than
    // triggering a lookup.
    let did_authority = local_source_authority(&ctx.config)?;
    let handler = Arc::new(BridgeAppletHandler::new(
        &ctx.edge,
        ctx.resolver(),
        did_authority.clone(),
    )?);
    let applet = applet_router(AppletWebState {
        edge: ctx.edge.clone(),
        handler,
        config: ctx.config.clone(),
        did_authority: did_authority.clone(),
    });

    // Internal plane: the trusted applet protocol surface
    // (`/_arkret/edge/applets/*`), the ops surface (`/health` + `/metrics`) and
    // the operator command surface (`/admin/*`) share one loopback-by-default
    // acceptor. Keeping these off the public webhook bind means "no reverse
    // proxy configured" still isolates the trusted and ops planes from the
    // public network (BRG-06-004); the operator invalidation endpoint relies on
    // exactly that same network-isolation posture.
    let mut admin_router = Router::new()
        .push(Router::with_path("health").get(health))
        .push(Router::with_path("metrics").get(metrics_endpoint))
        .push(admin_did_bindings_router(AdminWebState {
            did_authority: did_authority.clone(),
        }))
        .push(applet);
    #[cfg(feature = "managed-authoring")]
    {
        admin_router = admin_router.push(managed_applet_router_with_manager_and_bundles(
            ctx.edge.clone(),
            ctx.actor_manager.clone(),
            true,
            did_authority,
        )?);
    }
    #[cfg(not(feature = "managed-authoring"))]
    {
        admin_router = admin_router.push(service_description_router(&ctx.edge, true)?);
    }
    if let Some(internal) = internal {
        admin_router = admin_router.push(internal);
    }

    let admin_addr = ctx.config.bridge.admin_addr();
    tracing::info!(addr = %admin_addr, "admin/edge plane listening (applet + health/metrics)");
    let admin_acceptor = TcpListener::new(admin_addr).bind().await;
    let admin_server = Server::new(admin_acceptor).serve(admin_router);

    // Public plane: each adapter's webhook routes (`/webhooks/*`, plus Teams'
    // Bot Framework `/api/messages`). This is the only plane that must face the
    // external platform callbacks, so it binds `0.0.0.0` by default.
    if let Some(app_routes) = extra {
        // Default-on per-source-IP rate limiting (BRG-SOTA-01 posture: the
        // "isolated by default" dual-listener design extends to "rate-limited
        // by default"). The quota is deliberately generous so platform
        // redelivery storms are not clipped; operators can widen/disable it
        // via `bridge.webhook_rate_limit`.
        let rate_limit = &ctx.config.bridge.webhook_rate_limit;
        let webhook_router = if rate_limit.enabled {
            use salvo::rate_limiter::{
                BasicQuota, FixedGuard, MokaStore, RateLimiter, RemoteIpIssuer,
            };
            tracing::info!(
                max_request_count = rate_limit.max_request_count,
                window_secs = rate_limit.window_secs,
                "webhook plane per-IP rate limit enabled"
            );
            let limiter = RateLimiter::new(
                FixedGuard::default(),
                MokaStore::default(),
                RemoteIpIssuer,
                BasicQuota::set_seconds(
                    rate_limit.max_request_count,
                    rate_limit.window_secs as i64,
                ),
            );
            Router::new().hoop(limiter).push(app_routes)
        } else {
            Router::new().push(app_routes)
        };
        let webhook_addr = ctx.config.bridge.webhook_addr();
        tracing::info!(addr = %webhook_addr, "webhook plane listening (public platform callbacks)");
        let webhook_acceptor = TcpListener::new(webhook_addr).bind().await;
        let webhook_server = Server::new(webhook_acceptor).serve(webhook_router);
        tokio::join!(admin_server, webhook_server);
    } else {
        // Gateway / long-poll bridges expose no public webhook plane; only the
        // internal admin/edge acceptor runs.
        admin_server.await;
    }

    Err(BridgeError::Runtime(
        "web service exited unexpectedly".into(),
    ))
}

#[cfg(feature = "runtime")]
#[handler]
async fn health(res: &mut Response) {
    counter!("arkret_bridge_health_requests_total").increment(1);
    res.render(Json(serde_json::json!({ "status": "ok" })));
}

#[cfg(feature = "runtime")]
#[handler]
async fn metrics_endpoint(res: &mut Response) {
    counter!("arkret_bridge_metrics_scrapes_total").increment(1);
    match prometheus_handle() {
        Ok(handle) => res.render(Text::Plain(handle.render())),
        Err(err) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Text::Plain(format!(
                "metrics recorder unavailable: {err}\n"
            )));
        }
    }
}

#[cfg(feature = "runtime")]
fn prometheus_handle() -> std::result::Result<&'static PrometheusHandle, String> {
    match PROMETHEUS_HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .install_recorder()
            .map_err(|err| err.to_string())?;
        describe_counter!(
            "arkret_bridge_runtime_starts_total",
            "Bridge runtime start count, labelled by bridge_id."
        );
        describe_counter!(
            "arkret_bridge_health_requests_total",
            "Bridge /health request count."
        );
        describe_counter!(
            "arkret_bridge_metrics_scrapes_total",
            "Bridge /metrics scrape count."
        );
        describe_counter!(
            "arkret_bridge_applet_transactions_total",
            "Applet transaction request count, labelled by result."
        );
        describe_counter!(
            "arkret_bridge_did_binding_invalidations_total",
            "Operator DID-binding invalidation request count, labelled by result."
        );
        Ok(handle)
    }) {
        Ok(handle) => Ok(handle),
        Err(err) => Err(err.clone()),
    }
}

#[cfg(any(feature = "runtime", test))]
fn record_did_binding_invalidation(result: &'static str) {
    counter!("arkret_bridge_did_binding_invalidations_total", "result" => result).increment(1);
}

/// Operator command surface state for the admin plane (`/admin/*`).
#[cfg(any(feature = "runtime", test))]
#[derive(Clone)]
pub(super) struct AdminWebState {
    pub(super) did_authority: Arc<DidAuthority>,
}

/// Body of `POST /admin/did-bindings/invalidate`.
#[cfg(any(feature = "runtime", test))]
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateDidBindingsRequest {
    /// The DID whose accepted bindings must be dropped.
    did: String,
    /// Optional guard: when present it must equal this bridge's configured
    /// trust domain. The sweep itself is always scoped to that domain, so a
    /// mismatch is a rejected request rather than a silent cross-domain no-op.
    #[serde(default)]
    trust_domain: Option<String>,
}

/// The operator command surface for `identity/did-usage-and-verification.md`
/// §5.6: rotation, deactivation, witness fork and explicit revocation MUST
/// invalidate the affected bindings. A bridge holds no resolver and receives no
/// rotation notifications, so the runtime trigger for that obligation is the
/// operator invoking this endpoint (see the README section on DID binding invalidation).
///
/// Protection model: identical to `/health` and `/metrics` — the admin plane
/// binds loopback by default (BRG-06-004) and carries no request-level
/// authentication of its own. An operator who widens `admin_bind` is expected
/// to gate the whole plane at the network / reverse-proxy layer.
#[cfg(any(feature = "runtime", test))]
pub(super) fn admin_did_bindings_router(state: AdminWebState) -> Router {
    Router::with_path("admin/did-bindings/invalidate")
        .hoop(affix_state::inject(state))
        .post(admin_invalidate_did_bindings)
}

#[cfg(any(feature = "runtime", test))]
#[handler]
async fn admin_invalidate_did_bindings(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Ok(state) = depot.get_typed::<AdminWebState>() else {
        record_did_binding_invalidation("internal_error");
        internal_error(res, "admin web state missing");
        return;
    };
    let body: InvalidateDidBindingsRequest = match req.parse_json().await {
        Ok(body) => body,
        Err(err) => {
            record_did_binding_invalidation("bad_request");
            bad_request(res, format!("invalid invalidation request body: {err}"));
            return;
        }
    };
    let did = match Did::new(body.did) {
        Ok(did) => did,
        Err(err) => {
            record_did_binding_invalidation("bad_request");
            bad_request(res, format!("`did` is not a valid DID: {err}"));
            return;
        }
    };
    let trust_domain = state.did_authority.trust_domain();
    if let Some(requested) = body.trust_domain.as_deref()
        && requested != trust_domain.as_str()
    {
        record_did_binding_invalidation("trust_domain_mismatch");
        // The admin surface is not part of the applet universal failure
        // surface, so this code is not bound to the closed applet registry.
        applet_error(
            res,
            StatusCode::CONFLICT,
            "trust_domain_mismatch",
            format!(
                "trust_domain `{requested}` does not match this bridge's \
                 trust domain `{trust_domain}`; refusing to sweep"
            ),
        );
        return;
    }
    // §5.6 `for_did` coarse sweep, scoped to this bridge's trust domain. Zero
    // dropped acceptances is still a success: the sweep is idempotent, and an
    // operator retrying a revocation must not read the retry as a failure.
    let invalidated = state.did_authority.invalidate_did(&did);
    record_did_binding_invalidation("invalidated");
    tracing::info!(
        did = %did,
        trust_domain = %trust_domain,
        invalidated,
        "operator invalidated accepted DID bindings"
    );
    res.render(Json(json!({
        "ok": true,
        "did": did.as_str(),
        "trust_domain": trust_domain.as_str(),
        "invalidated_bindings": invalidated,
    })));
}
