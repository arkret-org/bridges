use super::*;

/// Start the web service and run it blocking. `extra` is each app adapter's
/// webhook routes (optional).
#[cfg(feature = "runtime")]
pub async fn serve(
    ctx: Arc<BridgeContext>,
    extra: Option<Router>,
    internal: Option<Router>,
    stop: tokio_util::sync::CancellationToken,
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

    let mut ops = Router::new()
        .push(Router::with_path("health").get(health))
        .push(Router::with_path("metrics").get(metrics_endpoint));
    if let Some(token) = std::env::var_os("BRIDGES_ADMIN_TOKEN") {
        let token = token
            .into_string()
            .ok()
            .filter(|s| s.len() >= 32 && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| {
                BridgeError::Config(
                    "BRIDGES_ADMIN_TOKEN requires 32+ printable non-space ASCII bytes".into(),
                )
            })?;
        ops = ops.push(admin_did_bindings_router(AdminWebState {
            did_authority: did_authority.clone(),
            token: Arc::new(zeroize::Zeroizing::new(token)),
        }));
    }
    let mut admin_router = Router::new().push(applet);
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

    let bridge = &ctx.config.bridge;
    let ops_port = bridge
        .ops_port
        .or_else(|| bridge.port.checked_add(2000))
        .ok_or_else(|| BridgeError::Config("configure bridge.ops_port explicitly".into()))?;
    let mut planes = vec![
        (bridge.admin_addr(), admin_router),
        (format!("127.0.0.1:{ops_port}"), ops),
    ];
    if let Some(app_routes) = extra {
        // Default-on per-source-IP rate limiting (BRG-SOTA-01 posture: the
        // "isolated by default" dual-listener design extends to "rate-limited
        // by default"). The quota is deliberately generous so platform
        // redelivery storms are not clipped; operators can widen/disable it
        // via `bridge.webhook_rate_limit`.
        let rate_limit = &ctx.config.bridge.webhook_rate_limit;
        let webhook_router = if rate_limit.enabled {
            use salvo::rate_limiter::{BasicQuota, FixedGuard, MokaStore, RateLimiter};
            tracing::info!(
                max_request_count = rate_limit.max_request_count,
                window_secs = rate_limit.window_secs,
                "webhook plane per-IP rate limit enabled"
            );
            let limiter = RateLimiter::new(
                FixedGuard::default(),
                MokaStore::default(),
                ClientIp(rate_limit.trusted_proxies.clone()),
                BasicQuota::set_seconds(
                    rate_limit.max_request_count,
                    rate_limit.window_secs as i64,
                ),
            );
            Router::new().hoop(limiter).push(app_routes)
        } else {
            Router::new().push(app_routes)
        };
        planes.push((bridge.webhook_addr(), webhook_router));
    }

    // Bind every listener before serving the first request.
    let mut servers = Vec::new();
    for (address, routes) in planes {
        let listener = TcpListener::new(address.clone())
            .try_bind()
            .await
            .map_err(|e| BridgeError::Runtime(format!("bind {address}: {e}")))?;
        servers.push((Server::new(listener), routes));
    }
    let mut handles = Vec::new();
    let mut tasks = tokio::task::JoinSet::new();
    for (server, routes) in servers {
        handles.push(server.handle());
        tasks.spawn(server.try_serve(routes));
    }
    let result = tokio::select! {
        _ = stop.cancelled() => Ok(()),
        exit = tasks.join_next() => Err(BridgeError::Runtime(format!("web listener exited: {exit:?}"))),
    };
    for handle in handles {
        handle.stop_graceful(std::time::Duration::from_secs(10));
    }
    while let Some(exit) = tasks.join_next().await {
        if !matches!(exit, Ok(Ok(()))) {
            tracing::warn!(?exit, "web listener shutdown error");
        }
    }
    result
}

#[cfg(feature = "runtime")]
struct ClientIp(Vec<ipnet::IpNet>);

#[cfg(feature = "runtime")]
impl ClientIp {
    fn resolve<'a>(
        &self,
        peer: std::net::IpAddr,
        forwarded: impl DoubleEndedIterator<Item = &'a str>,
    ) -> std::net::IpAddr {
        let mut current = peer.to_canonical();
        for header in forwarded.rev() {
            for hop in header.rsplit(',') {
                if !self.0.iter().any(|net| net.contains(&current)) {
                    return current;
                }
                let Ok(ip) = hop.trim().parse::<std::net::IpAddr>() else {
                    return current;
                };
                current = ip.to_canonical();
            }
        }
        current
    }
}
#[cfg(feature = "runtime")]
impl salvo::rate_limiter::RateIssuer for ClientIp {
    type Key = std::net::IpAddr;
    async fn issue(&self, req: &mut Request, _: &Depot) -> Option<Self::Key> {
        let peer = req.remote_addr().ip()?;
        if self.0.is_empty() {
            return Some(peer.to_canonical());
        }
        let chain: Vec<_> = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.to_str().unwrap_or_default())
            .collect();
        Some(self.resolve(peer, chain.into_iter()))
    }
}

#[cfg(all(feature = "runtime", test))]
#[test]
fn only_trusted_hops_can_extend_the_client_chain() {
    let issuer = ClientIp(vec!["10.0.0.0/8".parse().unwrap()]);
    for (peer, chain, expected) in [
        ("192.0.2.1", "192.0.2.2", "192.0.2.1"),
        ("10.0.0.1", "fake, 192.0.2.3, 10.0.0.2", "192.0.2.3"),
        ("10.0.0.1", "192.0.2.2, invalid", "10.0.0.1"),
    ] {
        assert_eq!(
            issuer
                .resolve(peer.parse().unwrap(), std::iter::once(chain))
                .to_string(),
            expected
        );
    }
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
    pub(super) token: Arc<zeroize::Zeroizing<String>>,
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
/// Mounted only on loopback with a configured operator bearer token.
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
    use subtle::ConstantTimeEq;
    let supplied = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if !supplied.is_some_and(|v| bool::from(v.as_bytes().ct_eq(state.token.as_bytes()))) {
        res.status_code(StatusCode::UNAUTHORIZED);
        return;
    }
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
