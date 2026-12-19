//! salvo HTTP service: health check / metrics / provisioning, plus mounting
//! the arkret applet routes (`/_arkret/edge/applets/*`) to receive event pushes
//! from the arkret server.

use std::sync::Arc;
#[cfg(feature = "runtime")]
use std::sync::OnceLock;

use ::metrics::counter;
#[cfg(feature = "runtime")]
use ::metrics::describe_counter;
#[cfg(any(feature = "runtime", test))]
use arkret::Did;
use arkret::identity::public_key_material_from_binding;
use arkret::signatures::generated::http_signature_contract::HttpSignatureScenario;
use arkret::signatures::http_signature::{
    HttpMessageVerificationError, SignaturePolicyError, SignatureVerificationPolicy,
    parse_signature_input, public_key_from_bytes, verify_signed_canonical_json_message,
    verify_signed_http_message,
};
use arkret::{AppletHandler, DidCoreId, project_did_to_core_id};
use arkret_models_applet::AppletTransactionRequestBody;
use arkret_wire::{DidUrl, ServiceOperationId};
#[cfg(feature = "runtime")]
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use salvo::affix_state;
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::Value;
#[cfg(any(feature = "runtime", test))]
use serde_json::json;

#[cfg(feature = "runtime")]
use crate::app::BridgeContext;
use crate::arkret_edge::BridgeAppletHandler;
use crate::config::Config;
use crate::did_binding::{
    AcceptedDidBindings, BindingLookupError, DidAuthority, verification_method_did,
};
use crate::error::{BridgeError, Result};
use crate::run_blocking;

#[cfg(feature = "runtime")]
static PROMETHEUS_HANDLE: OnceLock<std::result::Result<PrometheusHandle, String>> = OnceLock::new();
/// Upper bound on the inbound edge `transactions` body, mirroring the webhook
/// surface's bounded read. The Applet authoring completion may contain a full
/// committed installation request, so the protocol ceiling is 16 MiB. Without
/// it the body is buffered
/// into memory in full *before* signature verification, an unauthenticated
/// memory-pressure vector on any deployment that exposes this surface.
pub const MAX_APPLET_TRANSACTION_BODY_BYTES: usize = 16 * 1024 * 1024;
const SOURCE_SERVICE_ID_HEADER: &str = "source-service-id";
const DESTINATION_SERVICE_ID_HEADER: &str = "destination-service-id";

/// Only OperationBinding can provide the exact bytes authenticated with
/// an accepted source key. Every Applet POST handler requires this proof.
struct AuthenticatedAppletPost {
    operation: &'static str,
    bytes: Vec<u8>,
}

fn authenticated_body<'a>(
    depot: &'a Depot,
    res: &mut Response,
    operation: &str,
) -> Option<&'a [u8]> {
    match depot.get_typed::<AuthenticatedAppletPost>() {
        Ok(post) if post.operation == operation => Some(&post.bytes),
        _ => {
            unauthorized_code(
                res,
                "http_signature_required",
                "missing authenticated Applet request",
            );
            None
        }
    }
}

/// Check canonical JSON only after authenticating the exact request bytes.
pub(crate) fn admit_authenticated_json(
    operation: &ServiceOperationId,
    bytes: &[u8],
) -> std::result::Result<(), (StatusCode, &'static str, String)> {
    let limit =
        if operation.as_str() == ServiceOperationId::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1 {
            Some(262_144)
        } else {
            operation.descriptor().max_canonical_body_bytes
        };
    arkret_wire::WireBodyClass::NonStreamingJsonOperation {
        max_canonical_body_bytes: limit,
    }
    .admit_canonical(bytes)
    .map(|_| ())
    .map_err(|error| {
        let (status, code) = match error {
            arkret_wire::WireError::BodyCanonicalBytesExceeded { .. }
            | arkret_wire::WireError::BodyWireBytesExceeded { .. } => {
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
            }
            _ => (StatusCode::BAD_REQUEST, "schema_violation"),
        };
        (status, code, error.to_string())
    })
}

/// Select the exact registered operation before its handler reads a body.
pub(crate) struct OperationBinding(pub &'static str);

#[async_trait]
impl Handler for OperationBinding {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let Some(operation) =
            ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
                .filter(|operation| operation.as_str() == self.0)
        else {
            applet_error(
                res,
                StatusCode::NOT_FOUND,
                "unrecognized_endpoint",
                "no advertised Applet operation for this method and path",
            );
            ctrl.skip_rest();
            return;
        };
        if req.method() == salvo::http::Method::POST {
            if req.headers().contains_key("content-encoding") {
                applet_error(
                    res,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_content_encoding",
                    "Applet JSON cannot use Content-Encoding",
                );
                ctrl.skip_rest();
                return;
            }
            let bytes = match req
                .payload_with_max_size(MAX_APPLET_TRANSACTION_BODY_BYTES)
                .await
            {
                Ok(bytes) => bytes.clone(),
                Err(salvo::http::ParseError::PayloadTooLarge) => {
                    applet_error(
                        res,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Applet request exceeds its wire byte limit",
                    );
                    ctrl.skip_rest();
                    return;
                }
                Err(error) => {
                    bad_request(res, error.to_string());
                    ctrl.skip_rest();
                    return;
                }
            };
            // No business decode, retained-state lookup or governance discovery
            // before local source authentication. Realm checks follow separately.
            let (config, authority, command) = match self.0 {
                ServiceOperationId::EDGE_APPLET_ACTOR_READ_RESOLVE_V1 => {
                    let Some(state) = applet_state(depot, res) else {
                        ctrl.skip_rest();
                        return;
                    };
                    (&state.config, &state.did_authority, false)
                }
                ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1 => {
                    if let Ok(state) = depot.get_typed::<CompletionWebState>() {
                        (state.edge.config(), &state.did_authority, true)
                    } else {
                        let Some(state) = applet_state(depot, res) else {
                            ctrl.skip_rest();
                            return;
                        };
                        (&state.config, &state.did_authority, true)
                    }
                }
                #[cfg(feature = "managed-authoring")]
                ServiceOperationId::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1 => {
                    let Ok(state) = depot.get_typed::<ConfigurationWebState>() else {
                        internal_error(res, "managed Applet state is unavailable");
                        ctrl.skip_rest();
                        return;
                    };
                    (&state.config, &state.did_authority, true)
                }
                _ => {
                    internal_error(res, "missing Applet POST authentication policy");
                    ctrl.skip_rest();
                    return;
                }
            };
            if let Err(error) = verify_http_applet_request_with_scenario(
                req,
                &collect_headers(req),
                &bytes,
                config,
                authority.bindings(),
                None,
                HttpSignatureScenario::ServiceToServiceV1,
                if command {
                    &["content-digest", "idempotency-key"]
                } else {
                    &["content-digest"]
                },
            ) {
                unauthorized_code(res, error.code, error.message);
                ctrl.skip_rest();
                return;
            }
            if let Err((status, code, message)) = admit_authenticated_json(&operation, &bytes) {
                applet_error(res, status, code, message);
                ctrl.skip_rest();
                return;
            }
            depot.insert_typed(AuthenticatedAppletPost {
                operation: self.0,
                bytes: bytes.to_vec(),
            });
        }
        ctrl.call_next(req, depot, res).await;
    }
}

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

fn record_applet_transaction(result: &'static str) {
    counter!("arkret_bridge_applet_transactions_total", "result" => result).increment(1);
}

#[cfg(any(feature = "runtime", test))]
fn record_did_binding_invalidation(result: &'static str) {
    counter!("arkret_bridge_did_binding_invalidations_total", "result" => result).increment(1);
}

/// Operator command surface state for the admin plane (`/admin/*`).
#[cfg(any(feature = "runtime", test))]
#[derive(Clone)]
struct AdminWebState {
    did_authority: Arc<DidAuthority>,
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
fn admin_did_bindings_router(state: AdminWebState) -> Router {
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

#[derive(Clone)]
struct AppletWebState {
    edge: Arc<crate::ArkretEdge>,
    handler: Arc<BridgeAppletHandler>,
    config: Arc<Config>,
    /// Inbound DID authority adapter. Handlers may reach its §4 entry points;
    /// nothing can reach the resolver it wraps.
    did_authority: Arc<DidAuthority>,
}

#[derive(Clone)]
struct CompletionWebState {
    edge: Arc<crate::ArkretEdge>,
    did_authority: Arc<DidAuthority>,
}

struct HttpSignatureReject {
    code: &'static str,
    message: String,
}

fn applet_router(state: AppletWebState) -> Router {
    applet_routes().hoop(affix_state::inject(state))
}

fn applet_routes() -> Router {
    Router::with_path("_arkret/edge/applets")
        .push(
            Router::with_path("ping")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_READ_PING_V1,
                ))
                .get(applet_ping),
        )
        .push(
            Router::with_path("describe")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_READ_DESCRIBE_V1,
                ))
                .get(applet_describe),
        )
        .push(
            Router::with_path("transactions")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
                ))
                .post(applet_transactions),
        )
        .push(
            Router::with_path("actors/resolve")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_ACTOR_READ_RESOLVE_V1,
                ))
                .post(applet_actor),
        )
        .push(
            Router::with_path("realms/{realm_id_or_alias}")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_REALM_READ_RESOLVE_V1,
                ))
                .get(applet_realm),
        )
        .push(
            Router::with_path("protocols/{protocol}")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_PROTOCOL_RESOURCE_GET_V1,
                ))
                .get(applet_protocol),
        )
        .push(
            Router::with_path("third-party-locations/resolve")
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_THIRD_PARTY_LOCATION_READ_RESOLVE_V1,
                ))
                .get(applet_location),
        )
}

#[cfg(feature = "managed-authoring")]
#[derive(Clone)]
struct ConfigurationWebState {
    service: Arc<crate::applet_configuration::AppletConfigurationService>,
    config: Arc<Config>,
    did_authority: Arc<DidAuthority>,
}

fn service_description_router(
    edge: &crate::ArkretEdge,
    advertise_applet_bundle: bool,
) -> Result<Router> {
    let identity = crate::service_identity::router(edge.config())?;
    let authority = Arc::new(DidAuthority::new(
        edge.config().arkret.trust_domain.clone(),
    )?);
    let mut bundles = vec![
        arkret_wire::OperationBundleDescriptor::APPLET_SERVICE_SERVICE_RESOLUTION_V1.to_owned(),
    ];
    if advertise_applet_bundle {
        bundles.push(
            arkret_wire::OperationBundleDescriptor::APPLET_SERVICE_APPLET_CURRENT_V1.to_owned(),
        );
    }
    let description = BridgeAppletHandler::new(edge, None, authority)?
        .with_supported_operation_bundles(bundles)
        .describe()?;
    description.validate()?;
    Ok(Router::new().push(identity).push(
        Router::with_path("_arkret/describe")
            .hoop(OperationBinding(
                ServiceOperationId::SERVER_READ_DESCRIBE_V1,
            ))
            .hoop(affix_state::inject(description))
            .get(service_describe),
    ))
}

#[handler]
async fn service_describe(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(requested_kind) = req.query::<String>("service_kind")
        && requested_kind != arkret::ServiceKind::AppletService.as_str()
    {
        applet_error(
            res,
            StatusCode::BAD_REQUEST,
            arkret_wire::error_codes::ErrorCode::PARAM_INVALID,
            format!(
                "service_kind `{requested_kind}` is not served by {}",
                arkret::ServiceKind::AppletService.as_str()
            ),
        );
        return;
    }
    match depot.get_typed::<arkret_models_discovery::ServiceDescribe>() {
        Ok(description) => res.render(Json(description.clone())),
        Err(_) => internal_error(res, "Applet service description is unavailable"),
    }
}

/// The production managed Applet surface shared by standalone and embedded
/// hosts. Reverse proxies must expose its native DID publication paths too.
#[cfg(feature = "managed-authoring")]
pub fn managed_applet_router(edge: Arc<crate::ArkretEdge>) -> Result<Router> {
    managed_applet_router_with_bundles(edge, false)
}

#[cfg(feature = "managed-authoring")]
pub(crate) fn managed_applet_router_with_bundles(
    edge: Arc<crate::ArkretEdge>,
    advertise_applet_bundle: bool,
) -> Result<Router> {
    let manager = Arc::new(
        crate::managed_actor_authoring::ManagedActorManagerService::open_deployment(edge.clone())?,
    );
    let authority = local_source_authority(edge.config())?;
    managed_applet_router_with_manager_and_bundles(
        edge,
        manager,
        advertise_applet_bundle,
        authority,
    )
}

#[cfg(feature = "managed-authoring")]
pub fn managed_applet_router_with_manager(
    edge: Arc<crate::ArkretEdge>,
    author: Arc<crate::managed_actor_authoring::ManagedActorManagerService>,
) -> Result<Router> {
    let authority = local_source_authority(edge.config())?;
    managed_applet_router_with_manager_and_bundles(edge, author, false, authority)
}

#[cfg(feature = "managed-authoring")]
fn managed_applet_router_with_manager_and_bundles(
    edge: Arc<crate::ArkretEdge>,
    author: Arc<crate::managed_actor_authoring::ManagedActorManagerService>,
    advertise_applet_bundle: bool,
    did_authority: Arc<DidAuthority>,
) -> Result<Router> {
    let description = service_description_router(&edge, advertise_applet_bundle)?;
    // A full host already registers transactions in applet_routes().
    let router = if advertise_applet_bundle {
        Router::new()
    } else {
        Router::new().push(completion_router(edge.clone(), did_authority.clone()))
    };
    author.require_edge(&edge)?;
    let maintenance = author.start_maintenance()?;
    let config = edge.config().clone();
    let service = Arc::new(
        crate::applet_configuration::AppletConfigurationService::with_manager(
            edge,
            author.clone(),
        )?,
    );
    Ok(router
        .hoop(affix_state::inject(maintenance))
        .push(description)
        .push(author.router())
        .push(
            Router::with_path("_arkret/edge/applets/configurations/execute")
                .hoop(affix_state::inject(ConfigurationWebState {
                    service,
                    config,
                    did_authority,
                }))
                .hoop(OperationBinding(
                    ServiceOperationId::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1,
                ))
                .post(applet_configuration),
        ))
}

/// Complete managed HTTP surface for an embedding host. The host forwards the
/// original request; routing, operation selection and authentication stay here.
#[cfg(feature = "managed-authoring")]
pub struct ManagedAppletHttpHost {
    service: Service,
}

/// Complete embedded Applet surface for hosts that mount Salvo routers directly.
#[cfg(feature = "managed-authoring")]
pub fn managed_applet_host_router(edge: Arc<crate::ArkretEdge>) -> Result<Router> {
    let manager = Arc::new(
        crate::managed_actor_authoring::ManagedActorManagerService::open_deployment(edge.clone())?,
    );
    managed_applet_host_router_with_manager(edge, manager)
}

#[cfg(feature = "managed-authoring")]
pub fn managed_applet_host_router_with_manager(
    edge: Arc<crate::ArkretEdge>,
    manager: Arc<crate::managed_actor_authoring::ManagedActorManagerService>,
) -> Result<Router> {
    let config = edge.config().clone();
    let did_authority = local_source_authority(&config)?;
    let handler = Arc::new(BridgeAppletHandler::new(
        &edge,
        None,
        did_authority.clone(),
    )?);
    Ok(Router::new()
        .push(managed_applet_router_with_manager_and_bundles(
            edge.clone(),
            manager,
            true,
            did_authority.clone(),
        )?)
        .push(applet_router(AppletWebState {
            edge,
            handler,
            config,
            did_authority,
        })))
}

#[cfg(feature = "managed-authoring")]
impl ManagedAppletHttpHost {
    pub fn new(edge: Arc<crate::ArkretEdge>) -> Result<Self> {
        Ok(Self {
            service: Service::new(managed_applet_host_router(edge)?),
        })
    }

    pub fn with_manager(
        edge: Arc<crate::ArkretEdge>,
        manager: Arc<crate::managed_actor_authoring::ManagedActorManagerService>,
    ) -> Result<Self> {
        Ok(Self {
            service: Service::new(managed_applet_host_router_with_manager(edge, manager)?),
        })
    }

    pub async fn receive(
        &self,
        method: salvo::http::Method,
        uri: salvo::http::uri::Uri,
        headers: salvo::http::HeaderMap,
        body: Vec<u8>,
    ) -> Result<(StatusCode, salvo::http::HeaderMap, Vec<u8>)> {
        let mut request = Request::new();
        *request.method_mut() = method;
        *request.scheme_mut() = uri
            .scheme()
            .cloned()
            .unwrap_or(salvo::http::uri::Scheme::HTTPS);
        *request.uri_mut() = uri;
        *request.headers_mut() = headers;
        *request.body_mut() = body.into();
        let handler = self.service.hyper_handler(
            request.local_addr().clone(),
            request.remote_addr().clone(),
            request.scheme().clone(),
            None,
            salvo::ConnCtrl::new(),
            None,
        );
        buffered_response(handler.handle(request).await)
    }
}

/// Canonical historical completion receiver for an embedded Applet host.
/// Uses the edge's durable custody store and current governance verification.
pub fn managed_completion_router(edge: Arc<crate::ArkretEdge>) -> Result<Router> {
    let authority = local_source_authority(edge.config())?;
    Ok(completion_router(edge, authority))
}

fn local_source_authority(config: &Config) -> Result<Arc<DidAuthority>> {
    let authority = Arc::new(DidAuthority::new(config.arkret.trust_domain.clone())?);
    seed_source_service_bindings(&authority, config)?;
    Ok(authority)
}

fn completion_router(edge: Arc<crate::ArkretEdge>, did_authority: Arc<DidAuthority>) -> Router {
    Router::with_path("_arkret/edge/applets/transactions")
        .hoop(affix_state::inject(CompletionWebState {
            edge,
            did_authority,
        }))
        .hoop(OperationBinding(
            ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
        ))
        .post(applet_transactions)
}

fn buffered_response(
    mut response: Response,
) -> Result<(StatusCode, salvo::http::HeaderMap, Vec<u8>)> {
    let body = match response.take_body() {
        salvo::http::ResBody::None => Vec::new(),
        salvo::http::ResBody::Once(bytes) => bytes.to_vec(),
        salvo::http::ResBody::Chunks(chunks) => chunks.into_iter().flatten().collect(),
        _ => {
            return Err(BridgeError::Runtime(
                "managed Applet returned a non-buffered response".into(),
            ));
        }
    };
    Ok((
        response.status_code.unwrap_or(StatusCode::OK),
        std::mem::take(response.headers_mut()),
        body,
    ))
}

#[cfg(feature = "managed-authoring")]
#[handler]
async fn applet_configuration(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Ok(state) = depot.get_typed::<ConfigurationWebState>().cloned() else {
        internal_error(res, "managed Applet state is unavailable");
        return;
    };
    let headers = collect_headers(req);
    let Some(bytes) = authenticated_body(
        depot,
        res,
        ServiceOperationId::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1,
    ) else {
        return;
    };
    let body: arkret_models_applet::AppletConfigurationExecutionRequestBody =
        match serde_json::from_slice(bytes) {
            Ok(body) => body,
            Err(error) => {
                applet_error(
                    res,
                    StatusCode::BAD_REQUEST,
                    "param_invalid",
                    error.to_string(),
                );
                return;
            }
        };
    let service = &state.service;
    let route = match service.verify_request(&body).await {
        Ok(route) => route,
        Err(error) => {
            tracing::warn!(%error, "configuration governance validation failed");
            applet_error(
                res,
                StatusCode::FORBIDDEN,
                "capability_denied",
                "configuration governance validation failed",
            );
            return;
        }
    };
    if let Err(error) = verify_http_applet_request_with_scenario(
        req,
        &headers,
        bytes,
        &state.config,
        state.did_authority.bindings(),
        Some(&route),
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest", "idempotency-key"],
    ) {
        unauthorized_code(res, error.code, error.message);
        return;
    }
    match service.execute(&body).await {
        Ok(outcome) => res.render(Json(outcome)),
        Err(error) => {
            tracing::warn!(%error,"configuration execution failed");
            if error.is_retriable() {
                applet_error(
                    res,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "configuration temporarily unavailable",
                );
            } else {
                applet_error(
                    res,
                    StatusCode::BAD_REQUEST,
                    "param_invalid",
                    "invalid configuration command",
                );
            }
        }
    }
}

#[handler]
async fn applet_ping(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    if let Err(err) =
        verify_http_applet_get_request(req, &state.config, state.did_authority.bindings())
    {
        unauthorized_code(res, err.code, err.message);
        return;
    }
    match state.handler.ping() {
        Ok(body) => res.render(Json(body)),
        Err(err) => internal_error(res, err.to_string()),
    }
}

#[handler]
async fn applet_describe(depot: &mut Depot, res: &mut Response) {
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    match state.handler.describe() {
        Ok(body) => res.render(Json(body)),
        Err(err) => internal_error(res, err.to_string()),
    }
}

#[handler]
async fn applet_transactions(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<CompletionWebState>().cloned() {
        Ok(state) => state,
        Err(_) => match depot.get_typed::<AppletWebState>() {
            Ok(state) => CompletionWebState {
                edge: state.edge.clone(),
                did_authority: state.did_authority.clone(),
            },
            Err(_) => {
                internal_error(res, "completion host is unavailable");
                return;
            }
        },
    };
    let headers = collect_headers(req);
    let Some(body_bytes) = authenticated_body(
        depot,
        res,
        ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
    ) else {
        return;
    };
    if let Err(error) = crate::precheck_applet_completion_envelope(&headers, body_bytes) {
        unauthorized_code(res, error.code, error.message);
        return;
    }
    let value: Value = match serde_json::from_slice(body_bytes) {
        Ok(value) => value,
        Err(err) => {
            record_applet_transaction("bad_request");
            bad_request(res, format!("invalid JSON body: {err}"));
            return;
        }
    };
    let body: AppletTransactionRequestBody = match serde_json::from_value(value) {
        Ok(body) => body,
        Err(err) => {
            record_applet_transaction("bad_request");
            bad_request(res, format!("invalid transaction body: {err}"));
            return;
        }
    };

    let AppletTransactionRequestBody::Authoring(authoring) = &body else {
        // The body is a valid transaction branch in the opposite direction,
        // but Station-to-Applet policy forbids Group delivery to base_url.
        applet_error(
            res,
            StatusCode::FORBIDDEN,
            "capability_denied",
            "group content must use an accepted managed Device",
        );
        return;
    };
    let authority = match request_authority(req, &headers) {
        Ok(authority) => authority,
        Err(error) => {
            unauthorized_code(res, error.code, error.message);
            return;
        }
    };
    let path = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let request = arkret::signatures::http_signature::SignedRequestParts {
        method: req.method().as_str().to_owned(),
        target_uri: request_target_uri(req, &headers, &authority, &path),
        authority,
        path,
        headers,
        body_digest: None,
    };
    let verified_completion = match state
        .edge
        .admit_managed_authoring_delivery(&request, body_bytes, authoring)
        .await
    {
        Ok(completion) => completion,
        Err(error) => {
            let status = if error.code == "duplicate_conflict" {
                StatusCode::CONFLICT
            } else {
                StatusCode::UNAUTHORIZED
            };
            applet_error(res, status, error.code, error.message);
            return;
        }
    };
    let outcome = verified_completion.retained_outcome().cloned().unwrap_or(
        arkret_models_applet::AppletTransactionResponseBody::Accepted {
            committed_event_refs: Vec::new(),
            rejections: Vec::new(),
            retry_after_ms: None,
        },
    );
    let edge = state.edge.clone();
    // The shared journal atomically retains the original and authenticated outcome.
    match run_blocking(move || edge.install_verified_managed_completion(verified_completion)).await
    {
        Ok(()) => {
            record_applet_transaction("accepted");
            res.render(Json(outcome));
        }
        Err(error) => internal_error(res, error.to_string()),
    }
}

#[handler]
async fn applet_actor(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if req.uri().query().is_some_and(|query| !query.is_empty()) {
        bad_request(res, "actor lookup does not accept query parameters");
        return;
    }
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    let Some(bytes) = authenticated_body(
        depot,
        res,
        ServiceOperationId::EDGE_APPLET_ACTOR_READ_RESOLVE_V1,
    ) else {
        return;
    };
    let actor = match serde_json::from_slice::<arkret_models_applet::AppletActorResolveRequestBody>(
        bytes,
    ) {
        Ok(body) => body.actor_id,
        Err(_) => {
            applet_error(
                res,
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                "complete canonical ActorId required",
            );
            return;
        }
    };
    if actor.validate().is_err() || actor.as_realm_actor_id().is_none() {
        applet_error(
            res,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "complete Realm ActorId required",
        );
        return;
    }
    match managed_actor_view(req, state, &actor, bytes).await {
        Ok(view) => res.render(Json(view)),
        Err(error) => {
            tracing::warn!(%error, "Managed actor lookup remains unavailable");
            applet_error(res, StatusCode::NOT_FOUND, "not_found", "actor not found");
        }
    }
}

async fn managed_actor_view(
    req: &Request,

    state: &AppletWebState,
    actor: &arkret::ActorId,
    bytes: &[u8],
) -> Result<arkret_models_applet::AppletActorView> {
    let raw = arkret::canonical::canonical_json_string(actor)?;
    let id = actor
        .as_realm_actor_id()
        .ok_or_else(|| BridgeError::App("Realm actor required".into()))?;
    // Resolve only retained originals. Unknown identifiers cannot trigger discovery.
    let edge = state.edge.clone();
    let known = actor.clone();
    let original = run_blocking(move || edge.retained_actor_creation(&known)).await?;
    let creation = crate::managed_authoring::creation_payload(&original.event)?;
    if &creation.actor_id != actor || creation.applet_id.as_str() != state.edge.applet_id() {
        return Err(BridgeError::App("unknown managed actor".into()));
    }
    let route = state.edge.realm_route(&id.realm_id).await?;
    verify_http_applet_request_with_scenario(
        req,
        &collect_headers(req),
        bytes,
        &state.config,
        state.did_authority.bindings(),
        Some(&route),
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest"],
    )
    .map_err(|error| BridgeError::App(error.message))?;
    let selector = arkret::CurrentSelector::RealmActorManager {
        actor_id: actor.clone(),
    };
    let material = route
        .material(
            &arkret::RealmActorMaterialRequestBody::Current {
                actor_id: actor.clone(),
                request_nonce: crate::realm_governance::nonce()?,
                selectors: vec![selector.clone()],
            },
            &arkret::ActorId::service(state.edge.service_actor_id().clone()),
        )
        .await?;
    let arkret::RealmActorMaterial::Current { entries, .. } = &material.material().material else {
        return Err(BridgeError::App("manager current unavailable".into()));
    };
    let manager = entries
        .iter()
        .find_map(|entry| match entry {
            arkret::RealmActorMaterialCurrentEntry::Present {
                current_state:
                    arkret::CurrentState::Value {
                        selector: found,
                        value,
                        ..
                    },
                ..
            } if *found == selector => Some(value.clone()),
            _ => None,
        })
        .ok_or_else(|| BridgeError::App("manager current unavailable".into()))?;
    let manager: arkret::RealmActorManagerValue = serde_json::from_value(manager)?;
    if manager.service_id != *state.edge.service_actor_id() {
        return Err(BridgeError::App("manager changed".into()));
    }
    let handler = state.handler.clone();
    let view = run_blocking(move || handler.resolve_actor(&raw).map_err(BridgeError::from)).await?;
    if view.exists {
        if view.actor_id.as_ref() != Some(actor) {
            return Err(BridgeError::App(
                "resolved actor differs from accepted original".into(),
            ));
        }
        Ok(view)
    } else {
        Ok(arkret_models_applet::AppletActorView {
            exists: true,
            actor_id: Some(actor.clone()),
            display_name: None,
            external_ref: None,
        })
    }
}

#[handler]
async fn applet_realm(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    if let Err(err) =
        verify_http_applet_get_request(req, &state.config, state.did_authority.bindings())
    {
        unauthorized_code(res, err.code, err.message);
        return;
    }
    let alias = req.param::<String>("realm_id_or_alias").unwrap_or_default();
    let handler = state.handler.clone();
    let key = alias.clone();
    let result = run_blocking(move || handler.resolve_realm(&key).map_err(BridgeError::from)).await;
    render_portal(req, res, state, result, &alias, false).await;
}

async fn render_portal(
    req: &mut Request,
    res: &mut Response,
    state: &AppletWebState,
    result: Result<arkret_models_applet::AppletRealmView>,
    alias: &str,
    location: bool,
) {
    let result: Result<arkret_models_applet::AppletRealmView> = async {
        let view = result?;
        let realm = view
            .realm_id
            .as_ref()
            .filter(|_| view.exists)
            .ok_or_else(|| BridgeError::App("unknown portal".into()))?;
        if !state
            .config
            .arkret
            .applet_namespaces
            .realms
            .iter()
            .any(|claim| {
                let matches = |value: &str| {
                    arkret_models_applet::namespace_pattern_matches(
                        arkret_models_applet::AppletNamespaceDomain::Realms,
                        &claim.pattern,
                        value,
                    )
                };
                matches(alias) || (!location && matches(realm.as_str()))
            })
        {
            return Err(BridgeError::App(
                "portal is outside this Service namespace".into(),
            ));
        }
        let route = state.edge.realm_route(realm).await?;
        verify_http_applet_request(
            req,
            &collect_headers(req),
            &[],
            &state.config,
            state.did_authority.bindings(),
            false,
            Some(&route),
        )
        .map_err(|error| BridgeError::App(error.message))?;
        Ok(view)
    }
    .await;
    match result {
        Ok(view) => res.render(Json(view)),
        Err(error) => {
            tracing::warn!(%error, "Portal lookup remains unavailable");
            applet_error(res, StatusCode::NOT_FOUND, "not_found", "portal not found");
        }
    }
}

#[handler]
async fn applet_protocol(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    if let Err(err) =
        verify_http_applet_get_request(req, &state.config, state.did_authority.bindings())
    {
        unauthorized_code(res, err.code, err.message);
        return;
    }
    let protocol = req.param::<String>("protocol").unwrap_or_default();
    if !arkret_wire::valid_ghost_protocol(&protocol) {
        bad_request(res, "invalid Applet protocol");
        return;
    }
    match state.handler.resolve_protocol(&protocol) {
        Ok(body) => res.render(Json(body)),
        Err(_) => unsupported_feature(res, "external protocol is not served by this bridge"),
    }
}

#[handler]
async fn applet_location(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = applet_state(depot, res) else {
        return;
    };
    if let Err(err) =
        verify_http_applet_get_request(req, &state.config, state.did_authority.bindings())
    {
        unauthorized_code(res, err.code, err.message);
        return;
    }
    let Some(query) = location_query(req) else {
        applet_error(
            res,
            StatusCode::BAD_REQUEST,
            "param_invalid",
            "invalid location selector",
        );
        return;
    };
    let handler = state.handler.clone();
    let result = run_blocking(move || {
        let Some(location) = handler.resolve_location(
            &query.protocol,
            query.instance_id.as_deref(),
            &query.external_id,
        )?
        else {
            return Ok(None);
        };
        let row = location.portal;
        let Some(origin) = row.external_ref else {
            return Ok(None);
        };
        if origin.protocol != query.protocol
            || origin.external_id != query.external_id
            || query
                .instance_id
                .is_some_and(|id| Some(id) != origin.instance_id)
        {
            return Ok(None);
        }
        Ok(Some((
            location.alias,
            arkret_models_applet::AppletRealmView {
                exists: true,
                realm_id: Some(arkret::RealmId::new(row.realm_id)?),
                title: row.title,
                external_ref: Some(origin),
            },
        )))
    })
    .await;
    match result {
        Ok(Some((alias, view))) => render_portal(req, res, state, Ok(view), &alias, true).await,
        Ok(None) => applet_error(res, StatusCode::NOT_FOUND, "not_found", "portal not found"),
        Err(_) => internal_error(res, "portal lookup unavailable"),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocationQuery {
    protocol: String,
    external_id: String,
    instance_id: Option<String>,
}

fn location_query(req: &Request) -> Option<LocationQuery> {
    let mut fields = serde_json::Map::new();
    for (name, value) in url::form_urlencoded::parse(req.uri().query()?.as_bytes()) {
        if value.is_empty()
            || value.contains(char::REPLACEMENT_CHARACTER)
            || fields
                .insert(
                    name.into_owned(),
                    serde_json::Value::String(value.into_owned()),
                )
                .is_some()
        {
            return None;
        }
    }
    let query: LocationQuery = serde_json::from_value(serde_json::Value::Object(fields)).ok()?;
    let p = query.protocol.as_bytes();
    (p.len() <= 64
        && p.first()?.is_ascii_lowercase()
        && p.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(c)))
    .then_some(query)
}

fn applet_state<'a>(depot: &'a Depot, res: &mut Response) -> Option<&'a AppletWebState> {
    match depot.get_typed::<AppletWebState>() {
        Ok(state) => Some(state),
        Err(_) => {
            internal_error(res, "applet web state missing");
            None
        }
    }
}

mod signatures;
use signatures::*;

/// Render the RFC 9457 Problem Details response with a registry error code. The protocol
/// surface (`/_arkret/edge/applets/*`) is part of the universal failure surface
/// in `operations-error-mapping.json`, so the `code` must come from the closed
/// `error-code-registry.json` set rather than being a free-form string.
pub(crate) fn applet_error(
    res: &mut Response,
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) {
    let envelope = arkret_wire::Problem::from_code(code, message)
        .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:"));
    let problem = envelope.with_status(status.as_u16());
    let mut output = salvo::http::Problem::new(status)
        .kind(problem.problem_type)
        .title(problem.title)
        .detail(problem.detail)
        .with_extensions(
            problem
                .extensions
                .into_iter()
                .collect::<serde_json::Map<_, _>>(),
        );
    if let Some(instance) = problem.instance {
        output = output.instance(instance);
    }
    res.render(output);
}

fn bad_request(res: &mut Response, message: impl Into<String>) {
    applet_error(res, StatusCode::BAD_REQUEST, "json_invalid", message);
}

fn unauthorized_code(res: &mut Response, code: &'static str, message: impl Into<String>) {
    applet_error(res, StatusCode::UNAUTHORIZED, code, message);
}

fn internal_error(res: &mut Response, message: impl Into<String>) {
    applet_error(
        res,
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        message,
    );
}

fn unsupported_feature(res: &mut Response, message: impl Into<String>) {
    applet_error(
        res,
        StatusCode::NOT_IMPLEMENTED,
        "unsupported_feature",
        message,
    );
}

#[cfg(test)]
mod tests;
