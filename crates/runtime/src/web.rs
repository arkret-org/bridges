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

fn reject_ineligible_subject(
    operation: ServiceOperationId,
    req: &Request,
    res: &mut Response,
) -> bool {
    use arkret::server::http_selector::{self, SelectorError};
    match http_selector::check(
        operation,
        req.headers().keys().map(|name| name.as_str()),
        req.queries().iter_all().any(|(name, _)| name == "presign"),
        false,
    ) {
        Ok(()) => return false,
        Err(SelectorError::Unauthenticated) => {
            unauthorized_code(res, "unauthenticated", "invalid Applet subject selector")
        }
        Err(SelectorError::SignatureRequired) => unauthorized_code(
            res,
            "http_signature_required",
            "Applet HTTP signature required",
        ),
        Err(SelectorError::PresignWithAuthorization) => applet_error(
            res,
            StatusCode::BAD_REQUEST,
            "param_invalid",
            "presign conflicts with Authorization",
        ),
    }
    true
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
            if reject_ineligible_subject(operation, req, res) {
                ctrl.skip_rest();
                return;
            }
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
            if let Err(error) = verify_http_applet_request(
                req,
                &collect_headers(req),
                &bytes,
                config,
                authority.bindings(),
                None,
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
        } else if reject_ineligible_subject(operation, req, res) {
            ctrl.skip_rest();
            return;
        }
        ctrl.call_next(req, depot, res).await;
    }
}

#[cfg(any(feature = "runtime", test))]
mod operations;
#[cfg(feature = "runtime")]
pub use operations::serve;
#[cfg(test)]
use operations::{AdminWebState, admin_did_bindings_router};

fn record_applet_transaction(result: &'static str) {
    counter!("arkret_bridge_applet_transactions_total", "result" => result).increment(1);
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
            arkret_wire::ReasonCode::PARAM_INVALID,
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

mod host;
#[cfg(feature = "runtime")]
use host::local_source_authority;
#[cfg(all(feature = "runtime", feature = "managed-authoring"))]
use host::managed_applet_router_with_manager_and_bundles;
pub use host::managed_completion_router;
#[cfg(feature = "managed-authoring")]
pub use host::{
    ManagedAppletHttpHost, managed_applet_host_router, managed_applet_host_router_with_manager,
    managed_applet_router, managed_applet_router_with_manager,
};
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
    if let Err(error) = verify_http_applet_request(
        req,
        &headers,
        bytes,
        &state.config,
        state.did_authority.bindings(),
        Some(&route),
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
                    arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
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
    let target = match request_target(req, &state.edge.config().arkret.applet_base_url) {
        Ok(target) => target,
        Err(error) => {
            unauthorized_code(res, error.code, error.message);
            return;
        }
    };
    let request = arkret::signatures::http_signature::SignedRequestParts {
        method: req.method().as_str().to_owned(),
        target_uri: target.target_uri,
        authority: target.authority,
        path: target.path,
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
            let status = if error.code == arkret_wire::ErrorCode::DUPLICATE_CONFLICT {
                StatusCode::CONFLICT
            } else if error.code == arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE {
                StatusCode::SERVICE_UNAVAILABLE
            } else if error.code == arkret_wire::ErrorCode::RATE_LIMITED {
                StatusCode::TOO_MANY_REQUESTS
            } else if error.code == arkret_wire::ErrorCode::CAPABILITY_DENIED {
                StatusCode::FORBIDDEN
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
    if &crate::managed_authoring::creation_actor(&original.event)? != actor
        || creation.applet_id.as_str() != state.edge.applet_id()
    {
        return Err(BridgeError::App("unknown managed actor".into()));
    }
    let route = state.edge.realm_route(&id.realm_id).await?;
    verify_http_applet_request(
        req,
        &collect_headers(req),
        bytes,
        &state.config,
        state.did_authority.bindings(),
        Some(&route),
        &["content-digest"],
    )
    .map_err(|error| BridgeError::App(error.message))?;
    let selector = arkret::CurrentSelector::RealmActorState {
        actor_id: actor.clone(),
    };
    let material = route
        .material(
            &arkret::RealmActorMaterialRequestBody::Current {
                actor_id: actor.clone(),
                request_nonce: crate::realm_governance::nonce()?,
                selector: selector.clone(),
            },
            &arkret::ActorId::service(state.edge.service_actor_id().clone()),
        )
        .await?;
    let arkret::RealmActorMaterial::Current { entry } = &material.material().material else {
        return Err(BridgeError::App("manager current unavailable".into()));
    };
    let manager = match entry {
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
    }
    .ok_or_else(|| BridgeError::App("manager current unavailable".into()))?;
    let manager: arkret_models_applet::RealmActorStateValue = serde_json::from_value(manager)?;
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
            Some(&route),
            &[],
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
        Ok(body) if body.protocol == protocol => res.render(Json(body)),
        Ok(_) => internal_error(res, "Applet protocol response mismatch"),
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
            query.external_instance_id.as_deref(),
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
                .external_instance_id
                .is_some_and(|id| Some(id) != origin.external_instance_id)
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
        Err(BridgeError::Rejected(_)) => applet_error(
            res,
            StatusCode::BAD_REQUEST,
            "param_invalid",
            "ambiguous location; specify external_instance_id",
        ),
        Err(_) => internal_error(res, "portal lookup unavailable"),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocationQuery {
    protocol: String,
    external_id: String,
    external_instance_id: Option<String>,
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
    let valid = |id: &str| arkret_wire::validate_bounded_non_typed_identifier(id, 256).is_ok();
    (arkret_wire::valid_ghost_protocol(&query.protocol)
        && valid(&query.external_id)
        && query.external_instance_id.as_deref().is_none_or(valid))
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
    arkret::server::salvo::render_problem(res, status, envelope);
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
