use super::*;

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
pub(super) fn managed_applet_router_with_manager_and_bundles(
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

pub(super) fn local_source_authority(config: &Config) -> Result<Arc<DidAuthority>> {
    let authority = Arc::new(DidAuthority::new(config.arkret.trust_domain.clone())?);
    seed_source_service_bindings(&authority, config)?;
    Ok(authority)
}

pub(super) fn completion_router(
    edge: Arc<crate::ArkretEdge>,
    did_authority: Arc<DidAuthority>,
) -> Router {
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

pub(super) fn buffered_response(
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
