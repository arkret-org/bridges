use super::*;

pub(super) fn verify_http_applet_get_request(
    req: &Request,
    config: &Config,
    bindings: &AcceptedDidBindings,
) -> std::result::Result<(), HttpSignatureReject> {
    let headers = collect_headers(req);
    verify_http_applet_request(req, &headers, &[], config, bindings, None, &[])
}

pub(super) fn verify_http_applet_request(
    req: &Request,
    headers: &[(String, String)],
    body: &[u8],
    config: &Config,
    bindings: &AcceptedDidBindings,
    realm_route: Option<&crate::realm_governance::RealmRoute>,
    additional_required: &[&str],
) -> std::result::Result<(), HttpSignatureReject> {
    if req.headers().iter().any(|(name, value)| {
        matches!(
            name.as_str(),
            "source-trust-domain"
                | "destination-trust-domain"
                | "source-service-id"
                | "destination-service-id"
                | "destination-service-endpoint-digest"
                | "signature"
                | "signature-input"
                | "idempotency-key"
                | "content-digest"
        ) && value.to_str().is_err()
    }) {
        return Err(http_signature_invalid("non-text Applet signature header"));
    }
    let signature_input_header = header_value_from(headers, "signature-input")
        .ok_or_else(|| http_signature_required("Signature-Input header is required"))?;
    let signature_input = parse_signature_input(&signature_input_header)
        .map_err(|err| http_signature_invalid(err.to_string()))?;
    let crate::applet_ingress::AppletTarget {
        target_uri,
        authority,
        path,
    } = request_target(req, &config.arkret.applet_base_url)?;
    let mut required = additional_required.to_vec();
    if req.headers().contains_key("idempotency-key") && !required.contains(&"idempotency-key") {
        required.push("idempotency-key");
    }
    let now = arkret_canonical::Timestamp::now();
    let now_unix_seconds = now.as_second();
    let key_id_url = DidUrl::new(signature_input.key_id.clone()).map_err(|err| {
        http_signature_invalid(format!(
            "HTTP signature keyid `{}` is not a valid DID URL: {err}",
            signature_input.key_id
        ))
    })?;
    let signer_did = verification_method_did(&key_id_url).map_err(http_signature_invalid)?;
    let signer_id =
        project_did_to_core_id(&signer_did).map_err(|e| http_signature_invalid(e.to_string()))?;
    // Pinned source keys may cover multiple Stations. A Realm-bound
    // request additionally has to match the current verified governance key.
    if realm_route.is_some_and(|route| route.authority.current_service_id() != &signer_id) {
        return Err(http_signature_invalid(
            "HTTP source differs from verified governance",
        ));
    }

    let origin = header_value_from(headers, SOURCE_SERVICE_ID_HEADER)
        .ok_or_else(|| http_signature_invalid("Source-Service-ID header is required"))?;
    let origin = DidCoreId::new(origin).map_err(|error| {
        http_signature_invalid(format!(
            "Source-Service-ID is not a valid service id: {error}"
        ))
    })?;
    if origin != signer_id {
        return Err(http_signature_invalid(
            "HTTP source differs from verified governance",
        ));
    }

    let destination = header_value_from(headers, DESTINATION_SERVICE_ID_HEADER)
        .ok_or_else(|| http_signature_invalid("Destination-Service-ID header is required"))?;
    let destination = DidCoreId::new(destination).map_err(|error| {
        http_signature_invalid(format!(
            "Destination-Service-ID is not a valid service id: {error}"
        ))
    })?;
    let bridge_service_id =
        project_did_to_core_id(&config.arkret.service_did).map_err(|error| {
            http_signature_invalid(format!(
                "configured bridge service DID cannot be projected: {error}"
            ))
        })?;
    if destination != bridge_service_id {
        return Err(http_signature_invalid(
            "HTTP signature destination service id does not match this bridge",
        ));
    }

    let source_domain = config
        .arkret
        .station_domain(&signer_id)
        .map_err(|error| http_signature_invalid(error.to_string()))?;
    required.extend_from_slice(
        crate::applet_ingress::domain_components(
            headers,
            source_domain,
            &config.arkret.trust_domain,
        )
        .map_err(http_signature_invalid)?,
    );
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &required,
    )
    .map_err(|error| map_http_signature_error(HttpMessageVerificationError::Policy(error)))?;
    // The HTTP Message Signature is authenticated against the accepted
    // **source service** binding — the only purpose a bridge accepts. The
    // binding came from configuration at startup, so this is a pure in-memory
    // lookup, and a method with no acceptance fails closed instead of
    // triggering one.
    let public_key_bytes = if let Some(route) = realm_route {
        route
            .station_key(&key_id_url, now)
            .map_err(|e| http_signature_invalid(e.to_string()))?
            .ed25519_bytes()
            .map_err(|e| http_signature_invalid(e.to_string()))?
    } else {
        let accepted = bindings
            .source_service(&signer_did, &key_id_url, now)
            .map_err(|err| match err {
                BindingLookupError::Missing => http_signature_invalid(format!(
                    "verification method {key_id_url} is not trusted"
                )),
                BindingLookupError::NotUsable { .. } => http_signature_invalid(format!(
                    "source service verification method {key_id_url} is no longer accepted: {err}"
                )),
            })?;
        public_key_material_from_binding(&accepted, &key_id_url)
            .map_err(|err| http_signature_invalid(err.to_string()))?
            .ed25519_bytes()
            .map_err(|err| http_signature_invalid(err.to_string()))?
    };
    let public_key = public_key_from_bytes(&public_key_bytes)
        .map_err(|err| http_signature_invalid(err.to_string()))?;
    let pairs = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    if req.method() == salvo::http::Method::POST {
        verify_signed_canonical_json_message(
            req.method().as_str(),
            &target_uri,
            &authority,
            &path,
            pairs,
            req.headers().contains_key("content-encoding"),
            body,
            &public_key,
            &policy,
            now_unix_seconds,
        )
    } else {
        if req.headers().contains_key("content-digest") {
            return Err(http_signature_invalid(
                "empty Applet GET forbids Content-Digest",
            ));
        }
        verify_signed_http_message(
            req.method().as_str(),
            &target_uri,
            &authority,
            &path,
            pairs,
            body,
            &public_key,
            &policy,
            now_unix_seconds,
        )
    }
    .map_err(map_http_signature_error)?;
    Ok(())
}

pub(super) fn seed_source_service_bindings(
    authority: &DidAuthority,
    config: &Config,
) -> Result<()> {
    let now = arkret_canonical::Timestamp::now();
    for method in &config.arkret.trusted_verification_methods {
        // Normalize every accepted key form (raw / multibase / JWK) to the
        // multibase representation a DID document publishes, so the pinned
        // document is exactly what the SDK verifier expects to read back.
        let key_bytes = method.public_key.ed25519_bytes().map_err(|err| {
            BridgeError::Config(format!(
                "arkret.trusted_verification_methods[] key for `{}` \
                 is not a usable Ed25519 key: {err}",
                method.verification_method,
            ))
        })?;
        authority
            .accept_configured_source_service_key(
                &method.verification_method,
                &arkret::ed25519_pubkey_to_did_key_multibase(&key_bytes),
                now,
            )
            .map_err(BridgeError::Config)?;
    }
    Ok(())
}

pub(super) fn collect_headers(req: &Request) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect()
}

fn header_value_from(headers: &[(String, String)], name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let values: Vec<&str> = headers
        .iter()
        .filter(|(candidate, _)| candidate.eq_ignore_ascii_case(&lower))
        .map(|(_, value)| value.trim())
        .filter(|value| !value.trim().is_empty())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

pub(super) fn request_target(
    req: &Request,
    base: &str,
) -> std::result::Result<crate::applet_ingress::AppletTarget, HttpSignatureReject> {
    let uri = req.uri();
    let target = crate::applet_ingress::AppletTarget::new(base, uri.path(), uri.query())
        .map_err(http_signature_invalid)?;
    // Salvo can synthesize an absolute URI with the cleartext listener scheme
    // after TLS termination. Only the configured external scheme is evidence.
    let mut hosts = req.headers().get_all("host").iter();
    let host = hosts
        .next()
        .map(|value| value.to_str())
        .transpose()
        .map_err(|_| http_signature_invalid("invalid Host"))?;
    let authority = uri.authority().map(|value| value.as_str());
    if hosts.next().is_some()
        || (host.is_none() && authority.is_none())
        || [host, authority]
            .into_iter()
            .flatten()
            .any(|value| !value.eq_ignore_ascii_case(&target.authority))
    {
        return Err(http_signature_invalid(
            "request authority differs from the Applet public base",
        ));
    }
    Ok(target)
}

fn http_signature_required(message: impl Into<String>) -> HttpSignatureReject {
    HttpSignatureReject {
        code: "http_signature_required",
        message: message.into(),
    }
}

fn http_signature_invalid(message: impl Into<String>) -> HttpSignatureReject {
    HttpSignatureReject {
        code: "http_signature_invalid",
        message: message.into(),
    }
}

fn signature_window_invalid(message: impl Into<String>) -> HttpSignatureReject {
    HttpSignatureReject {
        code: "signature_window_invalid",
        message: message.into(),
    }
}

fn map_http_signature_error(err: HttpMessageVerificationError) -> HttpSignatureReject {
    let message = err.to_string();
    match err {
        HttpMessageVerificationError::MissingHeader(_) => http_signature_required(message),
        HttpMessageVerificationError::Policy(
            SignaturePolicyError::InvalidValidityWindow
            | SignaturePolicyError::CreatedInFuture
            | SignaturePolicyError::CreatedTooOld
            | SignaturePolicyError::Expired,
        ) => signature_window_invalid(message),
        HttpMessageVerificationError::Policy(_)
        | HttpMessageVerificationError::Signature(_)
        | HttpMessageVerificationError::ContentEncodingNotAllowed
        | HttpMessageVerificationError::NonCanonicalJson(_) => http_signature_invalid(message),
    }
}
