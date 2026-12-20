//! Shared admission of a pushed, historical Realm actor creation completion.
//! Framework adapters supply HTTP coordinates; they do not select authority,
//! registration epochs, or reconstruct the delivery authentication transcript.
use arkret::signatures::generated::http_signature_contract::HttpSignatureScenario;
use arkret::signatures::http_signature::{
    Component, HttpMessageVerificationError, SignaturePolicyError, SignatureVerificationPolicy,
    SignedRequestParts, http_signature_scenario_components, parse_signature_input,
    public_key_from_bytes, validate_signed_canonical_json_body, verify_http_content_digest,
    verify_signed_canonical_json_message,
};
use arkret::{
    AppletAuthoringTransactionRequestBody, AppletDeliveryAuthenticationRecord,
    AppletDeliveryDirection, DidCoreId, DidUrl, Hash, HttpMessageSignatureAlgorithm,
    ServiceOperationId,
};

use crate::{ArkretEdge, BridgeError, VerifiedManagedCompletion};

/// Registered rejection code and diagnostic from shared completion admission.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct CompletionAdmissionError {
    pub code: &'static str,
    pub message: String,
}

impl CompletionAdmissionError {
    fn invalid(message: impl std::fmt::Display) -> Self {
        Self {
            code: "http_signature_invalid",
            message: message.to_string(),
        }
    }
}
impl From<BridgeError> for CompletionAdmissionError {
    fn from(error: BridgeError) -> Self {
        Self::invalid(error)
    }
}
impl From<HttpMessageVerificationError> for CompletionAdmissionError {
    fn from(error: HttpMessageVerificationError) -> Self {
        let code = match &error {
            HttpMessageVerificationError::MissingHeader(name)
                if name.eq_ignore_ascii_case("signature")
                    || name.eq_ignore_ascii_case("signature-input") =>
            {
                "http_signature_required"
            }
            HttpMessageVerificationError::Policy(
                SignaturePolicyError::InvalidValidityWindow
                | SignaturePolicyError::CreatedInFuture
                | SignaturePolicyError::CreatedTooOld
                | SignaturePolicyError::Expired,
            ) => "signature_window_invalid",
            _ => "http_signature_invalid",
        };
        Self {
            code,
            message: error.to_string(),
        }
    }
}

/// Verify exact content integrity and the canonical wire/envelope policy
/// before any business JSON deserialization, authority lookup or local write.
/// This is a byte-level prerequisite, not proof of signer authority.
pub fn precheck_applet_completion_envelope(
    headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<(), CompletionAdmissionError> {
    let parts = SignedRequestParts {
        method: String::new(),
        target_uri: String::new(),
        authority: String::new(),
        path: String::new(),
        headers: headers.to_vec(),
        body_digest: None,
    };
    let input = parts.header("signature-input").ok_or_else(|| {
        CompletionAdmissionError::from(HttpMessageVerificationError::MissingHeader(
            "Signature-Input",
        ))
    })?;
    parts.header("signature").ok_or_else(|| {
        CompletionAdmissionError::from(HttpMessageVerificationError::MissingHeader("Signature"))
    })?;
    // Header presence is metadata-only. A pure bearer/missing signature must
    // retain its required code, while a signed envelope missing Digest is an
    // invalid signature profile. Neither check parses business JSON.
    let digest = verify_http_content_digest(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        raw_body,
        true,
    )?;
    validate_signed_canonical_json_body(
        headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-encoding")),
        raw_body,
    )?;
    let input = parse_signature_input(&input).map_err(CompletionAdmissionError::invalid)?;
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest", "idempotency-key"],
    )
    .map_err(|error| CompletionAdmissionError::from(HttpMessageVerificationError::Policy(error)))?;
    policy
        .validate(
            &input,
            digest.as_ref().map(|digest| digest.wire_value.as_str()),
            arkret_canonical::Timestamp::now().as_second(),
        )
        .map_err(|error| {
            CompletionAdmissionError::from(HttpMessageVerificationError::Policy(error))
        })?;
    // A required binding component must have a real field value as well as
    // appearing in Signature-Input. Derive that set from the same SDK profile.
    for component in http_signature_scenario_components(
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest", "idempotency-key"],
    )
    .map_err(|error| CompletionAdmissionError::from(HttpMessageVerificationError::Policy(error)))?
    {
        if let Component::Header(name) = component
            && parts.header(&name).is_none()
        {
            return Err(CompletionAdmissionError::invalid(format!(
                "required signed binding header {name} is missing"
            )));
        }
    }
    Ok(())
}

impl ArkretEdge {
    /// Authenticate every delivery before consulting an outcome cache. This
    /// proves the local frozen candidate, current governance and manager,
    /// exact historical acceptance, and the current canonical HTTP signature.
    pub async fn admit_managed_authoring_delivery(
        &self,
        request: &SignedRequestParts,
        raw_body: &[u8],
        body: &AppletAuthoringTransactionRequestBody,
    ) -> Result<VerifiedManagedCompletion, CompletionAdmissionError> {
        precheck_applet_completion_envelope(&request.headers, raw_body)?;
        crate::applet_ingress::AppletTarget::check_delivery(
            &self.config().arkret.applet_base_url,
            request,
        )
        .map_err(CompletionAdmissionError::invalid)?;
        let mut completion = self.verify_managed_completion(body).await?;
        let config = &self.config().arkret;
        let source_domain =
            config.station_domain(completion.route.authority.current_service_id())?;
        let domains = crate::applet_ingress::domain_components(
            &request.headers,
            source_domain,
            &config.trust_domain,
        )
        .map_err(CompletionAdmissionError::invalid)?;
        let record = authenticate_http_delivery(request, raw_body, &completion, domains)?;
        completion.retained_outcome = match self
            .journal
            .managed_delivery_admission(body, &record)?
        {
            crate::managed_authoring::ManagedDeliveryAdmission::New => None,
            crate::managed_authoring::ManagedDeliveryAdmission::Accepted(outcome) => Some(outcome),
            crate::managed_authoring::ManagedDeliveryAdmission::Conflict => {
                return Err(CompletionAdmissionError {
                    code: "duplicate_conflict",
                    message: "completion differs from its durable delivery receipt".into(),
                });
            }
        };
        completion.delivery = Some(record);
        Ok(completion)
    }
}

fn authenticate_http_delivery(
    request: &SignedRequestParts,
    raw_body: &[u8],
    completion: &VerifiedManagedCompletion,
    domains: &[&str],
) -> Result<AppletDeliveryAuthenticationRecord, CompletionAdmissionError> {
    let expected = arkret::canonical::canonical_json_bytes(&completion.body)
        .map_err(CompletionAdmissionError::invalid)?;
    if raw_body != expected {
        return Err(CompletionAdmissionError::invalid(
            "completion body is not the exact canonical parsed object",
        ));
    }
    let input = parse_signature_input(&request.header("signature-input").ok_or_else(|| {
        CompletionAdmissionError::from(HttpMessageVerificationError::MissingHeader(
            "signature-input",
        ))
    })?)
    .map_err(CompletionAdmissionError::invalid)?;
    let method = DidUrl::new(input.key_id.clone()).map_err(CompletionAdmissionError::invalid)?;
    let now = arkret_canonical::Timestamp::now();
    let key = completion.route.station_key(&method, now)?;
    verify_delivery_signature(
        request,
        raw_body,
        DeliveryAuthority {
            key: &key,
            expected_source: completion.route.authority.current_service_id(),
            expected_destination: &completion.destination_id,
            registration_epoch: &completion.registration_epoch,
            domains,
        },
        now.as_second(),
    )
}

// Only the opaque verified completion selects these anchors in production.
struct DeliveryAuthority<'a> {
    key: &'a arkret::signatures::PublicKeyMaterial,
    expected_source: &'a DidCoreId,
    expected_destination: &'a DidCoreId,
    registration_epoch: &'a Hash,
    domains: &'a [&'a str],
}

fn verify_delivery_signature(
    request: &SignedRequestParts,
    raw_body: &[u8],
    authority: DeliveryAuthority<'_>,
    now: i64,
) -> Result<AppletDeliveryAuthenticationRecord, CompletionAdmissionError> {
    let DeliveryAuthority {
        key,
        expected_source,
        expected_destination,
        registration_epoch,
        domains,
    } = authority;
    let required = |name: &'static str| {
        request.header(name).ok_or_else(|| {
            CompletionAdmissionError::from(HttpMessageVerificationError::MissingHeader(name))
        })
    };
    let input = parse_signature_input(&required("signature-input")?)
        .map_err(CompletionAdmissionError::invalid)?;
    let method = DidUrl::new(input.key_id.clone()).map_err(CompletionAdmissionError::invalid)?;
    let source = DidCoreId::new(required("source-service-id")?)
        .map_err(CompletionAdmissionError::invalid)?;
    let destination = DidCoreId::new(required("destination-service-id")?)
        .map_err(CompletionAdmissionError::invalid)?;
    let signer_did = arkret::verification_method_did(method.as_str())
        .map_err(CompletionAdmissionError::invalid)?;
    let signer =
        arkret::project_did_to_core_id(&signer_did).map_err(CompletionAdmissionError::invalid)?;
    if source != *expected_source
        || signer != source
        || destination != *expected_destination
        || required("idempotency-key")?.trim().is_empty()
    {
        return Err(CompletionAdmissionError::invalid(
            "completion HTTP coordinates differ from verified authority and body",
        ));
    }
    // The framework selects the registered transaction route. Keep the exact
    // externally mounted path in the signature base (including a host prefix).
    if request.method != "POST" {
        return Err(CompletionAdmissionError::invalid(
            "completion HTTP method is not POST",
        ));
    }
    let key_bytes = key
        .ed25519_bytes()
        .map_err(CompletionAdmissionError::invalid)?;
    let public_key =
        public_key_from_bytes(&key_bytes).map_err(CompletionAdmissionError::invalid)?;
    let mut components = vec!["content-digest", "idempotency-key"];
    components.extend_from_slice(domains);
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &components,
    )
    .map_err(|error| CompletionAdmissionError::from(HttpMessageVerificationError::Policy(error)))?;
    let verified = verify_signed_canonical_json_message(
        &request.method,
        &request.target_uri,
        &request.authority,
        &request.path,
        request
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        request.header("content-encoding").is_some(),
        raw_body,
        &public_key,
        &policy,
        now,
    )?;
    let signature = verified.signature_input;
    let algorithm = match signature.algorithm.as_str() {
        "ed25519" => HttpMessageSignatureAlgorithm::Ed25519,
        _ => {
            return Err(CompletionAdmissionError::invalid(
                "unsupported verified completion signature algorithm",
            ));
        }
    };
    Ok(AppletDeliveryAuthenticationRecord {
        operation_id: ServiceOperationId::from_wire(
            ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
        )
        .ok_or_else(|| CompletionAdmissionError::invalid("missing operation descriptor"))?,
        direction: AppletDeliveryDirection::NodeToApplet,
        source_id: source,
        destination_id: destination,
        signature_label: signature.label,
        verification_method: method,
        verification_key_digest: Hash::new(arkret::canonical::canonical_digest(&key_bytes))
            .map_err(CompletionAdmissionError::invalid)?,
        signature_algorithm: algorithm,
        registration_epoch: registration_epoch.clone(),
        idempotency_key: required("idempotency-key")?,
        content_digest: verified
            .content_digest
            .ok_or_else(|| CompletionAdmissionError::invalid("missing verified Content-Digest"))?
            .wire_value,
        covered_components: signature
            .covered_components
            .iter()
            .map(Component::canonical_name)
            .collect(),
        created: signature.created,
        expires: signature.expires,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arkret::http_signature::{
        ContentDigest, ContentDigestAlgorithm, sign_http_message_for_scenario,
    };
    use arkret::{
        AppletTransactionResponseBody, IdempotencyClaim, IdempotencyDirection, IdempotencyIdentity,
        IdempotencyWindow,
    };
    use ed25519_dalek::SigningKey;

    use super::*;

    const NOW: i64 = 1_800_000_000;
    fn signature_request(
        body: &[u8],
        created: i64,
    ) -> (SignedRequestParts, arkret::signatures::PublicKeyMaterial) {
        let key = SigningKey::from_bytes(&[0x62; 32]);
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        let mut request = SignedRequestParts {
            method: "POST".into(),
            target_uri: "https://applet.example/_arkret/edge/applets/transactions".into(),
            authority: "applet.example".into(),
            path: "/_arkret/edge/applets/transactions".into(),
            headers: vec![
                (
                    "source-service-id".into(),
                    "ak:did_core:webvh:zstation".into(),
                ),
                (
                    "destination-service-id".into(),
                    "ak:did_core:webvh:zapplet".into(),
                ),
                ("idempotency-key".into(), "completion-1".into()),
                ("content-digest".into(), digest.wire_value.clone()),
            ],
            body_digest: Some(digest.wire_value),
        };
        let signed = sign_http_message_for_scenario(
            &request,
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest", "idempotency-key"],
            "sig1",
            "did:webvh:zstation:station.example#key-1",
            created,
            &key,
        )
        .unwrap();
        request
            .headers
            .push(("signature-input".into(), signed.signature_input_header));
        request
            .headers
            .push(("signature".into(), signed.signature_header));
        (
            request,
            arkret::signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
    }
    fn verify(
        request: &SignedRequestParts,
        body: &[u8],
        key: &arkret::signatures::PublicKeyMaterial,
    ) -> Result<AppletDeliveryAuthenticationRecord, CompletionAdmissionError> {
        verify_delivery_signature(
            request,
            body,
            DeliveryAuthority {
                key,
                expected_source: &DidCoreId::new("ak:did_core:webvh:zstation").unwrap(),
                expected_destination: &DidCoreId::new("ak:did_core:webvh:zapplet").unwrap(),
                registration_epoch: &Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
                domains: &[],
            },
            NOW,
        )
    }

    #[test]
    fn fresh_signature_times_preserve_completion_outcome_and_full_audit_records() {
        let body = b"{}";
        let (first, key) = signature_request(body, NOW - 10);
        let (retry, _) = signature_request(body, NOW);
        let first = verify(&first, body, &key).unwrap();
        let retry = verify(&retry, body, &key).unwrap();
        assert_ne!(first.created, retry.created);
        assert_ne!(first.expires, retry.expires);
        let binding = first.stable_digest().unwrap();
        assert_eq!(binding, retry.stable_digest().unwrap());
        let window = IdempotencyWindow::new(Duration::from_secs(300));
        let identity = IdempotencyIdentity::applet_transaction(
            IdempotencyDirection::NodeToApplet,
            first.source_id.clone(),
            first.destination_id.clone(),
            first.idempotency_key.clone(),
        );
        let body_hash = Hash::new(arkret::canonical::canonical_digest(body)).unwrap();
        let IdempotencyClaim::Fresh(lease) = window.claim(&identity, &body_hash, binding.as_str())
        else {
            panic!("expected fresh claim")
        };
        let outcome = AppletTransactionResponseBody::Accepted {
            committed_event_refs: Vec::new(),
            rejections: Vec::new(),
            retry_after_ms: None,
        };
        arkret::TransactionIdempotencyStore::record(
            &window,
            lease,
            &identity,
            body_hash.as_str(),
            binding.as_str(),
            &outcome,
        )
        .unwrap();
        match window.claim(
            &identity,
            &body_hash,
            retry.stable_digest().unwrap().as_str(),
        ) {
            IdempotencyClaim::Duplicate {
                outcome: retained, ..
            } => assert_eq!(retained, outcome),
            other => panic!("freshly re-signed exact delivery did not recover outcome: {other:?}"),
        }
        assert_eq!(serde_json::to_value(retry).unwrap()["created"], NOW);
    }

    #[test]
    fn signed_delivery_is_bound_to_current_public_mount_and_raw_query() {
        use crate::applet_ingress::AppletTarget;
        let (mut request, key) = signature_request(b"{}", NOW);
        assert!(AppletTarget::check_delivery("https://applet.example", &request).is_ok());
        assert!(AppletTarget::check_delivery("https://applet.example/new", &request).is_err());
        assert!(AppletTarget::check_delivery("https://other.example", &request).is_err());
        request.target_uri.push_str("?a=1&a=2");
        assert!(verify(&request, b"{}", &key).is_err());
        request.path = format!("/new{}", request.path);
        request.target_uri = format!("https://applet.example{}", request.path);
        assert!(AppletTarget::check_delivery("https://applet.example/new", &request).is_ok());
        assert!(verify(&request, b"{}", &key).is_err());
    }

    #[test]
    fn expired_signature_cannot_use_a_stable_cached_binding() {
        let (old, key) = signature_request(b"{}", NOW - 600);
        assert_eq!(
            verify(&old, b"{}", &key).unwrap_err().code,
            "signature_window_invalid"
        );
        let (fresh, _) = signature_request(b"{}", NOW);
        assert!(verify(&fresh, b"{}", &key).is_ok());
    }

    #[test]
    fn canonical_body_operation_source_destination_and_key_are_reverified() {
        let (request, key) = signature_request(b"{}", NOW);
        for (name, value) in [
            ("source-service-id", "ak:did_core:webvh:zother"),
            ("destination-service-id", "ak:did_core:webvh:zother"),
            ("content-encoding", "identity"),
        ] {
            let mut changed = request.clone();
            changed.headers.retain(|(header, _)| header != name);
            changed.headers.push((name.into(), value.into()));
            assert!(verify(&changed, b"{}", &key).is_err(), "{name}");
        }
        assert!(verify(&request, b"{ }", &key).is_err());
        assert!(verify(&request, b"{\"changed\":true}", &key).is_err());
        let wrong = arkret::signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: SigningKey::from_bytes(&[0x63; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
        };
        assert!(verify(&request, b"{}", &wrong).is_err());
    }
}
