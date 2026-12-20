//! The deployment publishes one HTTPS base. The router admits unprefixed
//! operations only, so a terminating proxy strips exactly the configured
//! mount and preserves Host, path octets and query octets.
use arkret::signatures::http_signature::SignedRequestParts;

#[derive(Debug, PartialEq)]
pub(crate) struct AppletTarget {
    pub authority: String,
    pub path: String,
    pub target_uri: String,
}

pub(crate) fn public_base(value: &str) -> Result<url::Url, &'static str> {
    let base = arkret::CanonicalServiceUrl::canonicalize(value)
        .map_err(|_| "invalid Applet public base")?;
    base.require_https()
        .map_err(|_| "Applet public base must use HTTPS")?;
    Ok(base.as_url())
}

impl AppletTarget {
    pub(crate) fn new(base: &str, route: &str, query: Option<&str>) -> Result<Self, &'static str> {
        let base = public_base(base)?;
        if !route.starts_with("/_arkret/edge/applets/") {
            return Err("expected an unprefixed Applet operation");
        }
        let authority = base[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let path = format!("{}{}", base.path().trim_end_matches('/'), route);
        let mut target_uri = format!("https://{authority}{path}");
        if let Some(query) = query {
            target_uri.push('?');
            target_uri.push_str(query);
        }
        Ok(Self {
            authority,
            path,
            target_uri,
        })
    }

    // Embedders can call completion admission without the Salvo router.
    pub(crate) fn check_delivery(
        base: &str,
        request: &SignedRequestParts,
    ) -> Result<(), &'static str> {
        let expected = Self::new(
            base,
            "/_arkret/edge/applets/transactions",
            request.target_uri.split_once('?').map(|(_, query)| query),
        )?;
        if request.method != "POST"
            || request.authority != expected.authority
            || request.path != expected.path
            || request.target_uri != expected.target_uri
        {
            return Err(
                "completion target differs from the configured Applet transaction endpoint",
            );
        }
        Ok(())
    }
}

pub(crate) const DOMAIN_HEADERS: [&str; 2] = ["source-trust-domain", "destination-trust-domain"];

/// Domain values come from the deployment's Station bindings, never the
/// request itself. Return the additional covered components to the SDK.
pub(crate) fn domain_components(
    headers: &[(String, String)],
    source: &arkret::TrustDomainId,
    destination: &arkret::TrustDomainId,
) -> Result<&'static [&'static str], &'static str> {
    if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("destination-service-endpoint-digest"))
    {
        return Err("obsolete destination endpoint digest is not Applet service evidence");
    }
    let cross_domain = source != destination;
    for (name, expected) in DOMAIN_HEADERS.into_iter().zip([source, destination]) {
        let mut values = headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim());
        if values.next() != cross_domain.then_some(expected.as_str()) || values.next().is_some() {
            return Err("Applet trust domain headers differ from registered service domains");
        }
    }
    Ok(if cross_domain { &DOMAIN_HEADERS } else { &[] })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_domains_determine_the_signature_profile() {
        let source = arkret::TrustDomainId::new("ak:trust_domain:station.example").unwrap();
        let destination = arkret::TrustDomainId::new("ak:trust_domain:bridge.example").unwrap();
        let mut headers = vec![
            ("Source-Trust-Domain".into(), source.to_string()),
            ("destination-trust-domain".into(), destination.to_string()),
        ];
        assert!(domain_components(&[], &source, &source).unwrap().is_empty());
        assert!(
            domain_components(
                &[("destination-service-endpoint-digest".into(), "stale".into())],
                &source,
                &source
            )
            .is_err()
        );
        assert!(domain_components(&headers, &source, &source).is_err());
        assert!(domain_components(&[], &source, &destination).is_err());
        assert!(domain_components(&headers[..1], &source, &destination).is_err());
        assert!(domain_components(&headers, &destination, &source).is_err());
        assert_eq!(
            domain_components(&headers, &source, &destination).unwrap(),
            DOMAIN_HEADERS
        );
        headers.push(headers[0].clone());
        assert!(domain_components(&headers, &source, &destination).is_err());
    }
}
