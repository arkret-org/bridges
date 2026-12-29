//! HTTP policy for platform endpoints. DNS validation alone misses IP literals.
use std::time::Duration;

use arkret_egress_reqwest::EgressGuard;
use reqwest::{Client, IntoUrl, Method, RequestBuilder, Url};

use crate::{BridgeError, Result};

#[derive(Clone)]
pub struct VendorHttp {
    client: Client,
    guard: EgressGuard,
    origin: Option<url::Origin>,
}

impl VendorHttp {
    pub fn public() -> Result<Self> {
        Self::build(EgressGuard::public_https(), None)
    }

    pub fn loopback(base: &str) -> Result<Self> {
        Self::at_origin(base, EgressGuard::local_development().loopback_only())
    }

    /// Only adapters with an explicitly configured gateway can opt into a
    /// local endpoint. The shared vendor client never inherits this exception.
    pub fn gateway(base: &str) -> Result<Self> {
        let url = parse(base)?;
        if url.host_str() == Some("localhost")
            || arkret_egress_reqwest::literal_host_ip(&url).is_some_and(|ip| ip.is_loopback())
        {
            Self::loopback(base)
        } else {
            Self::at_origin(base, EgressGuard::public_https())
        }
    }

    fn at_origin(base: &str, guard: EgressGuard) -> Result<Self> {
        let url = parse(base)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(BridgeError::Config(
                "gateway base cannot include query or fragment".into(),
            ));
        }
        validate(&guard, &url)?;
        Self::build(guard, Some(url.origin()))
    }

    fn build(guard: EgressGuard, origin: Option<url::Origin>) -> Result<Self> {
        crate::install_default_crypto_provider();
        let client = guard
            .apply_to_client_builder(Client::builder())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| BridgeError::Runtime(format!("build platform HTTP client: {e}")))?;
        Ok(Self {
            client,
            guard,
            origin,
        })
    }

    fn request(&self, method: Method, target: impl IntoUrl) -> Result<RequestBuilder> {
        let url = parse(target)?;
        validate(&self.guard, &url)?;
        if self
            .origin
            .as_ref()
            .is_some_and(|origin| *origin != url.origin())
        {
            return Err(BridgeError::Config(
                "request outside configured gateway origin".into(),
            ));
        }
        Ok(self.client.request(method, url))
    }
    pub fn get(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::GET, url)
    }
    pub fn post(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::POST, url)
    }
    pub fn put(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::PUT, url)
    }
    pub fn patch(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::PATCH, url)
    }
    pub fn delete(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::DELETE, url)
    }
}

fn parse(target: impl IntoUrl) -> Result<Url> {
    target
        .into_url()
        .map_err(|_| BridgeError::Config("invalid platform URL".into()))
}

fn validate(guard: &EgressGuard, url: &Url) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(BridgeError::Config(
            "platform URL contains credentials or fragment".into(),
        ));
    }
    guard
        .validate_url(url, "platform HTTP")
        .map_err(|_| BridgeError::Config("platform URL denied by egress policy".into()))
}
