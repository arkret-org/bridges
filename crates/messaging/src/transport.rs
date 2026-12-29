//! Guard the connection itself, including clients pinned to reqwest 0.12 by their SDK.
#[cfg(feature = "bot-http")]
use std::sync::Arc;
use std::time::Duration;

use arkret_egress_reqwest::EgressGuard;

use crate::runtime::{BridgeError, Result};

#[cfg(feature = "bot-http")]
struct PublicDns;

#[cfg(feature = "bot-http")]
impl reqwest12::dns::Resolve for PublicDns {
    fn resolve(&self, name: reqwest12::dns::Name) -> reqwest12::dns::Resolving {
        Box::pin(async move {
            let guard = EgressGuard::public_https();
            guard.validate_host(name.as_str(), "bot API")?;
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 443))
                .await?
                .collect();
            guard.validate_addresses(name.as_str(), &addresses, "bot API")?;
            Ok(Box::new(addresses.into_iter()) as reqwest12::dns::Addrs)
        })
    }
}

/// Only for SDKs with a fixed HTTPS API hostname.
#[cfg(feature = "bot-http")]
pub fn bot_client(timeout: Duration) -> Result<reqwest12::Client> {
    reqwest12::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest12::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicDns))
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .map_err(|_| BridgeError::Runtime("bot HTTP client initialization failed".into()))
}

#[cfg(feature = "vendor-ws")]
fn socket_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(1024 * 1024))
        .max_frame_size(Some(1024 * 1024))
}

/// Keep the original WSS name for TLS and Host, but connect to the exact approved addresses.
#[cfg(feature = "vendor-ws")]
pub async fn vendor_socket(
    raw: &str,
    domain: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    let denied = || BridgeError::Runtime("platform socket unavailable".into());
    let mut url = url::Url::parse(raw).map_err(|_| denied())?;
    if url.scheme() != "wss"
        || url.port_or_known_default() != Some(443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !url
            .host_str()
            .is_some_and(|host| host.ends_with(&format!(".{domain}")))
    {
        return Err(denied());
    }
    url.set_scheme("https").map_err(|_| denied())?;
    tokio::time::timeout(Duration::from_secs(20), async {
        let locked = EgressGuard::public_https()
            .lock_url_async(&url, "platform socket")
            .await
            .map_err(|_| denied())?;
        let tcp = tokio::net::TcpStream::connect(locked.addresses())
            .await
            .map_err(|_| denied())?;
        let (stream, _) =
            tokio_tungstenite::client_async_tls_with_config(raw, tcp, Some(socket_config()), None)
                .await
                .map_err(|_| denied())?;
        Ok(stream)
    })
    .await
    .map_err(|_| denied())?
}

#[cfg(all(test, feature = "vendor-ws"))]
#[tokio::test]
async fn sockets_limit_frames_and_reject_untrusted_origins() {
    assert_eq!(socket_config().max_message_size, Some(1048576));
    assert_eq!(socket_config().max_frame_size, Some(1048576));
    for url in [
        "ws://host.dingtalk.com",
        "wss://127.0.0.1",
        "wss://notdingtalk.com",
        "wss://host.dingtalk.com:9999",
    ] {
        assert!(vendor_socket(url, "dingtalk.com").await.is_err());
    }
}
