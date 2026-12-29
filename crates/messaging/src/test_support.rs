//! Local startup and HTTP fixtures. Never starts a production listener.
use std::sync::Mutex;

use salvo::test::TestClient;

use super::*;

pub fn config() -> runtime::Config {
    serde_json::from_value(json!({
        "bridge": {"bridge_id": "line", "tenant_id": "fixture-tenant"},
        "database": {"url": "sqlite://:memory:", "pool_size": 1},
        "arkret": {
            "server_url": "https://station.example",
            "applet_base_url": "https://bridge.example",
            "service_did": "did:webvh:z6mkbridge:bridge.example",
            "trust_domain": "ak:trust_domain:example.net",
            "applet_id": "ak:applet:01904100-0000-7000-8000-000000000001",
            "signing_key_seed_hex": "11".repeat(32),
            "verification_method_fragment": "#key-1",
            "trusted_server_did": "did:webvh:z6mkstation:station.example",
            "applet_namespaces": {"realms": [], "handles": []},
            "managed_actor_authoring": {
                "key_encryption_key_hex": "22".repeat(32)
            }
        }
    }))
    .unwrap()
}

pub async fn context<M: MessageBridge>(config: runtime::Config) -> Arc<MessageContext> {
    let captured = Arc::new(Mutex::new(None));
    let saved = captured.clone();
    let error = Box::pin(run_message_bridge::<M, _>(config, move |ctx| {
        *saved.lock().unwrap() = Some(ctx);
        // Stop at the factory so no HTTP listener or background task is started.
        Err(BridgeError::App("context-ready".into()))
    }))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, BridgeError::App(message) if message == "context-ready"),
        "unexpected startup error: {error}"
    );
    captured.lock().unwrap().take().unwrap()
}

pub async fn rejects_invalid_callbacks<C, M, F>(path: &str, route: &str, factory: F)
where
    C: serde::de::DeserializeOwned,
    M: MessageBridge,
    F: FnOnce(C, Arc<MessageContext>) -> Result<M>,
{
    let sample = runtime::Config::load(path).unwrap();
    let mut cfg = config();
    cfg.bridge = sample.bridge;
    cfg.bridge.tenant_id = Some("fixture-tenant".into());
    cfg.app = sample.app;
    match route {
        "webhooks/wechat" => cfg.app["encoding_aes_key"] = "A".repeat(43).into(),
        "webhooks/googlechat" => cfg.app["inbound_jwt"]["audience"] = "123".into(),
        "api/messages" => {
            cfg.app["graph"]["tenant_id"] = "01234567-89ab-cdef-0123-456789abcdef".into()
        }
        _ => {}
    }
    let raw = cfg.app.clone();
    for field in [
        "app_secret",
        "verify_token",
        "verification_token",
        "webhook_token",
        "signing_secret",
        "channel_secret",
        "callback_key",
        "app_password",
    ] {
        if raw.get(field).is_some() {
            let mut invalid = cfg.clone();
            invalid.app[field] = "  ".into();
            assert!(crate::cli::provider_config::<C>(&mut invalid).is_err());
        }
    }
    let app = crate::cli::provider_config::<C>(&mut cfg).unwrap();
    let ctx = context::<M>(cfg).await;
    let adapter = Arc::new(factory(app, ctx.clone()).unwrap());
    let service = salvo::Service::new(adapter.webhook_router(ctx).unwrap().unwrap());
    let url = format!("http://bridge.example/{route}");
    let original = r#"{"events":[],"entry":[],"time":1}"#;
    if let Some((header, signature)) = signed_header(route, &raw, original.as_bytes()) {
        let tampered = TestClient::post(&url)
            .add_header(header, signature.clone(), true)
            .body(format!("{original} "))
            .send(&service)
            .await;
        assert_eq!(
            tampered.status_code,
            Some(salvo::http::StatusCode::UNAUTHORIZED)
        );
        let original_response = TestClient::post(&url)
            .add_header(header, signature, true)
            .body(original)
            .send(&service)
            .await;
        if route == "webhooks/qq" {
            assert_eq!(
                original_response.status_code,
                Some(salvo::http::StatusCode::UNAUTHORIZED)
            );
        } else {
            assert_eq!(
                original_response.status_code,
                Some(salvo::http::StatusCode::OK)
            );
        }
    }
    for forged in [false, true] {
        let mut request = TestClient::post(&url);
        if forged {
            for (header, value) in [
                ("authorization", "Bearer invalid"),
                ("x-hub-signature-256", "sha256=bad"),
                ("x-line-signature", "bad"),
                ("x-signature", "sha1=bad"),
                ("x-lark-signature", "bad"),
            ] {
                request = request.add_header(header, value, true);
            }
        }
        let body = if route == "webhooks/wechat" {
            "<xml><Encrypt>bad</Encrypt></xml>"
        } else {
            r#"{"type":"message"}"#
        };
        let response = request.body(body).send(&service).await;
        assert_eq!(
            response.status_code,
            Some(salvo::http::StatusCode::UNAUTHORIZED),
            "{route} forged={forged}"
        );
    }
}

/// A local issuer and a channel-endorsed RSA key set for HTTP delivery tests.
pub fn signed_callback(claims: Value) -> (String, Value) {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

    use crate::webhook::jwt_fixture::{KEY_1_N, KEY_1_PEM};
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("fixture".into());
    let token = encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(KEY_1_PEM.as_bytes()).unwrap(),
    )
    .unwrap();
    let keys = json!({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"fixture","n":KEY_1_N,"e":"AQAB","endorsements":["msteams"]}]});
    (token, keys)
}

fn signed_header(route: &str, app: &Value, body: &[u8]) -> Option<(&'static str, String)> {
    use base64::Engine;
    use hmac::{Hmac, KeyInit, Mac};
    match route {
        "webhooks/whatsapp" | "webhooks/messenger" | "webhooks/line" => {
            let line = route == "webhooks/line";
            let secret = &app[if line { "channel_secret" } else { "app_secret" }];
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_str()?.as_bytes()).ok()?;
            mac.update(body);
            let bytes = mac.finalize().into_bytes();
            Some(if line {
                (
                    "x-line-signature",
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                )
            } else {
                (
                    "x-hub-signature-256",
                    format!("sha256={}", hex::encode(bytes)),
                )
            })
        }
        "webhooks/qq" => {
            let mut mac =
                Hmac::<sha1::Sha1>::new_from_slice(app["signing_secret"].as_str()?.as_bytes())
                    .ok()?;
            mac.update(body);
            Some((
                "x-signature",
                format!("sha1={}", hex::encode(mac.finalize().into_bytes())),
            ))
        }
        _ => None,
    }
}

/// Count actual network requests for callback authentication and corroboration.
pub fn serve_evidence(
    listener: tokio::net::TcpListener,
    response: impl Fn(&str) -> Value + Send + 'static,
) -> (
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let counter = Arc::new(AtomicUsize::new(0));
    let calls = counter.clone();
    let mock = tokio::spawn(async move {
        loop {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(io.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let body = response(request.split_whitespace().nth(1).unwrap());
            calls.fetch_add(1, Ordering::SeqCst);
            io.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}").as_bytes()).await.unwrap();
        }
    });
    (counter, mock)
}
