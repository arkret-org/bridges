//! Exercise the real message-adapter startup boundary with a local database.

use std::sync::Arc;

use arkret_bridge_messaging::run_message_bridge;
use arkret_bridge_messaging::test_support::config;
use salvo::test::TestClient;

use super::*;
async fn context() -> Arc<MessageContext> {
    arkret_bridge_messaging::test_support::context::<LineApp>(config()).await
}

#[tokio::test]
async fn missing_callback_secret_aborts_real_message_bridge_startup() {
    for secret in ["", "   "] {
        let error = run_message_bridge(config(), |_| Ok(LineApp::new("local-test-token", secret)))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, BridgeError::Config(message) if message.contains("LINE channel_secret")),
            "unexpected startup error: {error}"
        );
    }
}

#[tokio::test]
async fn configured_callback_constructs_and_serves_only_its_public_route() {
    let app = Arc::new(LineApp::new("local-test-token", "local-signing-key"));
    let router = app
        .webhook_router(context().await)
        .unwrap()
        .expect("callback router");
    let service = salvo::Service::new(router);
    let response = TestClient::post("http://bridge.example/webhooks/line")
        .body("{}")
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
    let response = TestClient::get("http://bridge.example/_arkret/edge/applets/ping")
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
}

struct PollingApp;

#[async_trait]
impl MessageBridge for PollingApp {
    fn name(&self) -> &str {
        "polling-startup-test"
    }

    async fn send_to_app(
        &self,
        _ctx: Arc<MessageContext>,
        _msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        Err(BridgeError::App(
            "no outbound channel in this fixture".into(),
        ))
    }
}

#[tokio::test]
async fn polling_adapter_explicitly_selects_no_public_callback() {
    assert!(
        Arc::new(PollingApp)
            .webhook_router(context().await)
            .unwrap()
            .is_none()
    );
}
