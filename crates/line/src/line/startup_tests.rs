//! Exercise the real message-adapter startup boundary with a local database.

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arkret_bridge_messaging::{run_message_bridge, runtime};
use salvo::test::TestClient;

use super::*;

// The deployment-only archive settings must never mutate this process's env.
// The parent verifies one exact child test; only that child executes the body.
fn run_in_private_archive() -> bool {
    const CHILD: &str = "ARKRET_LINE_STARTUP_TEST_CHILD";
    static NEXT_ARCHIVE: AtomicU64 = AtomicU64::new(0);
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new("1")) {
        return false;
    }
    let temp = std::env::temp_dir().canonicalize().unwrap();
    let scratch = temp.join(format!(
        "arkret-line-startup-{}-{}",
        std::process::id(),
        NEXT_ARCHIVE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&scratch).unwrap();
    std::fs::create_dir(scratch.join("archive")).unwrap();
    std::fs::create_dir(scratch.join("custody")).unwrap();
    let key_file = scratch.join("custody/wrapping.key");
    std::fs::write(&key_file, [33u8; 32]).unwrap();
    let name = std::thread::current().name().unwrap().to_owned();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture", "--color", "never"])
        .env(CHILD, "1")
        .env("RUST_MIN_STACK", "16777216")
        .env(
            "ARKRET_MANAGER_ARCHIVE_DATABASE",
            scratch.join("archive/private.redb"),
        )
        .env("ARKRET_MANAGER_ARCHIVE_KEY_FILE", key_file)
        .output()
        .unwrap();
    assert_eq!(
        scratch.canonicalize().unwrap().parent(),
        Some(temp.as_path())
    );
    std::fs::remove_dir_all(&scratch).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "isolated startup test failed: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed;"),
        "isolated case did not execute: {stdout}"
    );
    true
}

fn config() -> runtime::Config {
    serde_json::from_value(json!({
        "bridge": {"bridge_id": "line-startup-test", "tenant_id": "line-startup-tenant"},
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
                "principal_endpoint": "https://managed-actors.example/identities/",
                "key_encryption_key_hex": "22".repeat(32)
            }
        }
    }))
    .unwrap()
}

async fn context() -> Arc<MessageContext> {
    let captured = Arc::new(Mutex::new(None));
    let saved = captured.clone();
    let error = run_message_bridge::<LineApp, _>(config(), move |ctx| {
        *saved.lock().unwrap() = Some(ctx);
        // Stop at the factory so no HTTP listener or background task is started.
        Err(BridgeError::App("context-ready".into()))
    })
    .await
    .unwrap_err();
    assert!(
        matches!(&error, BridgeError::App(message) if message == "context-ready"),
        "unexpected startup error: {error}"
    );
    captured.lock().unwrap().take().unwrap()
}

#[tokio::test]
async fn missing_callback_secret_aborts_real_message_bridge_startup() {
    if run_in_private_archive() {
        return;
    }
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
    if run_in_private_archive() {
        return;
    }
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
    if run_in_private_archive() {
        return;
    }
    assert!(
        Arc::new(PollingApp)
            .webhook_router(context().await)
            .unwrap()
            .is_none()
    );
}
