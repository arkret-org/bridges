//! # arkret-bridge-runtime
//!
//! A reusable **Applet bridge runtime** layered on top of the `arkret` SDK. The
//! SDK owns the protocol surface — the `AppletHandler` inbound path and the
//! authority-commit submission path on the outbound side — so this crate adds
//! *no new protocol capability*. What it factors out (so that N bridges do not
//! each re-implement it) is:
//!
//! - **Native content consumption**: managed Devices retain authenticated content and deliver it to
//!   adapters through their native content sink.
//! - **Authority-commit publishing**: a producer Event is authored, signed, and handed to the
//!   current governance Station, which returns the authority-signed `StreamCommit` that fixes the
//!   Event's position in exactly one independent commit stream. The durable [`AuthoringJournal`]
//!   retains the exact signed bytes and the exact committed reference across retries; see
//!   [`arkret_edge::ArkretEdge`] (`service_intent`, `author_and_sign`, `submit_event`).
//! - **App-runtime scaffolding**: config loading, a diesel pool + migration runner, a salvo server
//!   (applet routes + health/metrics + app webhooks), and the [`run_bridge`] orchestration loop.
//!
//! The base contract [`app::BridgeApp`] delivers authenticated native content and
//! can back non-social integrations (IoT, ticketing, CI, ...).
//! Chat/social bridge helpers live in `arkret-bridge-messaging`; this runtime
//! intentionally does not expose message-shaped APIs.
//!
//! ## Cargo features
//!
//! - `edge` (always available): the protocol edge ([`ArkretEdge`], the [`AuthoringStore`] trait +
//!   [`AuthoringJournal`], config, errors, cache/queue, and blob helpers) without diesel or salvo.
//!   A host injects its own [`AuthoringStore`]. The out-of-repo consumer `savfox`
//!   (`../../../savfox-ai/savfox`) depends on this surface with `default-features = false, features
//!   = ["edge"]` and calls e.g. `ArkretEdge::new_outbound`; check it before deleting any
//!   shared-layer pub symbol.
//! - `managed-authoring`: shared Bot/Ghost custody and typed authoring over the host
//!   `AuthoringStore`; its native DID resources and HTTP adapter are enabled with `web`.
//! - `db`: the diesel-backed database pool ([`db`]) and [`DbAuthoringStore`].
//! - `web`: the salvo HTTP service ([`web`]).
//! - `runtime` (= `db` + `web`): [`BridgeContext`] / [`BridgeApp`] / [`run_bridge`].
//! - `full` (= `db` + `web` + `runtime`) and `default` (= `full` + `sqlite`) keep the complete
//!   bridge process.

#[cfg(all(feature = "sqlite", feature = "postgres"))]
compile_error!(
    "select one database backend; for PostgreSQL use --no-default-features --features full,postgres"
);

pub mod app;
#[cfg(feature = "managed-authoring")]
pub mod applet_configuration;
mod applet_ingress;
mod arkret_edge;
mod authoring;
pub use arkret_bridge_scheduling::{backoff, queue};
pub mod blocking;
#[cfg(feature = "bot-commands")]
pub mod bot_commands;
pub mod cache;
mod completion_delivery;
mod config;
#[cfg(feature = "web")]
pub mod did_binding;
mod error;
mod file_authoring_store;
#[cfg(feature = "managed-authoring")]
mod installation_grant;
pub mod logging;

#[doc(hidden)]
pub use zeroize::Zeroize;

/// Clear the adapter-owned credential fields when the last owner drops.
#[macro_export]
macro_rules! zeroize_on_drop {
    ($owner:ty, $($field:tt),+ $(,)?) => {
        impl Drop for $owner {
            fn drop(&mut self) {
                $($crate::Zeroize::zeroize(&mut self.$field);)+
            }
        }
    };
}
#[cfg(feature = "managed-authoring")]
pub mod managed_actor_authoring;
#[cfg(feature = "managed-authoring")]
mod managed_actor_store;
mod managed_authoring;
#[cfg(feature = "managed-authoring")]
pub mod managed_device;
mod realm_governance;
mod replay_guard;
mod service_identity;
pub mod telemetry;

#[cfg(feature = "db")]
pub mod db;
#[cfg(feature = "web")]
pub mod web;

#[cfg(feature = "runtime")]
use std::sync::Arc;

pub use app::{AppletResolver, ResolvedActor, ResolvedLocation, ResolvedRealm};
#[cfg(feature = "runtime")]
pub use app::{BridgeApp, BridgeContext};
pub use arkret_edge::{ArkretEdge, PRODUCER_DIGEST_SUITE, VerifiedManagedCompletion};
#[cfg(feature = "db")]
pub use authoring::DbAuthoringStore;
pub use authoring::{AuthoringJournal, AuthoringStore, external_operation_key};
pub use backoff::{BRIDGE_RETRY, bridge_retry_delay};
pub use blocking::run_blocking;
pub use cache::{TokenCache, TokenClaim, TokenStore};
pub use completion_delivery::{CompletionAdmissionError, precheck_applet_completion_envelope};
pub use config::{
    Config, DatabaseConfig, ManagedActorAuthoringConfig, ManagedDeviceBootstrapConfig,
    WebhookRateLimitConfig,
};
#[cfg(feature = "db")]
pub use db::{DbReplayGuardStore, DbTokenStore};
pub use error::{BridgeError, Result, redact_sensitive_url_values};
pub use file_authoring_store::FileAuthoringStore;
pub use managed_authoring::{PreparedGhost, PreparedManagedActor};
pub use replay_guard::{ReplayGuardStore, ReplayGuardVerdict};
#[cfg(feature = "web")]
pub use salvo;
pub use telemetry::increment_counter;

/// Install the workspace-default rustls provider before constructing HTTP
/// clients. If a host already installed a provider, preserve that choice.
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Wire up and run a generic bridge: load config -> build the arkret edge ->
/// build the database -> start the adapter and the web service.
///
/// `app_factory` receives a ready [`BridgeContext`] and returns the
/// [`BridgeApp`] adapter. Social bridges typically call
/// [`messaging::run_message_bridge`] instead, which adds the chat helpers.
#[cfg(feature = "runtime")]
pub async fn run_bridge<A, F>(config: Config, app_factory: F) -> Result<()>
where
    A: BridgeApp,
    F: FnOnce(Arc<BridgeContext>) -> Result<A>,
{
    install_default_crypto_provider();
    config.validate_runtime()?;
    let config = Arc::new(config);

    let db = Arc::new(db::DatabaseManager::connect(&config.database)?);
    // The durable publication journal, injected into the edge.
    let store: Arc<dyn AuthoringStore> = Arc::new(DbAuthoringStore::new(db.clone())?);
    db.validate_delivery_schema().await?;

    let edge = Arc::new(ArkretEdge::new(config.clone(), store)?);

    let ctx = Arc::new(BridgeContext::new(config.clone(), edge.clone(), db)?);

    let app = Arc::new(app_factory(ctx.clone())?);
    // Resolve callback configuration before starting any background work.
    let extra = app.clone().webhook_router(ctx.clone())?;
    config.bridge.listener_ports(extra.is_some())?;
    let internal = app.clone().internal_router(ctx.clone());

    let stop = tokio_util::sync::CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    #[cfg(feature = "managed-authoring")]
    if edge
        .config()
        .arkret
        .managed_actor_authoring
        .device
        .is_some()
    {
        let mut workers = managed_device::ManagedDeviceWorkers::new(edge.clone())?
            .with_content_sink(Arc::new(app::AppContentSink {
                ctx: ctx.clone(),
                app: app.clone(),
            }));
        #[cfg(all(test, feature = "sqlite"))]
        let mut probe = lifecycle_tests::READER.try_with(Clone::clone).ok();
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut schedule = recovery_schedule();
            while run_cycle(
                &stop,
                &mut schedule,
                "device checks",
                Box::pin(workers.tick()),
            )
            .await
            {
                #[cfg(all(test, feature = "sqlite"))]
                if let Some(sender) = probe.take() {
                    let (started, check) = workers.install_lifecycle_reader();
                    assert!(sender.send((started, Box::new(check))).is_ok());
                    // Keep the injected reader active until shutdown instead of
                    // reconciling it against an empty deployment on the next tick.
                    stop.cancelled().await;
                    break;
                }
            }
            workers.shutdown().await;
            Ok(())
        });
    }
    {
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut schedule = recovery_schedule();
            while run_cycle(
                &stop,
                &mut schedule,
                "publication recovery",
                Box::pin(edge.retry_pending_publications()),
            )
            .await
            {}
            Ok(())
        });
    }

    {
        let db = ctx.db.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    _ = interval.tick() => {}
                }
                if let Err(error) = db.cleanup_expired_runtime_rows().await {
                    tracing::warn!(%error, "expired runtime row cleanup failed");
                }
            }
        });
    }
    tasks.spawn(Box::pin(web::serve(
        ctx.clone(),
        extra,
        internal,
        stop.clone(),
    )));
    tasks.spawn(app.run_until_shutdown(ctx, stop.clone()));
    tracing::info!(bridge = %config.bridge.bridge_id, "arkret bridge started");
    supervise(tasks, stop, shutdown_signal()).await
}

#[cfg(feature = "runtime")]
fn recovery_schedule() -> tokio::time::Interval {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

#[cfg(feature = "runtime")]
async fn run_cycle(
    stop: &CancellationToken,
    schedule: &mut tokio::time::Interval,
    operation: &'static str,
    work: impl Future<Output = Result<()>>,
) -> bool {
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        result = async {
            schedule.tick().await;
            work.await
        } => {
            if let Err(error) = result {
                tracing::warn!(operation, %error, "periodic bridge work failed");
            }
            true
        },
    }
}

#[cfg(all(test, feature = "runtime"))]
#[tokio::test]
async fn stalled_recovery_does_not_block_device_checks_or_shutdown() {
    let stop = CancellationToken::new();
    let started = tokio::sync::Notify::new();
    let mut first = recovery_schedule();
    let mut second = recovery_schedule();
    let publication = run_cycle(&stop, &mut first, "recovery", async {
        started.notify_one();
        std::future::pending().await
    });
    let checks = run_cycle(&stop, &mut second, "checks", async {
        started.notified().await;
        stop.cancel();
        Ok(())
    });
    let results = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(publication, checks)
    })
    .await
    .unwrap();
    assert_eq!(results, (false, true));
}

#[cfg(feature = "runtime")]
async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term =
            signal(SignalKind::terminate()).map_err(|e| BridgeError::Runtime(e.to_string()))?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.map_err(|e| BridgeError::Runtime(e.to_string())),
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .map_err(|e| BridgeError::Runtime(e.to_string()))
}

#[cfg(feature = "runtime")]
async fn supervise(
    mut tasks: tokio::task::JoinSet<Result<()>>,
    stop: tokio_util::sync::CancellationToken,
    signal: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let first = tokio::select! {
        result = signal => result,
        task = tasks.join_next() => match task {
            Some(Ok(result)) => result,
            Some(Err(error)) => Err(BridgeError::Runtime(error.to_string())),
            None => Ok(()),
        }
    };
    stop.cancel();
    let drain = async {
        while let Some(result) = tasks.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                tracing::warn!(?result, "bridge task failed during shutdown");
            }
        }
    };
    if tokio::time::timeout(std::time::Duration::from_secs(15), drain)
        .await
        .is_err()
    {
        tracing::warn!("forcing remaining bridge tasks to stop");
        tasks.shutdown().await;
    }
    first
}

#[cfg(all(test, feature = "runtime"))]
#[tokio::test]
async fn supervisor_releases_listener_and_preserves_first_result() {
    let mut address = "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap();
    for iteration in 0..20 {
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        address = listener.local_addr().unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let cancelled = stop.clone();
        let (done, joined) = tokio::sync::oneshot::channel();
        tasks.spawn(async move {
            cancelled.cancelled().await;
            drop(listener);
            done.send(()).unwrap();
            Ok(())
        });
        tasks.spawn(async move {
            if iteration % 2 == 0 {
                Ok(())
            } else {
                Err(BridgeError::App("first".into()))
            }
        });
        let result = supervise(tasks, stop, std::future::pending()).await;
        assert_eq!(result.is_ok(), iteration % 2 == 0);
        joined.await.unwrap();
    }
}

#[cfg(feature = "runtime")]
pub use tokio_util::sync::CancellationToken;
#[cfg(feature = "runtime")]
mod vendor_http;
#[cfg(feature = "runtime")]
pub use vendor_http::VendorHttp;

#[cfg(all(
    test,
    feature = "runtime",
    feature = "managed-authoring",
    feature = "sqlite"
))]
mod lifecycle_tests;
