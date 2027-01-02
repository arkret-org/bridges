use std::net::TcpListener;

use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::arkret_edge::tests::lifecycle::PendingProbe;
use crate::arkret_edge::tests::lifecycle_config;

type ReaderProbe = (oneshot::Receiver<()>, Box<dyn Fn() + Send>);

tokio::task_local! {
    pub(super) static READER: mpsc::UnboundedSender<ReaderProbe>;
}

struct Adapter {
    exit: Arc<tokio::sync::Notify>,
    fail: bool,
}

#[async_trait::async_trait]
impl BridgeApp for Adapter {
    fn name(&self) -> &str {
        "restart"
    }

    async fn run(self: Arc<Self>, _: Arc<BridgeContext>) -> Result<()> {
        self.exit.notified().await;
        if self.fail {
            Err(BridgeError::App("adapter exit".into()))
        } else {
            Ok(())
        }
    }

    fn webhook_router(self: Arc<Self>, _: Arc<BridgeContext>) -> Result<Option<salvo::Router>> {
        Ok(Some(salvo::Router::new()))
    }
}

fn ports() -> [u16; 3] {
    let reserved = [(); 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    reserved
        .each_ref()
        .map(|socket| socket.local_addr().unwrap().port())
}

async fn cycle(config: Config, pending: Arc<PendingProbe>, interrupt: bool, fail: bool) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ready, app) = oneshot::channel();
    let ops = config.bridge.ops_port.unwrap();
    let station = pending.clone();
    let exit = Arc::new(tokio::sync::Notify::new());
    let trigger = exit.clone();
    let bridge = READER.scope(
        tx,
        run_bridge(config, move |ctx| {
            station.configure(&ctx.edge);
            let exit = trigger;
            let adapter = Adapter { exit, fail };
            ready.send(Arc::downgrade(&ctx)).unwrap();
            Ok(adapter)
        }),
    );
    tokio::pin!(bridge);
    let observe = async {
        let weak = app.await.unwrap();
        let (started, check) = rx.recv().await.unwrap();
        started.await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{ops}/health");
        loop {
            match client.get(&url).send().await {
                Ok(response) => {
                    assert!(response.status().is_success());
                    break;
                }
                Err(error) if error.is_connect() => tokio::task::yield_now().await,
                Err(error) => panic!("{error}"),
            }
        }
        pending.wait_submitted().await;
        if !interrupt {
            pending.allow();
            pending.verify(&weak.upgrade().unwrap().edge).await;
        }
        (weak, check)
    };
    let (weak, check) = tokio::select! {
        result = &mut bridge => panic!("bridge exited before adapter: {result:?}"),
        observed = observe => observed,
    };
    exit.notify_one();
    let result = bridge.await;
    if fail {
        assert!(
            matches!(result, Err(BridgeError::App(ref msg)) if msg == "adapter exit"),
            "{result:?}"
        );
    } else {
        result.unwrap();
    }
    check();
    pending.assert_idle();
    assert!(
        weak.upgrade().is_none(),
        "bridge context retained after shutdown"
    );
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires an empty BRIDGE_LIFECYCLE_TEST_DATABASE_URL"
)]
async fn local_reader_shutdown_and_pending_publication_survive_twenty_restarts() {
    #[cfg(feature = "sqlite")]
    let dir = tempfile::tempdir().unwrap();
    let mut config = lifecycle_config();
    let [admin, ops, webhook] = ports();
    config.bridge.admin_port = Some(admin);
    config.bridge.ops_port = Some(ops);
    config.bridge.port = webhook;
    config.bridge.webhook_bind = "127.0.0.1".into();
    #[cfg(feature = "sqlite")]
    let url = dir.path().join("bridge.sqlite").display().to_string();
    #[cfg(feature = "postgres")]
    let url =
        std::env::var("BRIDGE_LIFECYCLE_TEST_DATABASE_URL").expect("provide an isolated database");
    config.database.url = url;
    config.arkret.managed_actor_authoring.device = Some(ManagedDeviceBootstrapConfig {
        actions: vec![arkret_wire::CapabilityActionId::EventRead],
        lifetime_seconds: 600,
        mls: true,
        key_package_inventory_target: 8,
    });
    // A late webhook bind failure must release the already bound planes.
    let occupied = TcpListener::bind(("127.0.0.1", webhook)).unwrap();
    let failure = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        run_bridge(config.clone(), |_| {
            Ok(Adapter {
                exit: Arc::new(tokio::sync::Notify::new()),
                fail: false,
            })
        }),
    )
    .await
    .expect("failed web startup retained the adapter");
    assert!(
        matches!(failure, Err(BridgeError::Runtime(ref message))
        if message.starts_with(&format!("bind 127.0.0.1:{webhook}:"))),
        "{failure:?}"
    );
    drop(occupied);
    let pending = PendingProbe::new();
    let reopen = || {
        let db = Arc::new(db::DatabaseManager::connect(&config.database).unwrap());
        let store = Arc::new(DbAuthoringStore::new(db).unwrap());
        ArkretEdge::new(Arc::new(config.clone()), store).unwrap()
    };
    for round in 0..20 {
        pending.seed(&reopen(), round).await;
        for interrupt in [true, false] {
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                cycle(
                    config.clone(),
                    pending.clone(),
                    interrupt,
                    interrupt == (round % 2 == 0),
                ),
            )
            .await
            .expect("bridge cycle timed out");
            for port in [admin, ops, webhook] {
                drop(TcpListener::bind(("127.0.0.1", port)).unwrap());
            }
        }
    }
    let edge = reopen();
    pending.configure(&edge);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        edge.retry_pending_publications(),
    )
    .await
    .expect("settled event replayed")
    .unwrap();
    pending.verify(&edge).await;
}
