use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

use super::*;

pub(crate) fn lifecycle_config() -> Config {
    let now = arkret_canonical::Timestamp::now();
    let identity = arkret_test_kit::service_identity::ServiceIdentityFixture::webvh_applet_service(
        &"https://bridge.example/".parse().unwrap(),
        803,
        [0x11; 32],
        "key-1",
        now - jiff::SignedDuration::from_mins(1),
        now,
    )
    .unwrap();
    let mut config = test_config();
    config.arkret.service_did = identity.resolution.normalized_did_document.id.clone();
    config.arkret.service_resolution = Some(identity.resolution);
    config
}

#[derive(Clone)]
struct Frozen {
    position: u64,
    scope: String,
    operation: String,
    event: AuthoredEvent,
}

/// Only the remote answer is controlled here. Every bridge instance uses
/// its own database connection, replay loop, signature checks and result CAS.
#[derive(Default)]
pub(crate) struct PendingProbe {
    frozen: Mutex<Option<Frozen>>,
    attempts: Mutex<Vec<Vec<u8>>>,
    submitted: Notify,
    release: Notify,
    active: AtomicUsize,
}

impl PendingProbe {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn configure(self: &Arc<Self>, edge: &ArkretEdge) {
        assert!(edge.test_station.set(self.clone()).is_ok());
    }

    pub(crate) async fn seed(&self, edge: &ArkretEdge, round: usize) {
        if self.frozen.lock().unwrap().is_some() {
            self.verify(edge).await;
        }
        let realm = RealmId::new("ak:realm:ATv-vc4S1M4y2UKNOZKUnGUsh_44w_q2QJ5JjDBYjZw5").unwrap();
        let operation = format!("restart-{round}");
        let intent = message_intent(edge, &realm, &operation);
        let scope = scope_key(&realm, intent.actor_id()).unwrap();
        let event = edge
            .author_and_sign(&realm, &operation, intent)
            .await
            .unwrap();
        let pending = edge.journal.pending_events().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].event(), event.event());
        *self.frozen.lock().unwrap() = Some(Frozen {
            position: round as u64,
            scope,
            operation,
            event,
        });
        self.attempts.lock().unwrap().clear();
    }

    pub(crate) async fn wait_submitted(&self) {
        self.submitted.notified().await;
    }

    pub(crate) fn allow(&self) {
        assert_eq!(self.attempts.lock().unwrap().len(), 2);
        self.release.notify_one();
    }

    pub(crate) fn assert_idle(&self) {
        assert_eq!(self.active.load(Ordering::SeqCst), 0);
        assert!(self.attempts.lock().unwrap().len() <= 2);
    }

    pub(crate) async fn verify(&self, edge: &ArkretEdge) {
        let expected = self.frozen.lock().unwrap().clone().unwrap();
        // Replay holds the event lock through the result write.
        let _guard = edge
            .journal
            .event_lock(expected.event.event_id())
            .lock_owned()
            .await;
        self.assert_idle();
        let bytes = serde_json::to_vec(&expected.event).unwrap();
        assert_eq!(*self.attempts.lock().unwrap(), [bytes.clone(), bytes]);
        let record = edge
            .journal
            .load_operation(&expected.scope, &expected.operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.authored.event(), expected.event.event());
        assert_eq!(record.observation_count, 1);
        assert_eq!(
            record.committed.as_ref(),
            accepted_applet(&expected.event, expected.position)
                .committed_event_refs()
                .first()
        );
        assert!(edge.journal.pending_events().await.unwrap().is_empty());
    }
}

impl TestStation for PendingProbe {
    fn station(&self, _: &RealmId) -> DidCoreId {
        project_did_to_core_id(&test_config().arkret.trusted_server_did).unwrap()
    }

    fn submit<'a>(
        &'a self,
        event: &'a AuthoredEvent,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<arkret::AppletTransactionResponseBody>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            struct Active<'a>(&'a AtomicUsize);
            impl Drop for Active<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            self.active.fetch_add(1, Ordering::SeqCst);
            let _active = Active(&self.active);
            self.attempts
                .lock()
                .unwrap()
                .push(serde_json::to_vec(event).unwrap());
            self.submitted.notify_one();
            self.release.notified().await;
            let position = self.frozen.lock().unwrap().as_ref().unwrap().position;
            Ok(accepted_applet(event, position))
        })
    }
}
