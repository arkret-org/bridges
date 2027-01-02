use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, Semaphore};

use super::*;

struct Stations {
    fast: RealmId,
    other_slow: Vec<RealmId>,
    started: Semaphore,
    release: Semaphore,
    fast_calls: AtomicUsize,
    second_fast: Notify,
}

impl TestStation for Stations {
    fn station(&self, realm: &RealmId) -> DidCoreId {
        DidCoreId::new(if realm == &self.fast {
            "ak:did_core:web:fast.example"
        } else if self.other_slow.contains(realm) {
            "ak:did_core:web:other-slow.example"
        } else {
            "ak:did_core:web:slow.example"
        })
        .unwrap()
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
            let position = if event.require_realm_id()? == self.fast {
                match self.fast_calls.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        self.started.acquire_many(4).await.unwrap().forget();
                        0
                    }
                    1 => {
                        self.second_fast.notify_one();
                        1
                    }
                    _ => panic!("settled fast publication submitted twice"),
                }
            } else {
                self.started.add_permits(1);
                self.release.acquire().await.unwrap().forget();
                0
            };
            Ok(accepted_applet(event, position))
        })
    }
}

#[tokio::test]
async fn two_saturated_stations_do_not_block_independent_realm_settlement() {
    let store = Arc::new(MemoryAuthoringStore::default());
    let edge = test_edge(store.clone());
    let mut realms = (1..=9)
        .map(|byte| {
            RealmId::from_event_id(&arkret::EventId::from_digest(
                DigestSuite::Sha256,
                [byte; 32],
            ))
        })
        .collect::<Vec<_>>();
    // Put the fast Realm behind eight slow Realms in journal traversal order.
    realms.sort();
    let fast = realms.pop().unwrap();
    for realm in &realms {
        edge.author_and_sign(realm, "slow", message_intent(&edge, realm, "slow"))
            .await
            .unwrap();
    }
    let first = edge
        .author_and_sign(&fast, "first", message_intent(&edge, &fast, "first"))
        .await
        .unwrap();
    edge.author_and_sign(&fast, "second", message_intent(&edge, &fast, "second"))
        .await
        .unwrap();
    drop(edge);

    let edge = test_edge(store);
    let stations = Arc::new(Stations {
        fast,
        other_slow: realms[4..].to_vec(),
        started: Semaphore::new(0),
        release: Semaphore::new(0),
        fast_calls: AtomicUsize::new(0),
        second_fast: Notify::new(),
    });
    assert!(edge.test_station.set(stations.clone()).is_ok());
    let observe = async {
        stations.second_fast.notified().await;
        let scope = scope_key(&stations.fast, &first.actor_id).unwrap();
        let first_row = edge
            .journal
            .load_operation(&scope, "first")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_row.committed.unwrap().event_id, *first.event_id());
        assert_eq!(
            stations.started.available_permits(),
            0,
            "more than two concurrent requests per slow Station"
        );
        stations.release.add_permits(realms.len());
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (result, ()) = tokio::join!(edge.retry_pending_publications(), observe);
        result.unwrap();
    })
    .await
    .expect("fast Station was blocked by slow Station");
    assert!(edge.journal.pending_events().await.unwrap().is_empty());
    assert_eq!(stations.release.available_permits(), 0);
    assert_eq!(stations.fast_calls.load(Ordering::SeqCst), 2);
}
