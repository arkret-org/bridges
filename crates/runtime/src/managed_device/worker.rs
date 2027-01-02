//! Independent workers retain one genuine Device reader per host incarnation.

use std::collections::{BTreeMap, BTreeSet};

use arkret_bridge_scheduling::VendorCooldown;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use super::*;

struct Worker {
    device: Arc<ManagedDevice>,
    reader: Arc<ManagedDeviceReader>,
    task: JoinHandle<()>,
    retired: bool,
}
impl Drop for Worker {
    fn drop(&mut self) {
        // Invalidate late results synchronously, before task cancellation is
        // next polled. Durable work stays in the host's encrypted custody.
        self.reader.retire();
        self.task.abort();
    }
}

/// Retain this set across host ticks and drop it with the Applet instance.
/// Each worker owns its own protocol progress; a slow Account cannot hold
/// the other Devices behind its network operations.
pub struct ManagedDeviceWorkers {
    runtime: Arc<ManagedDeviceRuntime>,
    limits: Arc<WorkerLimits>,
    workers: BTreeMap<String, Worker>,
    content_sink: Option<Arc<dyn NativeContentSink>>,
    configurations: Arc<crate::applet_configuration::AppletConfigurationRecovery>,
    configuration_recovery: Option<JoinHandle<Result<usize>>>,
}

impl Drop for ManagedDeviceWorkers {
    fn drop(&mut self) {
        if let Some(task) = &self.configuration_recovery {
            task.abort();
        }
    }
}

impl ManagedDeviceWorkers {
    pub fn new(edge: Arc<ArkretEdge>) -> Result<Self> {
        Ok(Self {
            configurations: Arc::new(
                crate::applet_configuration::AppletConfigurationRecovery::new(edge.clone())?,
            ),
            configuration_recovery: None,
            runtime: Arc::new(ManagedDeviceRuntime::new(edge)?),
            limits: Arc::new(WorkerLimits::new()),
            workers: BTreeMap::new(),
            content_sink: None,
        })
    }

    pub fn with_content_sink(mut self, sink: Arc<dyn NativeContentSink>) -> Self {
        self.content_sink = Some(sink);
        self
    }

    /// Explicit host shutdown waits for cancelled network futures to release
    /// their private stores. Drop still retires every reader immediately.
    pub async fn shutdown(mut self) {
        if let Some(mut task) = self.configuration_recovery.take() {
            task.abort();
            let _ = (&mut task).await;
        }
        for worker in self.workers.values_mut() {
            worker.reader.retire();
            worker.task.abort();
        }
        for worker in self.workers.values_mut() {
            let _ = (&mut worker.task).await;
        }
    }

    pub async fn tick(&mut self) -> Result<()> {
        // These operations carry native HTTP/MLS futures with substantial state.
        // Keep their storage outside the caller's and worker's default thread stacks.
        if self
            .configuration_recovery
            .as_ref()
            .is_some_and(|task| task.is_finished())
            && let Some(task) = self.configuration_recovery.take()
        {
            match task.await {
                Ok(Ok(_)) => {}
                result => tracing::warn!(?result, "configuration recovery will retry"),
            }
        }
        if self.configuration_recovery.is_none() {
            let configurations = self.configurations.clone();
            self.configuration_recovery = Some(tokio::spawn(async move {
                Box::pin(configurations.recover_accepted_configurations()).await
            }));
        }
        use futures::StreamExt as _;
        let runtime = &self.runtime;
        futures::stream::iter(self.workers.values_mut().filter(|worker| !worker.retired))
            .for_each_concurrent(8, |worker| async move {
                let reason = match Box::pin(runtime.endpoint_active(&worker.device)).await {
                    Ok(true) => return,
                    Ok(false) => "inactive",
                    Err(reason) => reason,
                };
                worker.retired = true;
                worker.reader.retire();
                worker.task.abort();
                crate::increment_counter(
                    "arkret_bridge_reader_retirements_total",
                    [("reason", reason.into())],
                );
                tracing::warn!(reason, "managed Device reader stopped after endpoint check");
            })
            .await;
        let devices = Box::pin(self.runtime.bootstrap_configured_devices()).await?;
        if !self
            .runtime
            .edge
            .device_config()
            .is_some_and(|config| config.mls)
        {
            self.workers.clear();
            return Ok(());
        }
        let mut active = BTreeSet::new();
        let mut active_scopes = BTreeSet::new();
        for device in devices {
            let id = canonical_sha256(&(
                &device.actor_id,
                &device.device_id,
                &device.authorization_event_id,
                &device.governance_station,
                device.governance_generation,
                &device.effective_scope,
            ))?;
            active.insert(id.clone());
            active_scopes.insert(canonical_sha256(&(
                &device.actor_id,
                &device.effective_scope,
            ))?);
            if self
                .workers
                .get(&id)
                .is_some_and(|worker| !worker.retired && !worker.task.is_finished())
            {
                continue;
            }
            let reader = match Box::pin(self.runtime.open_reader(&device)).await {
                Ok(reader) => Arc::new(reader),
                Err(error) => {
                    tracing::warn!(account = %device.actor_id, %error, "native reader remains unavailable");
                    continue;
                }
            };
            let device = Arc::new(device);
            let task = spawn_worker(
                self.runtime.clone(),
                device.clone(),
                reader.clone(),
                self.limits.clone(),
                self.content_sink.clone(),
            );
            self.workers.insert(
                id,
                Worker {
                    device,
                    reader,
                    task,
                    retired: false,
                },
            );
        }
        let mut settled = Vec::new();
        for (id, worker) in &mut self.workers {
            if active.contains(id) {
                continue;
            }
            // A transient bootstrap failure can omit an Account. Absence
            // alone never declares that its accepted Device was replaced.
            if active_scopes.contains(&canonical_sha256(&(
                &worker.device.actor_id,
                &worker.device.effective_scope,
            ))?) {
                worker.retired = true;
                worker.reader.retire();
                worker.task.abort();
            }
            if !worker.retired && !worker.task.is_finished() {
                continue;
            }
            if let Err(error) = Box::pin(cleanup(&self.runtime, &worker.device)).await {
                tracing::warn!(account = %worker.device.actor_id, %error, "retired native Device cleanup remains pending");
                continue;
            }
            if !self
                .runtime
                .has_pending_recipient_work(&worker.device)
                .await?
            {
                settled.push(id.clone());
            }
        }
        for id in settled {
            self.workers.remove(&id);
        }
        Ok(())
    }
}

async fn cleanup(runtime: &ManagedDeviceRuntime, device: &ManagedDevice) -> Result<()> {
    runtime.settle_recipient_work(device).await
}

struct WorkerLimits {
    receive: Semaphore,
    output: Semaphore,
    realms: crate::queue::ChannelQueue,
}

impl WorkerLimits {
    fn new() -> Self {
        Self {
            receive: Semaphore::new(8),
            output: Semaphore::new(8),
            realms: crate::queue::ChannelQueue::new(),
        }
    }

    async fn receive(&self, ready: &Notify, sync: impl Future<Output = Result<()>>) -> Result<()> {
        {
            let _permit = self
                .receive
                .acquire()
                .await
                .expect("receive pool stays open");
            sync.await?;
        }
        // One coalesced wake per Device. The encrypted stream, not the wake,
        // owns the pending item, including across cancellation and restart.
        ready.notify_one();
        Ok(())
    }

    async fn output(
        &self,
        realm: &str,
        check_device: impl FnOnce() -> Result<()>,
        send: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        self.realms
            .run(realm, || async {
                let _permit = self.output.acquire().await.expect("output pool stays open");
                check_device()?;
                send.await
            })
            .await
    }
}

async fn drive_output(
    acknowledged: &Notify,
    retained_delivery: bool,
    drain: impl Future<Output = Result<bool>>,
    flush: impl Future<Output = Result<()>>,
) -> Result<()> {
    if retained_delivery {
        if drain.await? {
            acknowledged.notify_one();
        }
        flush.await
    } else {
        flush.await?;
        if drain.await? {
            acknowledged.notify_one();
        }
        Ok(())
    }
}

fn spawn_worker(
    runtime: Arc<ManagedDeviceRuntime>,
    device: Arc<ManagedDevice>,
    reader: Arc<ManagedDeviceReader>,
    limits: Arc<WorkerLimits>,
    sink: Option<Arc<dyn NativeContentSink>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ready = Notify::new();
        let acknowledged = Notify::new();
        let receive = async {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                // A durable ACK frees the single delivery slot. Only idle
                // polling and failed attempts need to wait for the next tick.
                tokio::select! {
                    _ = interval.tick() => {},
                    _ = acknowledged.notified() => {},
                }
                if reader.client().check_context().is_err() {
                    break;
                }
                let result = limits
                    .receive(&ready, async {
                        Box::pin(cleanup(&runtime, &device)).await?;
                        reader.check_device(&device)?;
                        if let Err(error) =
                            Box::pin(runtime.poll_welcome_queue(&device, &reader)).await
                        {
                            tracing::warn!(account = %device.actor_id, %error,
                                "native recipient recovery remains pending");
                        }
                        if let Err(error) =
                            Box::pin(runtime.poll_content_stream(&device, &reader)).await
                        {
                            tracing::warn!(account = %device.actor_id, %error,
                                "native stream recovery remains pending");
                        }
                        Ok(())
                    })
                    .await;
                if let Err(error) = result {
                    tracing::warn!(account = %device.actor_id, %error, "native durable cleanup remains pending");
                }
            }
        };
        let Some(sink) = sink else {
            return receive.await;
        };
        let Ok(realm) = device.effective_scope.require_realm_id() else {
            tracing::warn!(account = %device.actor_id, "native output requires a Realm");
            return receive.await;
        };
        let output = async {
            // Sleep outside the permit and Realm queue. The adapter persists
            // provider scope across workers and processes.
            let cooldown = VendorCooldown::default();
            let mut backoff = arkret_retry::RetrySchedule::arkret_default();
            loop {
                ready.notified().await;
                cooldown.wait().await;
                let result = limits
                    .output(realm.as_str(), || reader.check_device(&device), async {
                        // Recovery must not spend the first send on an epoch
                        // pinned by this very delivery. Drain still revalidates
                        // the original, runs the adapter and CASes the exact ACK.
                        let replay = runtime
                            .delivery_has_retained_output(&device, &reader)
                            .await?;
                        drive_output(
                            &acknowledged,
                            replay,
                            Box::pin(runtime.drain_content(&device, &reader, sink.as_ref())),
                            sink.flush(&device, &reader),
                        )
                        .await
                    })
                    .await;
                if let Err(BridgeError::RateLimited(hint)) = &result {
                    let delay = backoff.next_delay_with_hint(*hint);
                    cooldown.defer(delay);
                    ready.notify_one();
                } else {
                    backoff.reset();
                }
                if let Err(error) = result {
                    tracing::warn!(actor = %device.actor_id, %error, "native adapter output remains pending");
                }
            }
        };
        // Keep both loops in this incarnation's single abortable task.
        tokio::select! {
            () = receive => {},
            () = output => {},
        }
    })
}

#[cfg(all(
    test,
    feature = "runtime",
    any(feature = "sqlite", feature = "postgres")
))]
impl ManagedDeviceWorkers {
    pub(crate) fn install_lifecycle_reader(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        impl Fn() + Send + 'static + use<>,
    ) {
        use futures::FutureExt;
        let (device, reader) = ManagedDeviceReader::lifecycle_fixture();
        let device = Arc::new(device);
        let reader = Arc::new(reader);
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = {
            let reader = reader.clone();
            let device = device.clone();
            let limits = self.limits.clone();
            tokio::spawn(async move {
                limits
                    .output("lifecycle", || reader.check_device(&device), async {
                        started.send(()).unwrap();
                        std::future::pending().await
                    })
                    .await
                    .unwrap();
            })
        };
        let handle = task.abort_handle();
        let prior = self.workers.insert(
            "lifecycle".into(),
            Worker {
                device: device.clone(),
                reader: reader.clone(),
                task,
                retired: false,
            },
        );
        assert!(prior.is_none());
        let limits = self.limits.clone();
        (ready, move || {
            assert!(handle.is_finished());
            assert!(reader.client().check_context().is_err());
            let late = limits
                .output("lifecycle", || reader.check_device(&device), async {
                    panic!("retired reader delivered a late output");
                })
                .now_or_never()
                .expect("stopped reader retained the output slot");
            assert!(late.is_err());
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn only_retained_delivery_releases_the_epoch_before_publication() {
        for replay in [false, true] {
            let acknowledged = Cell::new(false);
            let flushed = Cell::new(false);
            let ready = Notify::new();
            drive_output(
                &ready,
                replay,
                async {
                    assert_eq!(flushed.get(), !replay);
                    acknowledged.set(true);
                    Ok(true)
                },
                async {
                    assert_eq!(acknowledged.get(), replay);
                    flushed.set(true);
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert!(acknowledged.get() && flushed.get());
            assert!(futures::poll!(Box::pin(ready.notified())).is_ready());
        }
    }

    #[tokio::test]
    async fn eight_blocked_outputs_leave_receive_open_for_ninth_and_busy_devices() {
        let limits = WorkerLimits::new();
        let realms = (0..8).map(|i| format!("realm-{i}")).collect::<Vec<_>>();
        let release = Notify::new();
        let mut blocked = Vec::new();
        for realm in &realms {
            let ready = Notify::new();
            limits.receive(&ready, async { Ok(()) }).await.unwrap();
            ready.notified().await;
            let mut output = Box::pin(limits.output(realm, || Ok(()), async {
                release.notified().await;
                Ok(())
            }));
            assert!(futures::poll!(&mut output).is_pending());
            blocked.push(output);
        }
        assert_eq!(limits.output.available_permits(), 0);
        assert_eq!(limits.receive.available_permits(), 8);

        let ready = Notify::new();
        let mut ninth = Box::pin(limits.receive(&ready, async { Ok(()) }));
        assert!(matches!(
            futures::poll!(&mut ninth),
            std::task::Poll::Ready(Ok(()))
        ));
        ready.notified().await;
        let mut send = Box::pin(limits.output("ninth", || Ok(()), async { Ok(()) }));
        assert!(futures::poll!(&mut send).is_pending());

        // The same Device can still run cleanup. Ticks coalesce while output stalls.
        for _ in 0..3 {
            limits.receive(&ready, async { Ok(()) }).await.unwrap();
        }
        ready.notified().await;
        assert!(futures::poll!(Box::pin(ready.notified())).is_pending());
        release.notify_waiters();
        for output in blocked {
            output.await.unwrap();
        }
        send.await.unwrap();
        assert_eq!(limits.output.available_permits(), 8);
    }

    #[tokio::test]
    async fn same_realm_waiters_preserve_order_without_reserving_output_permits() {
        let limits = WorkerLimits::new();
        let release = Notify::new();
        let mut busy = Box::pin(limits.output("shared", || Ok(()), async {
            release.notified().await;
            Ok(())
        }));
        assert!(futures::poll!(&mut busy).is_pending());
        let next = Cell::new(0);
        let mut queued = Vec::new();
        for i in 0..10 {
            let index = &next;
            let mut send = Box::pin(limits.output("shared", || Ok(()), async move {
                assert_eq!(index.get(), i);
                index.set(i + 1);
                Ok(())
            }));
            assert!(futures::poll!(&mut send).is_pending());
            queued.push(send);
        }
        assert_eq!(limits.output.available_permits(), 7);
        limits
            .output("other", || Ok(()), async { Ok(()) })
            .await
            .unwrap();
        release.notify_one();
        busy.await.unwrap();
        for send in queued {
            send.await.unwrap();
        }
        assert_eq!(next.get(), 10);
    }

    #[tokio::test]
    async fn retirement_while_waiting_fences_even_adapter_flush() {
        let limits = WorkerLimits::new();
        let permits = limits.output.acquire_many(8).await.unwrap();
        let retired = Cell::new(false);
        let mut send = Box::pin(limits.output(
            "shared",
            || {
                if retired.get() {
                    Err(invalid("retired"))
                } else {
                    Ok(())
                }
            },
            async { panic!("retired Device must not start output") },
        ));
        assert!(futures::poll!(&mut send).is_pending());
        retired.set(true);
        drop(permits);
        assert!(send.await.is_err());
        assert_eq!(limits.output.available_permits(), 8);
    }
}
