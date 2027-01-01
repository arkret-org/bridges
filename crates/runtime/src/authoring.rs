//! Indexed durable authoring for authority-commit publication.
//!
//! The journal keeps exactly one frozen, producer-signed Event per stable
//! upstream operation id, plus the exact [`CommittedEventRef`] the current
//! governance Station returned for it. It carries no predecessor, position,
//! or basis: Event order is fixed by the Station's `StreamCommit` in one
//! independent stream and is never reconstructed from producer-side state.
use std::collections::BTreeMap;
use std::sync::Arc;

use arkret::{ActorId, AuthoredEvent, EventIntent, RealmId};
use arkret_identifiers::DidCoreId;
use arkret_wire::{
    AuthorityCommitStatus, AuthorityRejectionStatus, AuthoritySubmitResponseBody, CommittedEventRef,
};
use serde::{Deserialize, Serialize};

use crate::{BridgeError, Result};

/// Atomic indexed host storage. Returned reads and successful writes must be durable.
/// File deployments have one process owner; SQL deployments support concurrent processes.
pub trait AuthoringStore: Send + Sync + 'static {
    fn load(&self, key: &str) -> Result<Option<String>>;

    /// Return existing rows for a bounded set of keys. Embedded hosts can
    /// keep their point-read implementation, SQL hosts can fetch one snapshot.
    fn load_many(&self, keys: &[String]) -> Result<BTreeMap<String, String>> {
        let mut rows = BTreeMap::new();
        for key in keys {
            if let Some(raw) = self.load(key)? {
                rows.insert(key.clone(), raw);
            }
        }
        Ok(rows)
    }
    fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool>;
    fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>>;
    /// Exclusive keyset cursor. SQL and file stores override this to avoid
    /// materializing the index. Existing embedded hosts retain a fallback.
    fn entries_page(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>> {
        let mut rows = self.entries_with_prefix(prefix)?;
        rows.retain(|(key, _)| after.is_none_or(|last| key.as_str() > last));
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        rows.truncate(limit);
        Ok(rows)
    }
}

#[derive(Clone)]
pub struct AuthoringJournal {
    pub(crate) store: Arc<dyn AuthoringStore>,
    attempts: Arc<PublicationLimits>,
}

#[derive(Default)]
struct PublicationLimits {
    events: parking_lot::Mutex<BTreeMap<arkret::EventId, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    stations: parking_lot::Mutex<BTreeMap<DidCoreId, std::sync::Weak<tokio::sync::Semaphore>>>,
}

/// Hints only. Automatic replay must reload all indexes and the result.
pub(crate) struct PendingPublication {
    pub scope: String,
    pub operation: String,
    pub authored: AuthoredEvent,
}

/// One frozen publication. `intent` retains the producer-selected content so a
/// retry under the same operation id can be proven to carry identical content
/// before the exact signed bytes are sent again.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicationRecord {
    pub intent: EventIntent,
    pub authored: AuthoredEvent,
    /// Terminal or retryable Station answer; stored in the atomic result row.
    #[serde(skip)]
    pub outcome: Option<StationAnswer>,
    /// Exact committed reference for an accepted publication.
    #[serde(skip)]
    pub committed: Option<CommittedEventRef>,
    #[serde(skip)]
    pub result_raw: Option<String>,
    #[serde(skip)]
    pub observation_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "result", rename_all = "snake_case")]
pub(crate) enum StationAnswer {
    Authority(Box<AuthoritySubmitResponseBody>),
    Applet(arkret::AppletTransactionResponseBody),
}

/// One answer observed from one governance Station for this publication.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StationObservation {
    pub station: DidCoreId,
    pub outcome: StationAnswer,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedResult {
    outcome: Option<StationAnswer>,
    committed: Option<CommittedEventRef>,
    observation_count: u64,
}

/// Journal partition. It names where a publication is stored, never an order:
/// two publications in the same partition have no relative position.
pub(crate) fn scope_key(realm: &RealmId, actor: &ActorId) -> Result<String> {
    Ok(serde_json::to_string(&(realm, actor))?)
}

fn operation_key(scope: &str, operation: &str) -> Result<String> {
    Ok(format!(
        "operation/{}",
        serde_json::to_string(&(scope, operation))?
    ))
}

fn result_key(scope: &str, operation: &str) -> Result<String> {
    Ok(format!(
        "result/{}",
        serde_json::to_string(&(scope, operation))?
    ))
}

fn pending_key(scope: &str, operation: &str) -> Result<String> {
    Ok(format!(
        "pending/{}",
        serde_json::to_string(&(scope, operation))?
    ))
}

fn ghost_key(realm: &RealmId, protocol: &str, instance: &str, user: &str) -> Result<String> {
    Ok(format!(
        "ghost/{}",
        serde_json::to_string(&(realm, protocol, instance, user))?
    ))
}

fn event_key(event: &arkret::EventId) -> String {
    format!("event/{event}")
}

impl AuthoringJournal {
    pub fn new(store: Arc<dyn AuthoringStore>) -> Self {
        Self {
            store,
            attempts: Arc::default(),
        }
    }

    /// Concurrent explicit calls re-read the durable result after the owner
    /// completes. Automatic recovery skips an already active Event.
    pub(crate) fn event_lock(&self, id: &arkret::EventId) -> Arc<tokio::sync::Mutex<()>> {
        let mut events = self.attempts.events.lock();
        events.retain(|_, entry| entry.strong_count() > 0);
        let entry = events.entry(id.clone()).or_default();
        entry.upgrade().unwrap_or_else(|| {
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            *entry = Arc::downgrade(&lock);
            lock
        })
    }

    pub(crate) async fn station_permit(
        &self,
        id: &DidCoreId,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        let permits = {
            let mut stations = self.attempts.stations.lock();
            stations.retain(|_, entry| entry.strong_count() > 0);
            let entry = stations.entry(id.clone()).or_default();
            entry.upgrade().unwrap_or_else(|| {
                let permits = Arc::new(tokio::sync::Semaphore::new(2));
                *entry = Arc::downgrade(&permits);
                permits
            })
        };
        let start = std::time::Instant::now();
        let permit = permits
            .acquire_owned()
            .await
            .map_err(|error| BridgeError::Runtime(error.to_string()))?;
        tracing::debug!(station = %id, wait_ms = start.elapsed().as_millis(), "publication station slot acquired");
        Ok(permit)
    }

    pub(crate) async fn load_operation(
        &self,
        scope: &str,
        operation: &str,
    ) -> Result<Option<PublicationRecord>> {
        let store = self.store.clone();
        let scope = scope.to_owned();
        let operation = operation.to_owned();
        crate::run_blocking(move || load_operation(store.as_ref(), &scope, &operation)).await
    }

    pub(crate) async fn operation_for_event(
        &self,
        event: &arkret::EventId,
    ) -> Result<Option<(String, String)>> {
        let store = self.store.clone();
        let key = event_key(event);
        crate::run_blocking(move || {
            store
                .load(&key)?
                .map(|raw| serde_json::from_str(&raw).map_err(Into::into))
                .transpose()
        })
        .await
    }

    /// Freeze a newly authored publication under `operation`. The signed bytes,
    /// the result row and the event index become durable in one atomic write,
    /// before the first transport attempt.
    pub(crate) async fn freeze(
        &self,
        scope: &str,
        operation: &str,
        record: &PublicationRecord,
    ) -> Result<bool> {
        record.validate(scope)?;
        let store = self.store.clone();
        let scope = scope.to_owned();
        let operation = operation.to_owned();
        let frozen = serde_json::to_string(record)?;
        let index = serde_json::to_string(&(&scope, &operation))?;
        let event_index = event_key(record.authored.event_id());
        crate::run_blocking(move || {
            let operation_row = operation_key(&scope, &operation)?;
            let result_row = result_key(&scope, &operation)?;
            let pending_row = pending_key(&scope, &operation)?;
            let expected = vec![
                (operation_row.clone(), None),
                (result_row.clone(), None),
                (event_index.clone(), None),
            ];
            let writes = vec![
                (operation_row, Some(frozen)),
                (
                    result_row,
                    Some(serde_json::to_string(&RecordedResult {
                        outcome: None,
                        committed: None,
                        observation_count: 0,
                    })?),
                ),
                (event_index, Some(index)),
                (pending_row, Some(operation.clone())),
            ];
            store.compare_exchange_batch(&expected, &writes)
        })
        .await
    }

    /// Persist one Station answer atomically with the pending index it settles.
    /// An accepted answer also retains the exact [`CommittedEventRef`].
    pub(crate) async fn record_outcome(
        &self,
        scope: &str,
        operation: &str,
        station: &DidCoreId,
        outcome: &AuthoritySubmitResponseBody,
        committed: Option<&CommittedEventRef>,
    ) -> Result<bool> {
        self.record_answer(
            scope,
            operation,
            station,
            &StationAnswer::Authority(Box::new(outcome.clone())),
            committed,
        )
        .await
    }

    pub(crate) async fn record_applet_outcome(
        &self,
        scope: &str,
        operation: &str,
        station: &DidCoreId,
        outcome: &arkret::AppletTransactionResponseBody,
        committed: Option<&CommittedEventRef>,
    ) -> Result<bool> {
        self.record_answer(
            scope,
            operation,
            station,
            &StationAnswer::Applet(outcome.clone()),
            committed,
        )
        .await
    }

    async fn record_answer(
        &self,
        scope: &str,
        operation: &str,
        station: &DidCoreId,
        outcome: &StationAnswer,
        committed: Option<&CommittedEventRef>,
    ) -> Result<bool> {
        let store = self.store.clone();
        let scope = scope.to_owned();
        let operation = operation.to_owned();
        let station = station.clone();
        let outcome = outcome.clone();
        let committed = committed.cloned();
        crate::run_blocking(move || {
            loop {
                let Some(record) = load_operation(store.as_ref(), &scope, &operation)? else {
                    return Err(BridgeError::Database(
                        "frozen publication disappeared".into(),
                    ));
                };
                // Acceptance is immutable. A later transport can report an older
                // rejection; it cannot erase or replace the durable publication.
                if let Some(accepted) = &record.committed {
                    if committed
                        .as_ref()
                        .is_some_and(|incoming| incoming != accepted)
                    {
                        return Err(BridgeError::Database(
                            "accepted publication has different committed coordinates".into(),
                        ));
                    }
                    return Ok(true);
                }
                let result_row = result_key(&scope, &operation)?;
                let pending_row = pending_key(&scope, &operation)?;
                let count = record
                    .observation_count
                    .checked_add(1)
                    .ok_or_else(|| BridgeError::Database("observation index exhausted".into()))?;
                let observation_row = format!(
                    "observation/{}",
                    serde_json::to_string(&(&scope, &operation, count))?
                );
                let mut expected = vec![
                    (result_row.clone(), record.result_raw.clone()),
                    (observation_row.clone(), None),
                ];
                let mut writes = vec![
                    (
                        result_row,
                        Some(serde_json::to_string(&RecordedResult {
                            outcome: Some(outcome.clone()),
                            committed: committed.clone(),
                            observation_count: count,
                        })?),
                    ),
                    (
                        observation_row,
                        Some(serde_json::to_string(&StationObservation {
                            station: station.clone(),
                            outcome: outcome.clone(),
                        })?),
                    ),
                    // A settled publication leaves the restart replay set. Retryable
                    // unavailability is settled by the caller re-opening it.
                    (pending_row, None),
                ];
                // Index the actual Service-signed creation in the same CAS as acceptance.
                if committed.is_some()
                    && record.authored.kind == arkret::EventKind::RealmGhostCreate
                {
                    use arkret_event_draft::EventPayloadExt as _;
                    let payload = record.authored.event().as_realm_ghost_create()?;
                    let external = &payload.external_ref;
                    let key = ghost_key(
                        &record.authored.require_realm_id()?,
                        &external.protocol,
                        &external.external_instance_id,
                        &external.external_user_id,
                    )?;
                    let value = serde_json::to_string(record.authored.event_id())?;
                    let prior = store.load(&key)?;
                    if prior.as_ref().is_some_and(|id| id != &value) {
                        return Err(BridgeError::Database(
                            "conflicting accepted Ghost mapping".into(),
                        ));
                    }
                    expected.push((key.clone(), prior));
                    writes.push((key, Some(value)));
                }
                let changed = store.compare_exchange_batch(&expected, &writes)?;
                if changed || committed.is_none() {
                    return Ok(changed);
                }
                // A verified acceptance must not be lost to a concurrent rejection
                // or explicit reopen. Re-read and merge this same C, with no network
                // retry or lock held across attempts. Store errors remain errors.
            }
        })
        .await
    }

    /// Re-open a publication whose last answer was not an acceptance. Clear
    /// its current terminal answer and restore pending in the same result CAS;
    /// frozen bytes and the original observation history stay immutable.
    pub(crate) async fn reopen(&self, scope: &str, operation: &str) -> Result<bool> {
        let store = self.store.clone();
        let scope = scope.to_owned();
        let operation = operation.to_owned();
        crate::run_blocking(move || {
            let Some(record) = load_operation(store.as_ref(), &scope, &operation)? else {
                return Err(BridgeError::Database(
                    "frozen publication disappeared".into(),
                ));
            };
            if record.committed.is_some() {
                return Err(BridgeError::Database(
                    "an accepted publication cannot be re-opened".into(),
                ));
            }
            let pending_row = pending_key(&scope, &operation)?;
            let result_row = result_key(&scope, &operation)?;
            store.compare_exchange_batch(
                &[
                    (result_row.clone(), record.result_raw),
                    (pending_row.clone(), None),
                ],
                &[
                    (
                        result_row,
                        Some(serde_json::to_string(&RecordedResult {
                            outcome: None,
                            committed: None,
                            observation_count: record.observation_count,
                        })?),
                    ),
                    (pending_row, Some(operation.clone())),
                ],
            )
        })
        .await
    }

    /// Exact signed Events still awaiting a settled Station answer.
    pub async fn pending_events(&self) -> Result<Vec<AuthoredEvent>> {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let (events, next) = self.pending_page(cursor).await?;
            all.extend(events.into_iter().map(|item| item.authored));
            if next.is_none() {
                return Ok(all);
            }
            cursor = next;
        }
    }

    pub(crate) async fn pending_page(
        &self,
        cursor: Option<String>,
    ) -> Result<(Vec<PendingPublication>, Option<String>)> {
        const PAGE: usize = 128;
        let store = self.store.clone();
        crate::run_blocking(move || {
            let mut result = Vec::new();
            let batch = store.entries_page("pending/", cursor.as_deref(), PAGE)?;
            let next = if batch.len() == PAGE {
                batch.last().map(|(key, _)| key.clone())
            } else {
                None
            };
            if !batch.is_empty() {
                let mut keys = Vec::with_capacity(batch.len() * 3);
                let mut scopes = Vec::with_capacity(batch.len());
                for (key, operation) in &batch {
                    let raw = key
                        .strip_prefix("pending/")
                        .ok_or_else(|| BridgeError::Database("invalid pending index".into()))?;
                    let (scope, indexed): (String, String) = serde_json::from_str(raw)?;
                    if &indexed != operation {
                        return Err(BridgeError::Database("pending index mismatch".into()));
                    }
                    keys.push(key.clone());
                    keys.push(operation_key(&scope, operation)?);
                    keys.push(result_key(&scope, operation)?);
                    scopes.push((scope, operation.clone()));
                }
                let mut rows = store.load_many(&keys)?;
                for ((scope, operation), triple) in scopes.into_iter().zip(keys.as_chunks::<3>().0)
                {
                    // A concurrent settlement may have removed the index after the scan.
                    let Some(pending) = rows.remove(&triple[0]) else {
                        continue;
                    };
                    if pending != operation {
                        return Err(BridgeError::Database("pending index mismatch".into()));
                    }
                    let raw = rows.remove(&triple[1]).ok_or_else(|| {
                        BridgeError::Database("missing pending publication".into())
                    })?;
                    let record = decode_operation(&scope, &raw, rows.remove(&triple[2]))?;
                    if record.outcome.is_none() {
                        result.push(PendingPublication {
                            scope,
                            operation,
                            authored: record.authored,
                        });
                    }
                }
            }
            Ok((result, next))
        })
        .await
    }

    /// Check the latest reverse index, frozen original, settlement and pending
    /// flag together. A concurrently settled publication needs no transport.
    pub(crate) async fn recheck_pending(
        &self,
        item: &PendingPublication,
    ) -> Result<Option<PublicationRecord>> {
        let store = self.store.clone();
        let scope = item.scope.clone();
        let operation = item.operation.clone();
        let reverse = event_key(item.authored.event_id());
        let record = crate::run_blocking(move || {
            let keys = [
                reverse,
                operation_key(&scope, &operation)?,
                result_key(&scope, &operation)?,
                pending_key(&scope, &operation)?,
            ];
            let mut rows = store.load_many(&keys)?;
            let indexed = rows
                .remove(&keys[0])
                .ok_or_else(|| BridgeError::Database("missing publication reverse index".into()))?;
            let (stored_scope, stored_operation): (String, String) =
                serde_json::from_str(&indexed)?;
            if scope != stored_scope || operation != stored_operation {
                return Err(BridgeError::Database(
                    "publication reverse index mismatch".into(),
                ));
            }
            let raw = rows
                .remove(&keys[1])
                .ok_or_else(|| BridgeError::Database("frozen publication disappeared".into()))?;
            let record = decode_operation(&scope, &raw, rows.remove(&keys[2]))?;
            if record.outcome.is_none() && rows.get(&keys[3]) != Some(&operation) {
                return Err(BridgeError::Database(
                    "pending publication index mismatch".into(),
                ));
            }
            Ok(record)
        })
        .await?;
        if item.authored.event() != record.authored.event() {
            return Err(BridgeError::Database(
                "frozen publication bytes changed".into(),
            ));
        }
        Ok(record.outcome.is_none().then_some(record))
    }
}

fn load_operation(
    store: &dyn AuthoringStore,
    scope: &str,
    operation: &str,
) -> Result<Option<PublicationRecord>> {
    let Some(raw) = store.load(&operation_key(scope, operation)?)? else {
        return Ok(None);
    };
    decode_operation(scope, &raw, store.load(&result_key(scope, operation)?)?).map(Some)
}

fn decode_operation(scope: &str, raw: &str, result: Option<String>) -> Result<PublicationRecord> {
    let mut record: PublicationRecord = serde_json::from_str(raw)?;
    record.result_raw = result;
    let raw = record
        .result_raw
        .as_ref()
        .ok_or_else(|| BridgeError::Database("publication has no atomic result row".into()))?;
    let result: RecordedResult = serde_json::from_str(raw)?;
    record.outcome = result.outcome;
    record.committed = result.committed;
    record.observation_count = result.observation_count;
    record.validate(scope)?;
    Ok(record)
}

impl PublicationRecord {
    pub(crate) fn new(intent: EventIntent, authored: AuthoredEvent) -> Self {
        Self {
            intent,
            authored,
            outcome: None,
            committed: None,
            result_raw: None,
            observation_count: 0,
        }
    }

    fn validate(&self, scope: &str) -> Result<()> {
        let event = self.authored.event();
        self.authored.verify_identity()?;
        let realm = event
            .scope_ref
            .realm_id()
            .ok_or_else(|| BridgeError::Database("publication has no Realm".into()))?;
        if scope_key(realm, &event.actor_id)? != scope
            || !self.intent.matches_authored_event(event)
            || event.producer_proof.is_none()
        {
            return Err(BridgeError::Database("invalid frozen publication".into()));
        }
        match &self.outcome {
            Some(outcome) => {
                let committed = match outcome {
                    StationAnswer::Authority(outcome) => {
                        publication_outcome(&self.authored, outcome)?
                    }
                    StationAnswer::Applet(outcome) => {
                        applet_publication_outcome(&self.authored, outcome)?
                    }
                };
                if committed.as_ref() != self.committed.as_ref() {
                    return Err(BridgeError::Database(
                        "retained committed reference disagrees with the recorded answer".into(),
                    ));
                }
            }
            None if self.committed.is_some() => {
                return Err(BridgeError::Database(
                    "committed reference without a recorded answer".into(),
                ));
            }
            None => {}
        }
        Ok(())
    }
}

/// Classify one Station answer for a frozen publication.
///
/// `Ok(Some(committed))` is an acceptance carrying the exact committed
/// reference. `Ok(None)` is a terminal Station rejection: the publication is
/// settled and must not be replayed automatically. `Err` means the answer
/// settles nothing, so the exact signed bytes stay replayable.
pub(crate) fn publication_outcome(
    event: &AuthoredEvent,
    outcome: &AuthoritySubmitResponseBody,
) -> Result<Option<CommittedEventRef>> {
    match outcome {
        AuthoritySubmitResponseBody::Accepted { status, commit } => {
            commit
                .validate_shape()
                .map_err(|error| BridgeError::Arkret(error.to_string()))?;
            if !matches!(
                status,
                AuthorityCommitStatus::Committed | AuthorityCommitStatus::Duplicate
            ) || &commit.event_ref != event.event_id()
            {
                return Err(BridgeError::Arkret(
                    "publication remains pending: the commit does not cover this Event".into(),
                ));
            }
            if commit.stream_ref != event.stream_ref()? {
                return Err(BridgeError::Arkret(
                    "publication remains pending: the commit belongs to another stream".into(),
                ));
            }
            Ok(Some(CommittedEventRef {
                event_id: event.event_id().clone(),
                commit_id: commit.commit_id.clone(),
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
            }))
        }
        AuthoritySubmitResponseBody::Rejected {
            status: AuthorityRejectionStatus::Rejected,
            ..
        } => Ok(None),
        AuthoritySubmitResponseBody::Rejected {
            status: AuthorityRejectionStatus::RetryableUnavailable,
            reason_code,
        } => Err(BridgeError::Runtime(format!(
            "governance Station is unavailable: {reason_code}"
        ))),
    }
}

/// A transaction response is an authenticated operation result, not a fabricated
/// StreamCommit. Preserve its exact registered reference and its original carrier.
pub(crate) fn applet_publication_outcome(
    event: &AuthoredEvent,
    outcome: &arkret::AppletTransactionResponseBody,
) -> Result<Option<CommittedEventRef>> {
    let refs = outcome.committed_event_refs();
    if outcome.status() == arkret::AppletTransactionStatus::Accepted
        && refs.len() == 1
        && outcome.rejections().is_empty()
        && refs[0].event_id == *event.event_id()
        && refs[0].stream_ref == arkret::StreamRef::from_scope(&event.scope_ref, None)?
    {
        return Ok(Some(refs[0].clone()));
    }
    if outcome.retry_after_ms().is_some() {
        return Err(BridgeError::Runtime(
            "Applet transaction remains retryable".into(),
        ));
    }
    if outcome.status() == arkret::AppletTransactionStatus::Rejected
        && refs.is_empty()
        && outcome.rejections().len() == 1
        && outcome.rejections()[0].event_id.as_ref() == Some(event.event_id())
    {
        return Ok(None);
    }
    Err(BridgeError::Arkret(
        "Applet response does not settle the exact single Event".into(),
    ))
}

/// Stable bridge operation identity from the upstream delivery identity, not message content.
pub fn external_operation_key(
    kind: &str,
    external_ref: &BTreeMap<String, serde_json::Value>,
) -> Result<String> {
    if external_ref.is_empty() {
        return Err(BridgeError::App(
            "publication requires stable upstream delivery provenance".into(),
        ));
    }
    Ok(serde_json::to_string(&(kind, external_ref))?)
}

#[cfg(feature = "db")]
pub struct DbAuthoringStore {
    db: Arc<crate::db::DatabaseManager>,
    #[cfg(test)]
    pub(crate) reads: std::sync::atomic::AtomicUsize,
}
#[cfg(feature = "db")]
mod schema {
    diesel::table! { authoring_journal (entry_key) { entry_key -> Text, entry_value -> Text, } }
}
#[cfg(feature = "db")]
impl DbAuthoringStore {
    pub fn new(db: Arc<crate::db::DatabaseManager>) -> Result<Self> {
        db.run_migrations(crate::db::MIGRATIONS)?;
        Ok(Self {
            db,
            #[cfg(test)]
            reads: std::sync::atomic::AtomicUsize::new(0),
        })
    }
}
#[cfg(feature = "db")]
impl AuthoringStore for DbAuthoringStore {
    fn load_many(&self, keys: &[String]) -> Result<BTreeMap<String, String>> {
        #[cfg(test)]
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.db.block_on(async {
            use diesel::prelude::*;
            use horme::RunQueryDsl;
            use schema::authoring_journal::dsl;
            let mut conn = self.db.queries();
            let rows: Vec<(String, String)> = dsl::authoring_journal
                .filter(dsl::entry_key.eq_any(keys))
                .select((dsl::entry_key, dsl::entry_value))
                .load(&mut conn)
                .await?;
            Ok(rows.into_iter().collect())
        })
    }
    fn load(&self, key: &str) -> Result<Option<String>> {
        #[cfg(test)]
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.db.block_on(async {
            use diesel::prelude::*;
            use horme::{OptionalExtension, RunQueryDsl};
            use schema::authoring_journal::dsl;
            let mut conn = self.db.queries();
            Ok(dsl::authoring_journal
                .filter(dsl::entry_key.eq(key))
                .select(dsl::entry_value)
                .first(&mut conn)
                .await
                .optional()?)
        })
    }
    fn compare_exchange_batch(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
    ) -> Result<bool> {
        self.db.block_on(async {
            use diesel::prelude::*;
            use horme::RunQueryDsl;
            use schema::authoring_journal::dsl;
            let mut conn = self.db.queries();
            let result = conn
                .transaction(async |conn| {
                    // Conditional updates lock existing guards. Inserting absent guards
                    // claims their unique keys; rollback removes every speculative guard.
                    let mut checks: Vec<_> = expected.iter().collect();
                    checks.sort_by(|a, b| a.0.cmp(&b.0));
                    for (key, value) in checks {
                        let count = match value {
                            Some(value) => {
                                diesel::update(
                                    dsl::authoring_journal
                                        .filter(dsl::entry_key.eq(key))
                                        .filter(dsl::entry_value.eq(value)),
                                )
                                .set(dsl::entry_value.eq(value))
                                .execute(conn)
                                .await?
                            }
                            None => {
                                diesel::insert_into(dsl::authoring_journal)
                                    .values((dsl::entry_key.eq(key), dsl::entry_value.eq("")))
                                    .on_conflict(dsl::entry_key)
                                    .do_nothing()
                                    .execute(conn)
                                    .await?
                            }
                        };
                        if count != 1 {
                            return Err(horme::Error::Query(
                                diesel::result::Error::RollbackTransaction,
                            ));
                        }
                    }
                    for (key, value) in expected {
                        if value.is_none() && !writes.iter().any(|(written, _)| written == key) {
                            diesel::delete(dsl::authoring_journal.filter(dsl::entry_key.eq(key)))
                                .execute(conn)
                                .await?;
                        }
                    }
                    for (key, value) in writes {
                        match value {
                            Some(value) => {
                                diesel::insert_into(dsl::authoring_journal)
                                    .values((dsl::entry_key.eq(key), dsl::entry_value.eq(value)))
                                    .on_conflict(dsl::entry_key)
                                    .do_update()
                                    .set(dsl::entry_value.eq(value))
                                    .execute(conn)
                                    .await?;
                            }
                            None => {
                                diesel::delete(
                                    dsl::authoring_journal.filter(dsl::entry_key.eq(key)),
                                )
                                .execute(conn)
                                .await?;
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            match result {
                Ok(()) => Ok(true),
                Err(horme::Error::Query(diesel::result::Error::RollbackTransaction)) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
    }
    fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.entries_page(prefix, None, usize::MAX)
    }
    fn entries_page(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>> {
        #[cfg(test)]
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.db.block_on(async {
            use diesel::prelude::*;
            use horme::RunQueryDsl;
            use schema::authoring_journal::dsl;
            let mut conn = self.db.queries();
            // Prefixes are private fixed ASCII namespaces, never caller SQL patterns.
            let mut query = dsl::authoring_journal
                .filter(dsl::entry_key.ge(prefix))
                .filter(dsl::entry_key.lt(format!("{prefix}\u{10ffff}")))
                .select((dsl::entry_key, dsl::entry_value))
                .order(dsl::entry_key.asc())
                .limit(i64::try_from(limit).unwrap_or(i64::MAX))
                .into_boxed();
            if let Some(cursor) = after {
                query = query.filter(dsl::entry_key.gt(cursor));
            }
            Ok(query.load(&mut conn).await?)
        })
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod database_tests {
    use super::*;
    #[test]
    fn atomic_indexed_cas_rolls_back_all_rows_and_preserves_guards() {
        let database = Arc::new(
            crate::db::DatabaseManager::connect(&crate::config::DatabaseConfig {
                url: ":memory:".into(),
                pool_size: 1,
            })
            .unwrap(),
        );
        let store = DbAuthoringStore::new(database).unwrap();
        assert!(
            store
                .compare_exchange_batch(
                    &[("head/a".into(), None), ("operation/a".into(), None)],
                    &[
                        ("head/a".into(), Some("pending".into())),
                        ("operation/a".into(), Some("exact signed bytes".into()))
                    ]
                )
                .unwrap()
        );
        assert!(
            !store
                .compare_exchange_batch(
                    &[
                        ("aaa-new-guard".into(), None),
                        ("head/a".into(), Some("stale".into()))
                    ],
                    &[("head/a".into(), Some("accepted".into()))]
                )
                .unwrap()
        );
        assert_eq!(store.load("aaa-new-guard").unwrap(), None);
        assert_eq!(store.load("head/a").unwrap().as_deref(), Some("pending"));
        assert_eq!(
            store.load("operation/a").unwrap().as_deref(),
            Some("exact signed bytes")
        );
        assert!(
            store
                .compare_exchange_batch(&[("guard-only".into(), None)], &[])
                .unwrap()
        );
        assert_eq!(store.load("guard-only").unwrap(), None);
        assert_eq!(store.entries_with_prefix("operation/").unwrap().len(), 1);
        let mut keys: Vec<String> = (0..766).map(|i| format!("absent/{i}")).collect();
        keys.extend(["operation/a".into(), "head/a".into()]);
        let rows = store.load_many(&keys).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows["operation/a"], "exact signed bytes");
        assert_eq!(rows["head/a"], "pending");
        check_pages(&store);
    }
}

#[cfg(test)]
pub(crate) fn check_pages(store: &dyn AuthoringStore) {
    let writes: Vec<_> = (0..259)
        .map(|i| (format!("page/{i:03}"), Some(i.to_string())))
        .collect();
    for chunk in writes.chunks(50) {
        let expected: Vec<_> = chunk.iter().map(|(k, _)| (k.clone(), None)).collect();
        assert!(store.compare_exchange_batch(&expected, chunk).unwrap());
    }
    let mut rows = Vec::new();
    for n in [128, 128, 3, 0] {
        let cursor = rows.last().map(String::as_str);
        let batch = store.entries_page("page/", cursor, 128).unwrap();
        assert_eq!(batch.len(), n);
        rows.extend(batch.into_iter().map(|(k, _)| k));
    }
    assert!(rows.iter().eq(writes.iter().map(|(k, _)| k)));
}
