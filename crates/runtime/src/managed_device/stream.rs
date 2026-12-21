//! Continuous originals and private MLS progress share the encrypted Device CAS.

use std::collections::BTreeMap;

use arkret_wire::{
    CommitStreamHead, CommittedEventView, EventKind, RealmStateSnapshot, StreamRef,
    StreamScanDirection, StreamScanRequestBody,
};

use super::*;

const MAX_PENDING_EVENTS: usize = 128;
const SCAN_PAGE_SIZE: usize = 64;
const MAX_PENDING_CANONICAL_BYTES: usize = 8_388_608;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScopeStream {
    scope: ScopeRef,
    head: CommitStreamHead,
    processed_through: CommitStreamHead,
    #[serde(with = "arkret_wire::stored_snapshot")]
    current: RealmStateSnapshot,
    pending: BTreeMap<u64, CommittedEventView>,
    // Welcomes can advance the MLS checkpoint ahead of the scan. Only
    // these already verified Commit originals may bypass a second install.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reentry: BTreeMap<u64, arkret_wire::StreamCommit>,
    #[serde(default)]
    delivery: Option<NativeContent>,
    #[serde(default)]
    reactions: Vec<super::content::ActiveReaction>,
    // A bounded private diagnostic, containing ciphertext and signed originals
    // only. It is committed with the receive ratchet, never sent to a sink.
    last_rejected_content: Option<arkret::CommittedEventFullView>,
}

/// Local custody observations never assert current remote business permission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManagedStreamProgress {
    pub durable_events: usize,
    pub pending_events: usize,
    pub last_position: Option<u64>,
    pub epoch: Option<u64>,
}

fn stream_key(device: &ManagedDevice) -> Result<String> {
    Ok(device.effective_scope.canonical_mls_group_id()?.to_string())
}

pub(super) fn retain_reentry(
    record: &mut DeviceRecord,
    device: &ManagedDevice,
    removal: arkret_wire::StreamCommit,
    add: &arkret_wire::StreamCommit,
) -> Result<()> {
    let Some(saved) = record.mls.streams.get_mut(&stream_key(device)?) else {
        // First scan starts at the verified Welcome itself.
        return Ok(());
    };
    validate_state(saved, &device.effective_scope)?;
    for commit in [removal, add.clone()] {
        let position = commit.stream_position;
        if commit.stream_ref != saved.head.stream_ref
            || position <= saved.processed_through.stream_position
            || saved.reentry.len() >= MAX_PENDING_EVENTS
            || saved.reentry.insert(position, commit).is_some()
        {
            return Err(invalid("invalid or overlapping verified MLS reentry"));
        }
    }
    Ok(())
}

fn state<'a>(record: &'a DeviceRecord, device: &ManagedDevice) -> Result<Option<&'a ScopeStream>> {
    let saved = record.mls.streams.get(&stream_key(device)?);
    if let Some(saved) = saved {
        validate_state(saved, &device.effective_scope)?;
    }
    Ok(saved)
}

fn validate_state(saved: &ScopeStream, scope: &ScopeRef) -> Result<()> {
    let stream = StreamRef::from_scope(scope, None)?;
    if saved.scope != *scope
        || saved.head.stream_ref != stream
        || saved.processed_through.stream_ref != stream
        || &saved.current.realm_id != scope.require_realm_id()?
        || saved.processed_through.stream_position > saved.head.stream_position
        || saved.reentry.len() > MAX_PENDING_EVENTS
        || saved.reentry.iter().any(|(position, commit)| {
            *position != commit.stream_position
                || commit.stream_ref != stream
                || *position <= saved.processed_through.stream_position
        })
        || saved.pending.len() > MAX_PENDING_EVENTS
    {
        return Err(invalid(
            "native stream custody has another scope or incomplete progress",
        ));
    }
    if let Some(delivery) = &saved.delivery
        && (delivery.original().event.scope_ref != *scope
            || head(&CommittedEventView::Full(delivery.original().clone()))
                != saved.processed_through)
    {
        return Err(invalid(
            "native delivery differs from the durable processed cut",
        ));
    }
    if let Some(rejected) = &saved.last_rejected_content {
        let rejected_head = head(&CommittedEventView::Full(rejected.clone()));
        if rejected.event.scope_ref != *scope
            || !matches!(
                rejected.event.kind,
                EventKind::MessageCreate
                    | EventKind::MessageRevise
                    | EventKind::ReactionAdd
                    | EventKind::ReactionRemove
            )
            || rejected_head.stream_ref != saved.processed_through.stream_ref
            || rejected_head.stream_position > saved.processed_through.stream_position
            || (rejected_head.stream_position == saved.processed_through.stream_position
                && rejected_head.commit_id != saved.processed_through.commit_id)
        {
            return Err(invalid("rejected content differs from the durable stream"));
        }
    }
    let mut previous = saved.processed_through.clone();
    for (position, row) in &saved.pending {
        let commit = row.commit();
        if previous.stream_position.checked_add(1) != Some(*position)
            || commit.stream_position != *position
            || commit.stream_ref != stream
            || commit.previous_commit_ref.as_ref() != Some(&previous.commit_id)
        {
            return Err(invalid(
                "native durable originals are not one continuous pending tail",
            ));
        }
        previous.stream_position = *position;
        previous.commit_id = commit.commit_id.clone();
    }
    if previous != saved.head
        || canonical_json_bytes(&saved.pending)?.len() > MAX_PENDING_CANONICAL_BYTES
    {
        return Err(invalid("native durable tail does not cover its exact head"));
    }
    Ok(())
}

fn current_covers(current: &RealmStateSnapshot, expected: &CommitStreamHead) -> Result<()> {
    let Some(cap) = current
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == expected.stream_ref)
    else {
        return Err(invalid("native current omits the durable stream"));
    };
    if cap.stream_position < expected.stream_position
        || (cap.stream_position == expected.stream_position && cap.commit_id != expected.commit_id)
    {
        return Err(invalid(
            "native current is behind or forks the durable stream",
        ));
    }
    Ok(())
}

fn head(row: &CommittedEventView) -> CommitStreamHead {
    let commit = row.commit();
    CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    }
}

impl ManagedDeviceRuntime {
    pub(super) async fn verify_current_content_send(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        record: &DeviceRecord,
        group: &arkret::mls::ArkretMlsGroup,
        base: &arkret::CommittedEventFullView,
    ) -> Result<()> {
        reader.check_device(device)?;
        let response = reader
            .client()
            .snapshot_head(&arkret::StreamRef::from_scope(
                &device.effective_scope,
                None,
            )?)
            .await?;
        let current = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(|error| invalid(error.to_string()))?;
        let expected = if let Some(saved) = state(record, device)? {
            if current.governance_generation < saved.current.governance_generation {
                return Err(invalid("native send governance generation rolled back"));
            }
            saved.head.clone()
        } else {
            head(&CommittedEventView::Full(base.clone()))
        };
        current_covers(current, &expected)?;
        let mut groups = current.current_state_entries.iter().filter_map(|row| {
            let arkret::CurrentState::Value {
                selector, value, ..
            } = row;
            matches!(selector, arkret::CurrentSelector::MlsGroup { scope_ref }
                if scope_ref == &device.effective_scope)
            .then_some(value)
        });
        let value = groups
            .next()
            .ok_or_else(|| invalid("native send has no current MLS group"))?;
        if groups.next().is_some() {
            return Err(invalid("native send has duplicate current MLS groups"));
        }
        let public: arkret::MlsGroupValue = serde_json::from_value(value.clone())?;
        if public.effective_scope != device.effective_scope
            || public.current_mls_commit_event_ref != base.event.event_id
            || public.epoch != group.epoch()
            || public.covered_key_access_revision != public.current_key_access_revision
        {
            return Err(invalid(
                "native send requires the current covered MLS checkpoint",
            ));
        }
        arkret::mls::verify_current_send_governance_binding(
            &group
                .authenticated_governance_binding()
                .map_err(|e| invalid(e.to_string()))?,
            &arkret::mls::MlsCurrentSendState::new(
                public.effective_scope,
                public.epoch,
                public.current_key_access_revision,
            ),
        )
        .map_err(|e| invalid(e.code()))?;
        response.value()?;
        reader.check_device(device)
    }

    /// Local private diagnostics, not another protocol notification or proof
    /// of current read access. No rejected plaintext is retained or delivered.
    pub async fn last_rejected_content(
        &self,
        device: &ManagedDevice,
    ) -> Result<Option<arkret::CommittedEventFullView>> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        Ok(state(&record, device)?.and_then(|saved| saved.last_rejected_content.clone()))
    }

    pub async fn durable_stream_progress(
        &self,
        device: &ManagedDevice,
    ) -> Result<ManagedStreamProgress> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        let Some(saved) = state(&record, device)? else {
            return Ok(ManagedStreamProgress::default());
        };
        Ok(ManagedStreamProgress {
            durable_events: 0,
            pending_events: saved.pending.len() + usize::from(saved.delivery.is_some()),
            last_position: Some(saved.head.stream_position),
            epoch: super::inbox::restore_group(&record, device)?.map(|group| group.epoch()),
        })
    }

    /// A fresh current read and re-admitted exact head precede every tail read.
    /// The first head is the accepted Welcome Add, never a later snapshot cut.
    /// Unhandled or withheld rows remain ordered and prevent later MLS merges.
    pub async fn poll_content_stream(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<ManagedStreamProgress> {
        // A send and the receive worker may poll the same Device. A lost
        // CAS invalidates the entire candidate, including its MLS state.
        for _ in 0..3 {
            if let Some(progress) = self.try_poll_content_stream(device, reader).await? {
                return Ok(progress);
            }
        }
        Err(invalid(
            "native stream checkpoint contended; reload original custody",
        ))
    }

    async fn try_poll_content_stream(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<Option<ManagedStreamProgress>> {
        reader.check_device(device)?;
        let (_, _, record) = self.accepted_device_record(device).await?;
        if state(&record, device)?.is_some_and(|saved| saved.delivery.is_some()) {
            return self.durable_stream_progress(device).await.map(Some);
        }
        if super::inbox::accepted_group_original(&record, device)?.is_none() {
            return Ok(Some(ManagedStreamProgress::default()));
        }
        let response = reader
            .client()
            .snapshot_head(&arkret::StreamRef::from_scope(
                &device.effective_scope,
                None,
            )?)
            .await
            .map_err(|error| invalid(format!("native stream current read: {error}")))?;
        let current = garth::own_station_results::consume_own_station_device_snapshot(&response)
            .map_err(|error| invalid(error.to_string()))?
            .clone();
        let (key, previous, mut record) = self.accepted_device_record(device).await?;
        // Another poll can have advanced the ratchet while we read the
        // snapshot. Never replace its unacknowledged delivery.
        if state(&record, device)?.is_some_and(|saved| saved.delivery.is_some()) {
            return self.durable_stream_progress(device).await.map(Some);
        }
        let actual_base = super::inbox::accepted_group_original(&record, device)?
            .ok_or_else(|| invalid("accepted MLS base disappeared during the current read"))?;
        let saved = state(&record, device)?;
        let expected = if let Some(saved) = saved {
            if current.governance_generation < saved.current.governance_generation {
                return Err(invalid("native current governance generation rolled back"));
            }
            saved.head.clone()
        } else {
            head(&CommittedEventView::Full(actual_base.clone()))
        };
        current_covers(&current, &expected)?;
        let pending_len = saved.map_or(0, |state| state.pending.len());
        let limit = SCAN_PAGE_SIZE.min(MAX_PENDING_EVENTS - pending_len);
        let mut replica = garth::own_station_results::OwnStationDeviceReplica::new(
            device.effective_scope.clone(),
        )
        .map_err(|error| invalid(error.to_string()))?;
        replica
            .install_current(response)
            .map_err(|error| invalid(error.to_string()))?;
        replica
            .restore_checkpoint_head(reader.client(), &expected)
            .await
            .map_err(|error| invalid(format!("native stream original checkpoint: {error}")))?;
        let page =
            if limit == 0 {
                None
            } else {
                let request = StreamScanRequestBody {
                    stream_ref: expected.stream_ref.clone(),
                    direction: StreamScanDirection::After(Some(expected.stream_position)),
                    limit: limit as u16,
                };
                Some(
                    replica
                        .apply_bound_scan(
                            reader.client(),
                            reader.client().scan_commit_stream(&request).await.map_err(
                                |error| invalid(format!("native stream tail read: {error}")),
                            )?,
                        )
                        .await
                        .map_err(|error| {
                            invalid(format!("native stream tail verification: {error}"))
                        })?,
                )
            };
        let rows = match &page {
            Some(page) => page.rows().map_err(|error| invalid(error.to_string()))?,
            None => &[],
        };
        if rows.len() > limit {
            return Err(invalid("native stream exceeded its bounded page"));
        }
        let next_head = replica
            .head()
            .map_err(|error| invalid(error.to_string()))?
            .ok_or_else(|| invalid("native stream lost its independently verified head"))?
            .clone();
        let mut pending = saved.map(|saved| saved.pending.clone()).unwrap_or_default();
        let mut reentry = saved.map(|s| s.reentry.clone()).unwrap_or_default();
        let mut processed_through = saved
            .map(|saved| saved.processed_through.clone())
            .unwrap_or_else(|| expected.clone());
        for row in rows {
            if let CommittedEventView::Full(full) = row {
                arkret_event_draft::validate_event_for_submit(&full.event)
                    .map_err(|error| invalid(error.to_string()))?;
            }
            if pending
                .insert(row.commit().stream_position, row.clone())
                .is_some()
            {
                return Err(invalid("native stream tried to replace a durable original"));
            }
        }
        let mut group = super::inbox::restore_group(&record, device)?
            .ok_or_else(|| invalid("native stream has no private MLS checkpoint"))?;
        let mut accepted = actual_base;
        let mut advanced = false;
        let mut delivery = None;
        let mut reactions = saved.map(|s| s.reactions.clone()).unwrap_or_default();
        let mut last_rejected_content = saved.and_then(|saved| saved.last_rejected_content.clone());
        let mut recovered = Vec::new();
        while let Some((position, row)) = pending.first_key_value() {
            let position = *position;
            let full = match row {
                CommittedEventView::Full(full) => full.clone(),
                _ => {
                    if self
                        .already_applied_local_content(device, row.commit())
                        .await?
                    {
                        processed_through = head(row);
                        pending.remove(&position);
                        advanced = true;
                        continue;
                    }
                    // A previously withheld prefix must be re-admitted at
                    // current authority; never skip it or replace its Commit.
                    let id = row.commit().event_ref.clone();
                    let original = garth::own_station_results::consume_own_station_device_event(
                        reader.client(),
                        &id,
                        reader.client().committed_event_get(&id).await?,
                    )
                    .await
                    .map_err(|error| invalid(format!("native withheld recovery: {error}")))?;
                    if original
                        .view()
                        .map_err(|e| invalid(e.to_string()))?
                        .commit()
                        != row.commit()
                    {
                        return Err(invalid("recovered original changed its accepted Commit"));
                    }
                    let CommittedEventView::Full(full) =
                        original.view().map_err(|e| invalid(e.to_string()))?
                    else {
                        break;
                    };
                    let full = full.clone();
                    recovered.push(original);
                    full
                }
            };
            if let Some(verified) = reentry.remove(&position) {
                if full.event.kind != EventKind::MlsCommit || full.commit != verified {
                    return Err(invalid("stream differs from the verified MLS reentry"));
                }
                processed_through = head(&CommittedEventView::Full(full));
                pending.remove(&position);
                advanced = true;
                continue;
            }
            if full.event.kind != EventKind::MlsCommit {
                if matches!(
                    full.event.kind,
                    EventKind::MessageCreate
                        | EventKind::MessageRedact
                        | EventKind::MessageRevise
                        | EventKind::ReactionAdd
                        | EventKind::ReactionRemove
                ) && !self.is_local_publication(&full.event).await?
                {
                    let genesis = self
                        .install_received_roster(device, reader, &accepted, &mut group)
                        .await?;
                    let context = self
                        .content_root_context(device, reader, &accepted, &group, &genesis)
                        .await?;
                    delivery = NativeContent::decrypt(
                        &full,
                        &accepted,
                        &mut group,
                        &context,
                        &mut reactions,
                    )?;
                    self.retain_original_content_roots(device, &full, &context, &group)
                        .await?;
                    self.retain_attachment_checkpoint(device, &accepted, &group)
                        .await?;
                    if delivery.is_none() {
                        last_rejected_content = Some(full.clone());
                    }
                    super::inbox::refresh_group_private_state(
                        &mut record,
                        device,
                        group
                            .export_state_record()
                            .map_err(|e| invalid(e.to_string()))?,
                    )?;
                }
                processed_through = head(&CommittedEventView::Full(full));
                pending.remove(&position);
                advanced = true;
                if delivery.is_some() {
                    break;
                }
                continue;
            }
            self.retain_attachment_checkpoint(device, &accepted, &group)
                .await?;
            group
                .install_recovered_remote_commit(&full, &accepted.event.event_id)
                .map_err(|error| invalid(error.to_string()))?;
            self.install_received_roster(device, reader, &full, &mut group)
                .await?;
            super::inbox::install_remote_group_checkpoint(
                &mut record,
                device,
                &accepted.event.event_id,
                full.clone(),
                group
                    .export_state_record()
                    .map_err(|error| invalid(error.to_string()))?,
            )?;
            super::mls::retain_scope_identity(
                &mut record,
                &device.effective_scope,
                group
                    .identity()
                    .export_private_state()
                    .map_err(|error| invalid(error.to_string()))?,
            )?;
            processed_through = head(&CommittedEventView::Full(full.clone()));
            accepted = full;
            pending.remove(&position);
            advanced = true;
        }
        let progress = ManagedStreamProgress {
            durable_events: rows.len(),
            pending_events: pending.len() + usize::from(delivery.is_some()),
            last_position: Some(next_head.stream_position),
            epoch: Some(group.epoch()),
        };
        if !advanced
            && rows.is_empty()
            && state(&record, device)?.is_some_and(|saved| saved.current == current)
        {
            if let Some(page) = &page {
                page.rows().map_err(|error| invalid(error.to_string()))?;
            }
            for original in &recovered {
                original
                    .full()
                    .map_err(|error| invalid(error.to_string()))?;
            }
            reader.check_device(device)?;
            return Ok(Some(progress));
        }
        let next = ScopeStream {
            scope: device.effective_scope.clone(),
            head: next_head,
            processed_through,
            current,
            pending,
            reentry,
            delivery,
            reactions,
            last_rejected_content,
        };
        validate_state(&next, &device.effective_scope)?;
        record.mls.streams.insert(stream_key(device)?, next);
        if let Some(page) = &page {
            page.rows().map_err(|error| invalid(error.to_string()))?;
        }
        for original in &recovered {
            original
                .full()
                .map_err(|error| invalid(error.to_string()))?;
        }
        reader.check_device(device)?;
        let encrypted = self.store.seal(&key, &record)?;
        if !self.cas(&key, Some(previous), encrypted).await? {
            return Ok(None);
        }
        reader.check_device(device)?;
        Ok(Some(progress))
    }
    /// A retained output can outlive its input ACK. While the exact original
    /// is still pending, a poll cannot install a newer MLS epoch for that reply.
    pub(super) async fn delivery_has_retained_output(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<bool> {
        reader.check_device(device)?;
        let (_, _, record) = self.accepted_device_record(device).await?;
        let Some(delivery) = state(&record, device)?.and_then(|s| s.delivery.as_ref()) else {
            return Ok(false);
        };
        Ok(self
            .pending_native_reply_outputs(device, reader)
            .await?
            .iter()
            .any(|output| output.content.original() == delivery.original()))
    }

    /// The plaintext and receive ratchet were committed before this callback.
    /// Recheck remote access before delivery and acknowledge only the exact item.
    pub async fn drain_content(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        sink: &dyn NativeContentSink,
    ) -> Result<bool> {
        reader.check_device(device)?;
        let (_, _, record) = self.accepted_device_record(device).await?;
        let Some(mut content) = state(&record, device)?.and_then(|saved| saved.delivery.clone())
        else {
            return Ok(false);
        };
        let current = reader
            .client()
            .snapshot_head(&arkret::StreamRef::from_scope(
                &device.effective_scope,
                None,
            )?)
            .await?;
        current.value()?;
        let original = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            &content.original().event.event_id,
            reader
                .client()
                .committed_event_get(&content.original().event.event_id)
                .await?,
        )
        .await
        .map_err(|e| invalid(e.to_string()))?;
        if original.full().map_err(|e| invalid(e.to_string()))? != content.original() {
            return Err(invalid(
                "pending delivery differs from its currently authorized original",
            ));
        }
        if sink.requires_attachments() && content.message().is_some() {
            let group = super::inbox::restore_group(&record, device)?
                .ok_or_else(|| invalid("pending attachment has no private epoch"))?;
            let accepted = super::inbox::accepted_group_original(&record, device)?
                .ok_or_else(|| invalid("pending attachment has no accepted base"))?;
            content
                .open_attachments(self, device, reader, &accepted, &group)
                .await?;
        }
        drop(record);
        original.full().map_err(|e| invalid(e.to_string()))?;
        current.value()?;
        reader.check_device(device)?;
        let recipient = super::content::NativeContentRecipient::new(device, reader, &content)?;
        deliver_and_acknowledge(
            sink.deliver(&recipient, &content),
            || reader.check_device(device),
            || async {
                let (key, previous, mut record) = self.accepted_device_record(device).await?;
                let saved = record
                    .mls
                    .streams
                    .get_mut(&stream_key(device)?)
                    .ok_or_else(|| invalid("native content checkpoint disappeared"))?;
                let Some(pending) = &saved.delivery else {
                    return Ok(true);
                };
                if canonical_json_bytes(pending)? != canonical_json_bytes(&content)? {
                    return Err(invalid("native delivery changed during acknowledgement"));
                }
                saved.delivery = None;
                let encrypted = self.store.seal(&key, &record)?;
                reader.check_device(device)?;
                self.cas(&key, Some(previous), encrypted).await
            },
        )
        .await
    }
}

// A contended local checkpoint must never replay a successful adapter call.
async fn deliver_and_acknowledge<F: Future<Output = Result<bool>>>(
    deliver: impl Future<Output = Result<()>>,
    check_device: impl Fn() -> Result<()>,
    mut try_ack: impl FnMut() -> F,
) -> Result<bool> {
    deliver.await?;
    for _ in 0..8 {
        check_device()?;
        if try_ack().await? {
            return Ok(true);
        }
    }
    Err(invalid("native delivery acknowledgement contended"))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn failed_delivery_retries_without_ack_and_cas_retries_without_redelivery() {
        let attempts = Cell::new(0);
        let writes = Cell::new(0);
        let delivered = || async {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                return Err(invalid("adapter unavailable"));
            }
            Ok(())
        };
        let acknowledge = || async {
            writes.set(writes.get() + 1);
            Ok(writes.get() == 2)
        };
        assert!(
            deliver_and_acknowledge(delivered(), || Ok(()), acknowledge)
                .await
                .is_err()
        );
        assert_eq!(writes.get(), 0);
        assert!(
            deliver_and_acknowledge(delivered(), || Ok(()), acknowledge)
                .await
                .unwrap()
        );
        assert_eq!((attempts.get(), writes.get()), (2, 2));
    }

    #[tokio::test]
    async fn retirement_during_delivery_fences_acknowledgement() {
        let retired = Cell::new(false);
        let result = deliver_and_acknowledge(
            async {
                retired.set(true);
                Ok(())
            },
            || {
                if retired.get() {
                    Err(invalid("retired"))
                } else {
                    Ok(())
                }
            },
            || async { panic!("retired Device must not acknowledge") },
        )
        .await;
        assert!(result.is_err());
    }
}
