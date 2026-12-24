//! Native recipient pages and MLS checkpoints share the encrypted Device CAS.

use std::collections::{BTreeMap, BTreeSet};

use arkret::mls::ArkretMlsGroup;
use arkret::{
    DeviceMessagesGetResponseBody, KeyPackageClaimRecord, KeyPackagesClaimQueryRequestBody,
    KeyPackagesConsumeResponseBody, MlsEndpointIdentity, MlsGroupStateRecord,
    MlsMemberRosterAuthorityReadRequestBody, MlsWelcomeDelivery, RecipientDelivery,
    RecipientMlsDurableReceipt, RecipientMlsDurableSigner,
};

use super::*;

const CAS_ATTEMPTS: usize = 8;
const MAX_RECIPIENT_PAGES: usize = 16;
const MAX_ROSTER_PAGES: usize = 4096;

/// Keep only the public, verified routing material from Device construction.
/// The Service HTTP signing client is deliberately not retained here.
pub(super) struct ConsumeRoute {
    authority: arkret::identity::VerifiedRealmAuthority,
    resolution: arkret::AuthenticatedServiceResolution,
    keys: arkret::identity::RealmAuthorityKeyMap,
    base: url::Url,
}

impl From<crate::realm_governance::RealmRoute> for ConsumeRoute {
    fn from(route: crate::realm_governance::RealmRoute) -> Self {
        Self {
            authority: route.authority,
            resolution: route.resolution,
            keys: route.keys,
            base: route.client.base_url().clone(),
        }
    }
}

impl ConsumeRoute {
    fn fresh(&self) -> bool {
        self.authority
            .current_assertion_expires_at()
            .is_some_and(|expiry| arkret_canonical::Timestamp::now() < expiry)
    }
}

/// The key in an authenticated self response has one use only. A key
/// independently known for this method and time must agree byte for byte.
fn consume_public_key(
    encoded: &str,
    known: Option<arkret::signatures::PublicKeyMaterial>,
) -> Result<[u8; 32]> {
    let bytes: [u8; 32] = arkret::base64url_decode(encoded)?
        .try_into()
        .map_err(|_| invalid("consume key must contain 32 Ed25519 bytes"))?;
    if arkret::base64url_encode(bytes) != encoded
        || known.is_some_and(|key| key.ed25519_bytes().ok() != Some(bytes))
    {
        return Err(invalid("consume key differs from verified Station history"));
    }
    Ok(bytes)
}

#[test]
fn projected_consume_key_requires_exact_independent_history() {
    use arkret::signatures::PublicKeyMaterial;
    let key = |value| {
        Some(PublicKeyMaterial::Ed25519Raw {
            bytes: vec![value; 32],
        })
    };
    let encoded = arkret::base64url_encode([7; 32]);
    assert_eq!(consume_public_key(&encoded, key(7)).unwrap(), [7; 32]);
    assert!(consume_public_key(&encoded, key(8)).is_err());
    assert!(consume_public_key(&format!("{encoded}="), None).is_err());
    assert!(consume_public_key("AA", None).is_err());
}

// Each SDK call enforces its response limit. Keep the extra live response
// budget to one additional request per roster. Cursor reads stay sequential.
const RECOVERY_READS: usize = 2;

async fn collect_recovery_material<K: Ord, Q, M, F: std::future::Future<Output = Result<M>>>(
    targets: Vec<(K, Q)>,
    read: impl Fn(Q) -> F,
) -> Result<BTreeMap<K, M>> {
    use futures::{StreamExt as _, TryStreamExt as _};

    {
        let mut unique = BTreeSet::new();
        if targets.iter().any(|(id, _)| !unique.insert(id)) {
            return Err(invalid("duplicate MLS recovery target"));
        }
    }
    // No detached tasks. Dropping the stream cancels unfinished requests and
    // drops all accumulated material if a request or its device check fails.
    let read = &read;
    futures::stream::iter(targets)
        .map(|(id, request)| async move { Ok((id, read(request).await?)) })
        .buffer_unordered(RECOVERY_READS)
        .try_collect()
        .await
}

struct ReceivedRoster {
    request: MlsMemberRosterAuthorityReadRequestBody,
    pages: Vec<arkret::MlsSelfRosterAuthorityReadResponseBody>,
    material: arkret::MlsGroupStateMaterialResponseBody,
    recovery_material:
        std::collections::BTreeMap<arkret::EventId, arkret::MlsGroupStateMaterialResponseBody>,
}

impl ReceivedRoster {
    fn install(&self, group: &mut ArkretMlsGroup) -> Result<arkret::EventId> {
        arkret::install_verified_mls_self_roster_bindings_with_recovery(
            group,
            &self.pages,
            &self.request,
            &self.material,
            &self.recovery_material,
        )
        .map_err(invalid)?;
        Ok(self.pages[0].roster.manifest.genesis_event_ref.clone())
    }

    fn claim_issuer(
        &self,
        delivery: &MlsWelcomeDelivery,
        outcome: &arkret::KeyPackagesClaimResponseBody,
    ) -> Result<&arkret::AuthenticatedServiceResolution> {
        let mut matches = self
            .pages
            .iter()
            .flat_map(|page| &page.roster.records)
            .filter_map(|record| match record {
                arkret::MlsRosterRecord::Add {
                    commit_event_ref,
                    claim_attestation: attestation,
                    claim_issuer_resolution: resolution,
                    ..
                } if commit_event_ref == &delivery.commit_event_ref
                    && attestation.actor_id == delivery.recipient_actor_id
                    && attestation.endpoint == delivery.recipient_endpoint
                    && attestation.claim_id == delivery.keypackage_claim_ref =>
                {
                    Some((resolution, attestation))
                }
                _ => None,
            });
        let (resolution, attestation) = matches.next().ok_or_else(|| {
            invalid("Welcome claim has no exact imported historical issuer closure")
        })?;
        if matches.next().is_some() {
            return Err(invalid(
                "Welcome claim has duplicate historical issuer closures",
            ));
        }
        outcome.validate_shape().map_err(invalid)?;
        let mut claims = outcome
            .claims
            .iter()
            .filter(|c| c.claim_id == attestation.claim_id.as_str());
        if !claims
            .next()
            .is_some_and(|c| &c.claim_attestation == attestation)
            || claims.next().is_some()
        {
            return Err(invalid(
                "Welcome claim differs from its frozen historical receipt",
            ));
        }
        Ok(resolution)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScopeInbox {
    scope: Option<ScopeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster_conflict_epoch: Option<u64>,
    cursor: Option<String>,
    page: Option<DeviceMessagesGetResponseBody>,
    group: Option<InstalledGroup>,
    welcomes: BTreeMap<String, DurableWelcome>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledGroup {
    accepted: arkret_wire::CommittedEventFullView,
    state: MlsGroupStateRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableWelcome {
    delivery: MlsWelcomeDelivery,
    claim: KeyPackageClaimRecord,
    consume: RecipientMlsDurableReceipt,
    outcome: Option<KeyPackagesConsumeResponseBody>,
}

/// One cycle's progress through Welcome-only pages. Only entries with a
/// matching durable original are acknowledged.
#[derive(Clone, Copy, Debug, Default)]
pub struct ManagedQueueProgress {
    pub durable_welcomes: usize,
    pub acknowledged: bool,
    pub has_more: bool,
}

fn group_key(device: &ManagedDevice) -> Result<String> {
    Ok(device.effective_scope.canonical_mls_group_id()?.to_string())
}

fn inbox<'a>(record: &'a DeviceRecord, device: &ManagedDevice) -> Result<Option<&'a ScopeInbox>> {
    let Some(inbox) = record.mls.inboxes.get(&group_key(device)?) else {
        return Ok(None);
    };
    if inbox.scope.as_ref() != Some(&device.effective_scope) {
        return Err(invalid("recipient inbox belongs to another exact scope"));
    }
    Ok(Some(inbox))
}

fn inbox_mut<'a>(
    record: &'a mut DeviceRecord,
    device: &ManagedDevice,
) -> Result<&'a mut ScopeInbox> {
    let inbox = record
        .mls
        .inboxes
        .entry(group_key(device)?)
        .or_insert_with(|| ScopeInbox {
            scope: Some(device.effective_scope.clone()),
            ..Default::default()
        });
    if inbox.scope.as_ref() != Some(&device.effective_scope) {
        return Err(invalid("recipient inbox belongs to another exact scope"));
    }
    Ok(inbox)
}

fn page_digest(page: &DeviceMessagesGetResponseBody) -> Result<String> {
    Ok(canonical_sha256(page)?)
}

impl ScopeInbox {
    fn freeze_roster(&mut self, epoch: u64) {
        self.roster_conflict_epoch = Some(self.roster_conflict_epoch.unwrap_or(epoch).min(epoch));
    }

    fn roster_frozen(&self, epoch: u64) -> bool {
        self.roster_conflict_epoch
            .is_some_and(|first| epoch >= first)
    }

    fn require_checkpoint(&self, expected: &str) -> Result<()> {
        if self.page.as_ref().map(page_digest).transpose()?.as_deref() != Some(expected) {
            return Err(invalid("durable recipient page changed on another branch"));
        }
        Ok(())
    }
}

#[test]
fn roster_conflict_survives_restart_and_blocks_later_targets() {
    let mut inbox = ScopeInbox::default();
    assert!(!inbox.roster_frozen(7));
    inbox.freeze_roster(7);
    inbox.freeze_roster(9);
    let reopened: ScopeInbox =
        serde_json::from_slice(&canonical_json_bytes(&inbox).unwrap()).unwrap();
    assert!(!reopened.roster_frozen(6));
    assert!(reopened.roster_frozen(7));
    assert!(reopened.roster_frozen(10));
}

#[test]
fn recipient_checkpoint_requires_the_exact_page_even_at_the_same_cursor() {
    let page = DeviceMessagesGetResponseBody {
        deliveries: Vec::new(),
        acknowledgement_token: Some("original".to_owned()),
        next_cursor: None,
        has_more: false,
        lost: None,
    };
    let digest = page_digest(&page).unwrap();
    let mut inbox = ScopeInbox::default();
    assert!(inbox.require_checkpoint(&digest).is_err());
    inbox.page = Some(page);
    inbox.require_checkpoint(&digest).unwrap();
    inbox.page.as_mut().unwrap().acknowledgement_token = Some("parallel".to_owned());
    assert!(inbox.require_checkpoint(&digest).is_err());
}

// The bound SDK reader validates endpoint and delivery kind before returning
// the page. Report its rejection without logging ciphertext or credentials.
fn report_rejected_page(error: &arkret::http_client::Error) {
    use arkret::http_client::Error;
    if matches!(error, Error::Wire(_) | Error::Json(_) | Error::Protocol(_)) {
        tracing::error!("managed recipient queue rejected a malformed, mixed or misbound page");
    }
}

fn check_page(page: &DeviceMessagesGetResponseBody, device: &ManagedDevice) -> Result<()> {
    if page
        .deliveries
        .iter()
        .any(|item| !matches!(item, RecipientDelivery::MlsWelcome { .. }))
    {
        tracing::error!(
            "managed recipient queue contained a non-Welcome, isolating the entire page"
        );
        return Err(invalid("managed recipient page quarantined"));
    }
    page.validate()?;
    page.validate_realm_device_recipient(
        &device.actor_id,
        &device.device_id,
        &device.effective_scope,
    )?;
    if page.deliveries.len() > 100 || page.lost == Some(true) {
        return Err(invalid(
            "recipient queue page is oversized or has lost items",
        ));
    }
    // The per-item install compares the complete original in custody. A
    // repeated id alone cannot distinguish a redelivery from a conflict.
    Ok(())
}

impl ManagedDeviceRuntime {
    /// Persist the authenticated original page before processing its contents.
    /// A cold worker resumes this page rather than advancing its opaque cursor.
    async fn durable_recipient_page(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<DeviceMessagesGetResponseBody> {
        reader.check_device(device)?;
        let (_, _, record) = self.accepted_device_record(device).await?;
        if let Some(page) = inbox(&record, device)?.and_then(|inbox| inbox.page.as_ref()) {
            check_page(page, device)?;
            return Ok(page.clone());
        }
        let mut cursor = inbox(&record, device)?.and_then(|inbox| inbox.cursor.clone());
        let response = match reader
            .client()
            .receive_device_messages(cursor.as_deref(), Some(100))
            .await
            .inspect_err(report_rejected_page)
        {
            Ok(response) => response,
            Err(error)
                if cursor.is_some()
                    && error.error_code() == Some(arkret_wire::ErrorCode::StreamResyncRequired) =>
            {
                self.retire_expired_recipient_cursor(
                    device,
                    reader,
                    cursor
                        .as_deref()
                        .ok_or_else(|| invalid("expired cursor is absent"))?,
                )
                .await?;
                cursor = None;
                // This is a new authorized queue read, never a repaired cursor
                // or permission to skip outstanding items. The group and all
                // original delivery/consume checkpoints remain unchanged.
                reader
                    .client()
                    .receive_device_messages(None, Some(100))
                    .await
                    .inspect_err(report_rejected_page)?
            }
            Err(error) => return Err(error.into()),
        };
        let page = response.value()?.clone();
        check_page(&page, device)?;
        if cursor.is_none()
            && page.deliveries.is_empty()
            && page.acknowledgement_token.is_none()
            && page.next_cursor.is_none()
            && !page.has_more
        {
            // An idle read has no material or continuation to checkpoint.
            return Ok(page);
        }
        for _ in 0..CAS_ATTEMPTS {
            reader.check_device(device)?;
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            let state = inbox_mut(&mut record, device)?;
            if let Some(winner) = &state.page {
                return Ok(winner.clone());
            }
            if state.cursor != cursor {
                return Err(invalid("recipient cursor changed during the read"));
            }
            state.page = Some(page.clone());
            let next = self.store.seal(&key, &record)?;
            response.value()?;
            if self.cas(&key, Some(previous), next).await? {
                return Ok(page);
            }
        }
        Err(invalid(
            "recipient page persistence contended; reload the durable page",
        ))
    }

    async fn retire_expired_recipient_cursor(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        expired: &str,
    ) -> Result<()> {
        for _ in 0..CAS_ATTEMPTS {
            reader.check_device(device)?;
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            let state = inbox_mut(&mut record, device)?;
            if state.page.is_some() || state.cursor.as_deref() != Some(expired) {
                return Err(invalid(
                    "recipient state changed while retiring its expired cursor",
                ));
            }
            state.cursor = None;
            let next = self.store.seal(&key, &record)?;
            reader.check_device(device)?;
            if self.cas(&key, Some(previous), next).await? {
                return Ok(());
            }
        }
        Err(invalid(
            "expired recipient cursor persistence contended; reload custody",
        ))
    }

    // A fresh Welcome cannot silently replace an installed group. Accept
    // only a contiguous, verified removal of this leaf followed by the
    // exact Add whose claim and full roster are checked by the caller.
    async fn verify_reentry(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        record: &DeviceRecord,
        previous: &InstalledGroup,
        accepted: &arkret_wire::CommittedEventFullView,
    ) -> Result<(ArkretMlsGroup, arkret_wire::StreamCommit)> {
        use arkret::EventPayloadExt as _;
        use arkret::mls::{MlsPublicGroupTracker, MlsPublicHandshakeTransition};
        use garth::mls::accepted_artifact::accepted_mls_transition;

        let add = accepted_mls_transition(accepted).map_err(invalid)?;
        let prior = restore_group(record, device)?
            .ok_or_else(|| invalid("missing prior Device checkpoint"))?;
        let denied = || invalid("new Welcome lacks a contiguous accepted removal and Add");
        if add.effective_scope != device.effective_scope
            || prior.epoch().checked_add(1) != Some(add.previous_epoch)
            || add.previous_epoch.checked_add(1) != Some(add.next_epoch)
        {
            return Err(denied());
        }
        let commit = accepted.event.as_mls_commit().map_err(|_| denied())?;
        let base = commit.base_group_state_ref();
        let response = reader.client().committed_event_get(base).await?;
        let original = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            base,
            response,
        )
        .await
        .map_err(|error| invalid(error.to_string()))?;
        let removal = original.full().map_err(|_| denied())?;
        let transition = accepted_mls_transition(removal).map_err(invalid)?;
        let remove = removal.event.as_mls_commit().map_err(|_| denied())?;
        if transition.mls_group_id != add.mls_group_id
            || transition.effective_scope != device.effective_scope
            || transition.previous_epoch != prior.epoch()
            || transition.next_epoch != add.previous_epoch
            || remove.base_group_state_ref() != &previous.accepted.event.event_id
            || removal.event.event_id != *base
            || removal.commit.stream_position <= previous.accepted.commit.stream_position
            || removal.commit.stream_position >= accepted.commit.stream_position
        {
            return Err(denied());
        }
        let (info, tree) = prior.public_group_state_bytes().map_err(|_| denied())?;
        let mut tracker = MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            add.mls_group_id.as_str(),
            prior.epoch(),
        )
        .map_err(|_| denied())?;
        let local = prior
            .verified_leaf_bindings()
            .map_err(|_| denied())?
            .into_iter()
            .find(|leaf| {
                leaf.actor_id == device.actor_id && leaf.endpoint == prior.identity().endpoint
            })
            .ok_or_else(denied)?;
        let bytes = arkret::base64url_decode(remove.commit_base64url())?;
        let MlsPublicHandshakeTransition::Commit {
            pure_removals: Some(leaves),
            ..
        } = tracker
            .process_public_handshake(&bytes)
            .map_err(|_| denied())?
        else {
            return Err(denied());
        };
        if !leaves.contains(&local.leaf_index)
            || tracker
                .leaves()
                .map_err(|_| denied())?
                .iter()
                .any(|leaf| leaf.signature_key == local.signature_key)
        {
            return Err(denied());
        }
        let bytes = arkret::base64url_decode(commit.commit_base64url())?;
        let MlsPublicHandshakeTransition::Commit { .. } = tracker
            .process_public_handshake(&bytes)
            .map_err(|_| denied())?
        else {
            return Err(denied());
        };
        if !tracker.leaves().map_err(|_| denied())?.iter().any(|leaf| {
            leaf.actor_id == device.actor_id && leaf.signature_key == local.signature_key
        }) {
            return Err(denied());
        }
        reader.check_device(device)?;
        Ok((prior, removal.commit.clone()))
    }

    async fn install_received_welcome(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        delivery: &MlsWelcomeDelivery,
    ) -> Result<()> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        if let Some(prior) = inbox(&record, device)?
            .and_then(|inbox| inbox.welcomes.get(delivery.welcome_id.as_str()))
        {
            if canonical_json_bytes(&prior.delivery)? != canonical_json_bytes(delivery)? {
                return Err(invalid(
                    "durable Welcome id was reused for another delivery",
                ));
            }
            return Ok(());
        }
        let original = reader
            .client()
            .committed_event_get(&delivery.commit_event_ref)
            .await?;
        let original = garth::own_station_results::consume_own_station_device_event(
            reader.client(),
            &delivery.commit_event_ref,
            original,
        )
        .await
        .map_err(|error| invalid(error.to_string()))?;
        original
            .verify_welcome(delivery)
            .map_err(|error| invalid(error.to_string()))?;
        let accepted = original
            .full()
            .map_err(|error| invalid(error.to_string()))?
            .clone();
        let outcome = reader
            .client()
            .keypackages_claim_query(&KeyPackagesClaimQueryRequestBody {
                claim_id: delivery.keypackage_claim_ref.clone(),
            })
            .await?;
        let outcome = outcome.value()?.clone();
        let route = self
            .edge
            .realm_route(delivery.effective_scope.require_realm_id()?)
            .await?;
        let roster = self.read_received_roster(device, reader, &accepted).await?;
        // The frozen Add closure carries the original issuer's native history.
        // A current governor's key or a live fetch from the former Station
        // cannot replace that historical signature evidence after handoff.
        let resolution = roster.claim_issuer(delivery, &outcome)?;
        arkret::verify_keypackage_claim_outcome(&outcome, resolution)?;
        let claim = garth::mls::verify_welcome_claim(
            delivery,
            &garth::LocalMlsEndpoint::device(
                delivery.effective_scope.clone(),
                device.actor_id.clone(),
                device.device_id.clone(),
            ),
            &accepted,
            &outcome,
            garth::mls::WelcomeClaimAuthority::Realm {
                current_station: route.authority.current_service_id(),
                authority: &route.authority,
            },
            &device.authorization_event_id,
        )
        .map_err(|error| invalid(error.to_string()))?;
        // Network reads precede the custody snapshot used by RFC MLS. Any
        // concurrent private-state write makes the final CAS lose and retry.
        let (key, previous, mut record) = self.accepted_device_record(device).await?;
        let mut previous_group = None;
        if let Some(state) = inbox(&record, device)? {
            if state.welcomes.contains_key(delivery.welcome_id.as_str()) {
                return Ok(());
            }
            if let Some(installed) = &state.group {
                if state.welcomes.values().any(|row| row.outcome.is_none()) {
                    return Err(invalid("previous durable consume is incomplete"));
                }
                previous_group = Some(
                    Box::pin(self.verify_reentry(device, reader, &record, installed, &accepted))
                        .await?,
                );
            }
        }
        super::mls::mark_welcome_package(&mut record, &device.effective_scope, &claim, false)?;
        let identity = super::mls::identity(&record, &device.effective_scope)?;
        let mut group = match previous_group {
            Some((prior, removal)) => {
                super::stream::retain_reentry(&mut record, device, removal, &accepted.commit)?;
                prior.rejoin_after_verified_removal(identity, delivery, &accepted)
            }
            None => {
                ArkretMlsGroup::join_from_verified_welcome_delivery(identity, delivery, &accepted)
            }
        }
        .map_err(|error| invalid(error.to_string()))?;
        self.install_roster_or_freeze(device, reader, &roster, &mut group)
            .await?;
        let method = endpoint_method(&record)?;
        let signing_key = SigningKey::from_bytes(&seed(&record.device_seed)?);
        let consume = garth::mls::signed_welcome_consume(
            delivery,
            &outcome,
            RecipientMlsDurableSigner::RealmDevice {
                recipient_actor_id: device.actor_id.clone(),
                recipient_device_id: device.device_id.clone(),
                device_verification_method: method.clone(),
            },
            &outcome.claim_receipt.destination_id,
            group.epoch(),
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            |kid, input| {
                if kid != method.as_str() {
                    return Err(garth::Error::Protocol(
                        "consume method differs from the original Device".into(),
                    ));
                }
                arkret::signatures::keypackages::keypackage_signature_from_bytes(
                    kid,
                    &signing_key.sign(input).to_bytes(),
                )
                .map_err(|error| garth::Error::Protocol(error.to_string()))
            },
        )
        .map_err(|error| invalid(error.to_string()))?;
        let checkpoint = InstalledGroup {
            accepted,
            state: group
                .export_state_record()
                .map_err(|error| invalid(error.to_string()))?,
        };
        super::mls::retain_scope_identity(
            &mut record,
            &device.effective_scope,
            group
                .identity()
                .export_private_state()
                .map_err(|error| invalid(error.to_string()))?,
        )?;
        let state = inbox_mut(&mut record, device)?;
        state.group = Some(checkpoint);
        state.welcomes.insert(
            delivery.welcome_id.as_str().to_owned(),
            DurableWelcome {
                delivery: delivery.clone(),
                claim,
                consume,
                outcome: None,
            },
        );
        // Original verification, reader lifetime, private identity, group and
        // frozen signed consume become one encrypted durable custody write.
        original
            .full()
            .map_err(|error| invalid(error.to_string()))?;
        reader.check_device(device)?;
        let next = self.store.seal(&key, &record)?;
        if !self.cas(&key, Some(previous), next).await? {
            return Err(invalid(
                "Welcome checkpoint contended; reload original private state",
            ));
        }
        reader.check_device(device)?;
        Ok(())
    }

    pub(super) async fn install_received_roster(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        accepted: &arkret_wire::CommittedEventFullView,
        group: &mut ArkretMlsGroup,
    ) -> Result<arkret::EventId> {
        let roster = self.read_received_roster(device, reader, accepted).await?;
        self.install_roster_or_freeze(device, reader, &roster, group)
            .await
    }

    async fn install_roster_or_freeze(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        roster: &ReceivedRoster,
        group: &mut ArkretMlsGroup,
    ) -> Result<arkret::EventId> {
        let result = roster.install(group);
        if result.is_err() {
            self.record_roster_conflict(device, reader, roster.request.target_epoch)
                .await?;
        }
        result
    }

    async fn record_roster_conflict(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        epoch: u64,
    ) -> Result<()> {
        for _ in 0..CAS_ATTEMPTS {
            reader.check_device(device)?;
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            let state = inbox_mut(&mut record, device)?;
            if state.roster_frozen(epoch) {
                return Ok(());
            }
            state.freeze_roster(epoch);
            let next = self.store.seal(&key, &record)?;
            if self.cas(&key, Some(previous), next).await? {
                return Ok(());
            }
        }
        Err(invalid("MLS roster conflict checkpoint contended"))
    }

    async fn read_received_roster(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
        accepted: &arkret_wire::CommittedEventFullView,
    ) -> Result<ReceivedRoster> {
        let transition =
            garth::mls::accepted_artifact::accepted_mls_transition(accepted).map_err(invalid)?;
        let (_, _, record) = self.accepted_device_record(device).await?;
        if inbox(&record, device)?.is_some_and(|i| i.roster_frozen(transition.next_epoch)) {
            return Err(invalid(
                "MLS roster requires independent repair before full verification",
            ));
        }
        let request = MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: device.effective_scope.clone(),
            target_commit_event_ref: accepted.event.event_id.clone(),
            target_epoch: transition.next_epoch,
            caller_actor_id: device.actor_id.clone(),
            cursor: None,
        };
        let mut page_request = request.clone();
        let mut pages = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let response = reader
                .client()
                .self_mls_roster_authority(&page_request)
                .await?;
            let page = response.value()?.clone();
            page_request.cursor = page.roster.next_cursor.clone();
            pages.push(page);
            if page_request.cursor.is_none() {
                break;
            }
            if pages.len() >= MAX_ROSTER_PAGES || !seen.insert(page_request.cursor.clone()) {
                return Err(invalid(
                    "MLS roster pagination does not terminate within the local budget",
                ));
            }
        }
        let peer = match arkret::verify_mls_member_roster_authority_pages(&pages, &request) {
            Ok(peer) => peer,
            Err(error) => {
                self.record_roster_conflict(device, reader, request.target_epoch)
                    .await?;
                return Err(error.into());
            }
        };
        let material_request =
            arkret::mls_roster_genesis_material_request(&peer, &pages[0].roster.manifest);
        let material = reader
            .client()
            .self_mls_group_state_material(&material_request)
            .await?;
        let mut targets = Vec::new();
        for record in pages.iter().flat_map(|page| &page.roster.records) {
            if let arkret::MlsRosterRecord::Recovery { commit_event, .. } = record {
                targets.push((
                    commit_event.event_id.clone(),
                    arkret::mls_roster_recovery_material_request(record, &peer)?,
                ));
            }
        }
        let recovery_material = collect_recovery_material(targets, |request| async move {
            reader.check_device(device)?;
            let response = reader
                .client()
                .self_mls_group_state_material(&request)
                .await?;
            Ok(response.value()?.clone())
        })
        .await?;
        reader.check_device(device)?;
        Ok(ReceivedRoster {
            recovery_material,
            request,
            pages,
            material: material.value()?.clone(),
        })
    }

    /// Cleanup sends only previously durable commands. It may complete after
    /// installation loss and never fetches new group material or content.
    pub async fn drain_durable_welcome_consumes(&self, device: &ManagedDevice) -> Result<()> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        let pending = inbox(&record, device)?
            .map(|inbox| {
                inbox
                    .welcomes
                    .values()
                    .filter(|welcome| welcome.outcome.is_none())
                    .map(|welcome| (welcome.delivery.welcome_id.as_str().to_owned(), welcome))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if pending.is_empty() {
            return Ok(());
        }
        let realm = &device
            .actor_id
            .as_realm_actor_id()
            .ok_or_else(|| invalid("Realm actor required"))?
            .realm_id;
        let refreshed;
        let route = if device.consume_route.fresh() {
            &device.consume_route
        } else {
            refreshed = ConsumeRoute::from(self.edge.realm_route(realm).await?);
            &refreshed
        };
        if route.authority.realm_id() != realm
            || route.authority.current_service_id() != &device.governance_station
            || route.authority.current_generation() != device.governance_generation
            || &route.base != device.client().base_url()
        {
            return Err(invalid(
                "consume transport does not match current Realm authority",
            ));
        }
        let mut failure = None;
        for (id, welcome) in pending {
            if let Err(error) = self
                .consume_durable_welcome(device, route, &id, welcome)
                .await
            {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn consume_durable_welcome(
        &self,
        device: &ManagedDevice,
        route: &ConsumeRoute,
        id: &str,
        welcome: &DurableWelcome,
    ) -> Result<()> {
        use arkret::identity::RealmAuthorityKeyDirectory;
        let request = welcome.consume.clone();
        let claim = &welcome.claim.claim_attestation;
        if !route.fresh()
            || request.welcome_digest != welcome.delivery.durable_receipt_digest()?
            || request.claim_id != welcome.delivery.keypackage_claim_ref
            || request.claim_id != claim.claim_id
            || request.claim_request_token != claim.claim_request_token
            || request.recipient_id != claim.issuer_station_id
            || request.keypackage_ref != claim.keypackage_ref
            || request.effective_scope != claim.intended_scope
            || claim.authorization_event_ref != device.authorization_event_id
            || !route.authority.authorizes_issuer_at(
                &claim.issuer_station_id,
                claim.claim_authority_ref.as_ref(),
                claim.claimed_at,
            )
        {
            return Err(invalid(
                "consume original is outside its frozen claim or current lease",
            ));
        }
        let RecipientMlsDurableSigner::RealmDevice {
            recipient_actor_id,
            recipient_device_id,
            device_verification_method,
        } = &request.recipient
        else {
            return Err(invalid("managed consume requires a Realm Device"));
        };
        if recipient_actor_id != &device.actor_id
            || recipient_device_id != &device.device_id
            || device_verification_method.as_str() != device.signer().verification_method()
            || request.effective_scope != device.effective_scope
            || request.welcome_ref.as_str() != id
        {
            return Err(invalid(
                "durable consume belongs to a different Device or Welcome",
            ));
        }
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            device.signer().verifying_key().as_bytes(),
            device_verification_method.as_str(),
            &request.canonical_signing_bytes().map_err(invalid)?,
            &request.signature,
        )
        .map_err(invalid)?;
        let outcome = device.client().keypackages_consume(&request).await?;
        let receipt = outcome
            .consume_receipt
            .reconstruct(request.clone())
            .map_err(invalid)?;
        let method = &outcome.consume_signing_key.verification_method;
        let issuer_did = arkret::verification_method_did(method.as_str()).map_err(invalid)?;
        let issuer = arkret::project_did_to_core_id(&issuer_did)?;
        if !route.fresh()
            || method.as_str() != receipt.signature.kid.as_str()
            || !route
                .authority
                .authorizes_issuer_at(&issuer, None, receipt.consumed_at)
        {
            return Err(invalid(
                "consume method is outside the accepted Realm tenure",
            ));
        }
        let known = if issuer == *route.authority.current_service_id() {
            let document = arkret::identity::authenticated_service_document_at(
                &route.resolution,
                &issuer,
                receipt.consumed_at,
            )
            .map_err(invalid)?;
            arkret::identity::validate_verification_method_relationship(
                &document,
                method,
                &document.id,
                arkret::identity::DidVerificationRelationship::AssertionMethod,
            )
            .map_err(invalid)?;
            Some(
                arkret::identity::public_key_material_from_document(&document, method)
                    .map_err(invalid)?,
            )
        } else {
            route.keys.public_key_at(method, receipt.consumed_at)
        };
        let key = consume_public_key(
            outcome.consume_signing_key.public_key_base64url.as_str(),
            known,
        )?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &key,
            method.as_str(),
            &receipt.canonical_signing_bytes().map_err(invalid)?,
            &receipt.signature,
        )
        .map_err(invalid)?;
        for attempt in 0..CAS_ATTEMPTS {
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            let state = inbox_mut(&mut record, device)?;
            let welcome = state
                .welcomes
                .get_mut(id)
                .ok_or_else(|| invalid("durable Welcome disappeared"))?;
            if canonical_json_bytes(&welcome.consume)? != canonical_json_bytes(&request)? {
                return Err(invalid("durable consume original changed"));
            }
            if let Some(winner) = &welcome.outcome {
                if canonical_json_bytes(winner)? != canonical_json_bytes(&outcome)? {
                    return Err(invalid("consume terminal receipt changed"));
                }
                break;
            }
            let claim = welcome.claim.clone();
            welcome.outcome = Some(outcome.clone());
            super::mls::mark_welcome_package(&mut record, &device.effective_scope, &claim, true)?;
            let next = self.store.seal(&key, &record)?;
            if self.cas(&key, Some(previous), next).await? {
                break;
            }
            if attempt + 1 == CAS_ATTEMPTS {
                return Err(invalid("consume outcome contended; retry original command"));
            }
        }
        Ok(())
    }

    pub async fn poll_welcome_queue(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<ManagedQueueProgress> {
        reader.check_device(device)?;
        // Installation commits the original and signed pending consume together.
        // ACK and consume can then fail or retry independently.
        let delivery = self.receive_welcome_window(device, reader).await;
        let consume = self.drain_durable_welcome_consumes(device).await;
        let progress = delivery?;
        consume?;
        Ok(progress)
    }

    async fn receive_welcome_window(
        &self,
        device: &ManagedDevice,
        reader: &ManagedDeviceReader,
    ) -> Result<ManagedQueueProgress> {
        let mut page = self.durable_recipient_page(device, reader).await?;
        let mut progress = ManagedQueueProgress::default();
        let mut window = garth::device_delivery::DurableWindow::default();
        let mut failure = None;
        for index in 0..MAX_RECIPIENT_PAGES {
            reader.check_device(device)?;
            let after = window.next_cursor().map(str::to_owned);
            window
                .record(after.as_deref(), &page)
                .map_err(|error| invalid(error.to_string()))?;
            let checkpoint = page_digest(&page)?;
            progress.has_more = page.has_more;
            for item in &page.deliveries {
                let result = match item {
                    RecipientDelivery::MlsWelcome { mls_welcome } => {
                        self.install_received_welcome(device, reader, mls_welcome)
                            .await
                    }
                    RecipientDelivery::DeviceMessage { .. } => {
                        Err(invalid("Realm Device queue cannot process DeviceMessage"))
                    }
                };
                match result {
                    Ok(()) => progress.durable_welcomes += 1,
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
            progress.acknowledged |= self
                .finish_recipient_checkpoint(device, Some((reader, &checkpoint)))
                .await?;
            if window.complete() || index + 1 == MAX_RECIPIENT_PAGES {
                break;
            }
            page = self.durable_recipient_page(device, reader).await?;
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(progress)
    }
}

pub(super) fn restore_group(
    record: &DeviceRecord,
    device: &ManagedDevice,
) -> Result<Option<ArkretMlsGroup>> {
    let Some(installed) = inbox(record, device)?.and_then(|state| state.group.as_ref()) else {
        return Ok(None);
    };
    let group = ArkretMlsGroup::restore_from_state_record(&installed.state)
        .map_err(|error| invalid(error.to_string()))?;
    if group.scope() != &device.effective_scope
        || group.identity().actor_id != device.actor_id.clone()
        || group.identity().endpoint
            != (MlsEndpointIdentity::RealmDevice {
                realm_actor_id: device
                    .actor_id
                    .as_realm_actor_id()
                    .ok_or_else(|| invalid("missing Bot"))?
                    .clone(),
                device_id: device.device_id.clone(),
            })
    {
        return Err(invalid(
            "MLS checkpoint belongs to another scope or original Device",
        ));
    }
    group
        .verify_installed_historical_base(&installed.accepted, &installed.accepted.event.event_id)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(Some(group))
}

pub(super) fn accepted_group_original(
    record: &DeviceRecord,
    device: &ManagedDevice,
) -> Result<Option<arkret_wire::CommittedEventFullView>> {
    restore_group(record, device)?;
    Ok(inbox(record, device)?
        .and_then(|state| state.group.as_ref())
        .map(|group| group.accepted.clone()))
}

pub(super) fn install_remote_group_checkpoint(
    record: &mut DeviceRecord,
    device: &ManagedDevice,
    previous: &arkret::EventId,
    accepted: arkret_wire::CommittedEventFullView,
    state: MlsGroupStateRecord,
) -> Result<()> {
    let installed = inbox_mut(record, device)?
        .group
        .as_mut()
        .ok_or_else(|| invalid("MLS checkpoint disappeared"))?;
    if &installed.accepted.event.event_id != previous
        || installed.state.group_id != state.group_id
        || installed.state.actor_id != state.actor_id
        || installed.state.endpoint != state.endpoint
        || installed.state.epoch.checked_add(1) != Some(state.epoch)
    {
        return Err(invalid(
            "remote MLS checkpoint differs from its exact previous state",
        ));
    }
    let group = ArkretMlsGroup::restore_from_state_record(&state)
        .map_err(|error| invalid(error.to_string()))?;
    group
        .verify_installed_historical_base(&accepted, &accepted.event.event_id)
        .map_err(|error| invalid(error.to_string()))?;
    installed.accepted = accepted;
    installed.state = state;
    Ok(())
}

pub(super) fn refresh_group_private_state(
    record: &mut DeviceRecord,
    device: &ManagedDevice,
    state: MlsGroupStateRecord,
) -> Result<()> {
    let installed = inbox_mut(record, device)?
        .group
        .as_mut()
        .ok_or_else(|| invalid("MLS checkpoint disappeared"))?;
    if installed.state.group_id != state.group_id
        || installed.state.actor_id != state.actor_id
        || installed.state.endpoint != state.endpoint
        || installed.state.epoch != state.epoch
    {
        return Err(invalid(
            "private KeyPackage maintenance changed the accepted MLS group",
        ));
    }
    installed.state = state;
    Ok(())
}

impl ManagedDeviceRuntime {
    /// Read local durable progress without requesting new key material. This
    /// is an epoch observation, not current membership or remote authority.
    pub async fn installed_mls_epoch(&self, device: &ManagedDevice) -> Result<Option<u64>> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        Ok(restore_group(&record, device)?.map(|group| group.epoch()))
    }
}

impl ManagedDeviceRuntime {
    pub(super) async fn settle_recipient_work(&self, device: &ManagedDevice) -> Result<()> {
        let delivery = self.complete_durable_recipient_page(device).await;
        let consume = self.drain_durable_welcome_consumes(device).await;
        delivery?;
        consume
    }

    /// Complete only an already stored page whose every item was made durable.
    /// This cleanup path never performs a queue list or reads new key material.
    pub async fn complete_durable_recipient_page(&self, device: &ManagedDevice) -> Result<bool> {
        self.finish_recipient_checkpoint(device, None).await
    }

    async fn finish_recipient_checkpoint(
        &self,
        device: &ManagedDevice,
        active: Option<(&ManagedDeviceReader, &str)>,
    ) -> Result<bool> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        let Some(state) = inbox(&record, device)? else {
            return Ok(false);
        };
        let Some(page) = &state.page else {
            return Ok(false);
        };
        let page = page.clone();
        check_page(&page, device)?;
        let mut selected = Vec::new();
        for (index, item) in page.deliveries.iter().enumerate() {
            let RecipientDelivery::MlsWelcome { mls_welcome } = item else {
                return Err(invalid("managed recipient page quarantined"));
            };
            let Some(welcome) = state.welcomes.get(mls_welcome.welcome_id.as_str()) else {
                continue;
            };
            if canonical_json_bytes(&welcome.delivery)? != canonical_json_bytes(mls_welcome)? {
                tracing::error!(
                    index,
                    "recipient Welcome conflicts with original in custody"
                );
                continue;
            }
            selected.push(index as u8);
        }
        if active.is_none() && selected.is_empty() && !page.deliveries.is_empty() {
            return Ok(false);
        }
        let digest = page_digest(&page)?;
        if let Some((reader, expected)) = active {
            reader.check_device(device)?;
            if digest != expected {
                return Err(invalid("recipient page changed before acknowledgement"));
            }
        }
        let mut acknowledged = false;
        let mut expired = false;
        if !selected.is_empty() {
            match device
                .client()
                .ack_device_messages(&page.acknowledgement(selected)?)
                .await
            {
                Ok(_) => acknowledged = true,
                // Retire only the rejected token. The next scan rereads the
                // queue head and compares originals against durable custody.
                Err(error)
                    if error.reason_code() == Some(arkret_wire::ReasonCode::InvalidAckToken) =>
                {
                    expired = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        for _ in 0..CAS_ATTEMPTS {
            let (key, previous, mut record) = self.accepted_device_record(device).await?;
            let state = inbox_mut(&mut record, device)?;
            if state.page.is_none() {
                return Ok(acknowledged);
            }
            state.require_checkpoint(&digest)?;
            // Resume scanning independently of which items crossed the barrier.
            state.cursor = if expired {
                None
            } else {
                page.next_cursor.clone()
            };
            state.page = None;
            let next = self.store.seal(&key, &record)?;
            if self.cas(&key, Some(previous), next).await? {
                return Ok(acknowledged);
            }
        }
        Err(invalid(
            "recipient cursor checkpoint contended; replay original ACK",
        ))
    }
}

impl ManagedDeviceRuntime {
    pub(super) async fn has_pending_recipient_work(&self, device: &ManagedDevice) -> Result<bool> {
        let (_, _, record) = self.accepted_device_record(device).await?;
        Ok(inbox(&record, device)?.is_some_and(|state| {
            state.page.is_some()
                || state
                    .welcomes
                    .values()
                    .any(|welcome| welcome.outcome.is_none())
        }))
    }
}

#[cfg(test)]
mod recovery_reads {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn bounded_reads_assemble_by_original_identity_even_when_the_first_is_slow() {
        for count in [0, 1, 8, 128] {
            let active = Cell::new(0);
            let peak = Cell::new(0);
            let calls = Cell::new(0);
            let targets = (0..count).map(|id| (id, id + 100)).collect();
            let result = collect_recovery_material(targets, |value| {
                let (active, peak, calls) = (&active, &peak, &calls);
                async move {
                    calls.set(calls.get() + 1);
                    active.set(active.get() + 1);
                    peak.set(peak.get().max(active.get()));
                    if value == 100 {
                        tokio::task::yield_now().await;
                    }
                    tokio::task::yield_now().await;
                    active.set(active.get() - 1);
                    Ok(value)
                }
            })
            .await
            .unwrap();
            assert_eq!(result, (0..count).map(|id| (id, id + 100)).collect());
            assert_eq!(calls.get(), count);
            assert_eq!(peak.get(), count.min(RECOVERY_READS));
        }
    }

    #[tokio::test]
    async fn duplicates_start_no_reads_and_a_failed_read_cancels_other_material() {
        let calls = Cell::new(0);
        let duplicate = collect_recovery_material(vec![(1, 3), (1, 4)], |_| async {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .await;
        assert!(duplicate.is_err());
        assert_eq!(calls.get(), 0);

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut reads = std::pin::pin!(collect_recovery_material(
            vec![(1, Some(tx)), (2, None), (3, None)],
            |hold| {
                let calls = &calls;
                async move {
                    calls.set(calls.get() + 1);
                    if let Some(held) = hold {
                        std::future::pending::<()>().await;
                        drop(held);
                    }
                    Err::<(), _>(invalid("retired device"))
                }
            }
        ));
        assert!(matches!(
            futures::poll!(reads.as_mut()),
            std::task::Poll::Ready(Err(_))
        ));
        assert_eq!(calls.get(), RECOVERY_READS);
        assert!(rx.await.is_err());
    }
}
