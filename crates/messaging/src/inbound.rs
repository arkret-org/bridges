use super::*;

/// Only a successful negative disclosure can authorize the normal path to
/// attempt creation. A cached identity never overrides current authority.
async fn resolve_sender(
    creation_only: bool,
    local: Option<&arkret_wire::GhostActorId>,
    lookup: impl Future<Output = Result<Option<arkret_wire::GhostActorId>>>,
) -> Result<Option<arkret_wire::GhostActorId>> {
    if creation_only {
        return Ok(local.cloned());
    }
    let current = lookup.await?;
    if local.is_some() && local != current.as_ref() {
        return Err(BridgeError::Database(
            "Ghost authority differs from the persisted identity".into(),
        ));
    }
    Ok(current)
}

impl MessageContext {
    /// Probe only this protocol and instance. An explicit thread location
    /// takes precedence over the container when the vendor supplies one.
    pub async fn has_portal(&self, location: &str) -> Result<bool> {
        Ok(self
            .store
            .clone()
            .portal_for_channel_async(location.to_owned())
            .await?
            .is_some())
    }

    /// Download app-hosted media with HTTPS, host allow-list and a hard byte
    /// cap. Use this for all inbound media fetches before uploading to Arkret blob
    /// storage.
    pub(crate) async fn download_external_media(
        &self,
        url: &str,
        authorization: Option<InboundMediaAuthorization>,
        allowed_hosts: &[&str],
        policy: InboundMediaFetchPolicy,
    ) -> Result<DownloadedMedia> {
        let reference = InboundMediaReference {
            url: url.to_owned(),
            authorization,
            allowed_hosts: allowed_hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
        };
        self.media_fetcher.fetch(&reference, policy).await
    }

    /// Forward one piece of inbound external media into arkret with the shared
    /// skeleton: download (https + host allowlist + byte cap) → MIME fallback
    /// (`mime_hint` → download `Content-Type` → [`DEFAULT_MEDIA_MIME`]) → blob
    /// native Device encryption/upload → original message publication.
    ///
    /// On any step failing, the shared inbound-failure audit
    /// ([`Self::report_inbound_failure`]: warn log + best-effort durable
    /// `ak.applet.bridge_error`) has already run before the `Err` is returned —
    /// callers only translate `err.is_retriable()` into their platform's retry
    /// signal. Bridges keep only the platform-specific "resolve the download
    /// URL / credentials" step (BRG-DRY-02).
    pub async fn forward_external_media(
        &self,
        label: &str,
        inbound: InboundAppMessage,
        request: ExternalMediaRequest<'_>,
    ) -> Result<String> {
        self.forward_external_media_batch(label, inbound, vec![request])
            .await
    }

    /// Publish one original event per vendor message, with a shared download budget.
    pub async fn forward_external_media_batch(
        &self,
        label: &str,
        inbound: InboundAppMessage,
        requests: Vec<ExternalMediaRequest<'_>>,
    ) -> Result<String> {
        let result = self
            .submit_content(
                &inbound,
                text_content_block(&inbound.body, self.inbound_markdown),
                requests,
            )
            .await;
        self.record_message_metric(MessageDirection::InboundMedia, &result);
        if let Err(err) = &result {
            self.report_inbound_failure(label, &inbound, err).await;
        }
        result
    }

    /// Resolve the portal strand for an app channel following the §10.1
    /// acquisition order: persisted mapping → projection scan over the portal
    /// realm (match by external location) → `ak.strand.create`. The result is
    /// cached in the channel↔realm mapping. Serialized per channel so
    /// concurrent first messages cannot double-create.
    async fn ensure_portal_strand(
        &self,
        app_channel: &str,
        realm_id: &str,
        actor: &arkret::ActorId,
    ) -> Result<String> {
        let queue_key = MessageChannel::configured(&self.inner.config, app_channel)?
            .queue_key("portal_strand")?;
        self.inner
            .queue
            .run(&queue_key, || {
                let store = self.store.clone();
                let config = self.inner.config.clone();
                let devices = self.managed_devices.clone();
                let actor = actor.clone();
                let app_channel = app_channel.to_owned();
                let realm_id = realm_id.to_owned();
                async move {
                    // §10.1 step 1: the persisted location ↔ (realm_id, strand_id)
                    // mapping.
                    let row = store
                        .clone()
                        .portal_for_channel_async(app_channel.clone())
                        .await?;
                    let row = row
                        .filter(|r| r.arkret_realm_id == realm_id)
                        .ok_or_else(|| BridgeError::App("portal Realm binding changed".into()))?;
                    let alias = row.portal_alias;
                    let bound = row.portal_strand_id.as_deref();
                    let location = portal_location_ref(&config, &app_channel)?;
                    let realm = RealmId::new(realm_id.clone())?;
                    // §10.1 step 2: look for an existing portal strand.
                    let strand_id = match devices
                        .find_portal_strand(
                            &actor,
                            &realm,
                            &location,
                            bound,
                            runtime::managed_device::PortalAccess::Write,
                        )
                        .await?
                    {
                        Some(strand_id) if bound.is_some() => {
                            return Ok::<String, BridgeError>(strand_id.to_string());
                        }
                        Some(strand_id) => strand_id,
                        // §10.1 step 3: create it.
                        None => {
                            let scope = arkret::ScopeRef::Realm {
                                realm_id: realm.clone(),
                            };
                            let title = alias
                                .as_deref()
                                .filter(|title| !title.trim().is_empty())
                                .unwrap_or(&app_channel);
                            devices
                                .submit_portal_strand(&actor, &scope, title, &location)
                                .await?;
                            // A concurrent creator can precede our own accepted create.
                            devices
                                .find_portal_strand(
                                    &actor,
                                    &realm,
                                    &location,
                                    bound,
                                    runtime::managed_device::PortalAccess::Write,
                                )
                                .await?
                                .ok_or_else(|| {
                                    BridgeError::Arkret(
                                        "accepted portal create is absent from verified history"
                                            .into(),
                                    )
                                })?
                        }
                    }
                    .to_string();
                    store
                        .set_channel_portal_strand_async(
                            app_channel,
                            realm.to_string(),
                            strand_id.clone(),
                        )
                        .await?;
                    Ok(strand_id)
                }
            })
            .await
    }

    /// The metrics `bridge` label for this context (the configured bridge id).
    pub(super) fn metrics_bridge_label(&self) -> &str {
        &self.inner.config.bridge.bridge_id
    }

    /// Record the outcome of one bridged message flow for `/metrics`.
    pub(super) fn record_message_metric(
        &self,
        direction: MessageDirection,
        result: &Result<impl Sized>,
    ) {
        let label = if result.is_ok() { "ok" } else { "error" };
        record_bridge_message(self.metrics_bridge_label(), direction, label);
    }

    /// Submit an inbound text message as a `ak.message.create` event.
    pub async fn submit_app_message(&self, msg: InboundAppMessage) -> Result<String> {
        let content = text_content_block(&msg.body, self.inbound_markdown);
        let result = self.submit_content(&msg, content, Vec::new()).await;
        self.record_message_metric(MessageDirection::Inbound, &result);
        result
    }

    async fn ghost_for_sender(
        &self,
        realm: &RealmId,
        user: &str,
    ) -> Result<arkret_wire::GhostActorId> {
        let config = &self.inner.config;
        let applet = AppletId::new(config.arkret.applet_id.clone())?;
        let protocol = bridge_protocol(config);
        let instance_id = bridge_tenant(config);
        let query = arkret_models_applet::AppletGhostLookupQuery {
            applet_id: applet,
            realm_id: realm.clone(),
            protocol,
            instance_id,
            external_id: user.to_owned(),
        };
        query.validate()?;
        // Serialize the lookup, creation and durable binding for one identity.
        // The instance and protocol are fixed by this context.
        let key = serde_json::to_string(&(realm, user))?;
        self.ghost_senders
            .run(&key, || async {
                let local = self
                    .store
                    .clone()
                    .ghost_actor_for_app_user_async(
                        realm.clone(),
                        query.protocol.clone(),
                        query.instance_id.clone(),
                        user.to_owned(),
                    )
                    .await?;
                let creation_only = messaging_bridge_config(config)?
                    .ghost_creation_only_realms
                    .contains(realm);
                // Creation does not grant disclosure. Select this mode before any
                // request; never turn a denial, conflict or outage into a create.
                let resolved = resolve_sender(
                    creation_only,
                    local.as_ref().map(|row| &row.arkret_actor_id),
                    self.inner.edge.resolve_ghost(&query),
                )
                .await?;
                if let Some(mapping) = local {
                    return Ok(mapping.arkret_actor_id);
                }
                let (actor_id, creation, display) = if let Some(actor_id) = resolved {
                    // Disclosure carries the exact actor, not a prior installation's
                    // creation receipt. Never invent committed coordinates.
                    (actor_id, None, None)
                } else {
                    let created = provision_ghost_actor(
                        &self.inner.edge,
                        self.store.clone(),
                        self.inner.actor_manager.as_ref(),
                        query.applet_id.clone(),
                        realm.clone(),
                        query.external_ref(),
                    )
                    .await?;
                    (
                        created.actor_id,
                        Some(created.creation_ref),
                        Some(created.display_name),
                    )
                };
                self.store
                    .clone()
                    .upsert_user_async(
                        realm.clone(),
                        query.protocol,
                        query.instance_id,
                        user.to_owned(),
                        actor_id.clone(),
                        creation,
                        display,
                    )
                    .await?;
                Ok(actor_id)
            })
            .await
    }

    /// Replay windows may see several independent emoji deltas in one
    /// delivery. Keep the same partitioning as the durable publication.
    pub fn change_replay_key(&self, change: &InboundAppChange, delivery_id: &str) -> String {
        let (action, key) = match &change.change {
            AppMessageChange::Reaction(ReactionChange::Add(emoji)) => ("add", emoji.as_str()),
            AppMessageChange::Reaction(ReactionChange::Remove(emoji)) => ("remove", emoji.as_str()),
            AppMessageChange::SetReaction(_) => ("set", ""),
            AppMessageChange::Revise { .. } => ("revise", ""),
            AppMessageChange::Redact(_) => ("redact", ""),
        };
        let bytes = serde_json::to_vec(&(
            bridge_protocol(&self.inner.config),
            bridge_tenant(&self.inner.config),
            &change.app_channel,
            &change.app_user,
            &change.app_message_id,
            delivery_id,
            action,
            key,
        ))
        .expect("string coordinates are serializable");
        format!(
            "change/{}",
            arkret_canonical::canonical::sha256_digest(bytes)
        )
    }

    /// Resolve an instance-wide external target when its webhook omits the channel.
    pub async fn channel_for_app_message(&self, target: &str) -> Result<Option<String>> {
        self.store
            .clone()
            .channel_for_app_message(
                bridge_protocol(&self.inner.config),
                bridge_tenant(&self.inner.config),
                target.to_owned(),
            )
            .await
    }

    pub async fn submit_app_change(&self, change: InboundAppChange) -> Result<AppChangeOutcome> {
        let delivery = match &change.source_event_id {
            Some(source) => source.clone(),
            None if matches!(&change.change, AppMessageChange::Redact(_)) => {
                change.app_message_id.clone()
            }
            None => return Err(BridgeError::App("missing external change identity".into())),
        };
        self.submit_app_change_delivery(change, &delivery).await
    }

    /// Keep a transport retry key separate from optional signed provenance.
    /// All mutations serialize with creates on the same channel.
    pub async fn submit_app_change_delivery(
        &self,
        change: InboundAppChange,
        delivery_id: &str,
    ) -> Result<AppChangeOutcome> {
        if let AppMessageChange::Redact(reason) = &change.change {
            if reason.redaction_reason().is_none() {
                return Ok(AppChangeOutcome::Ignored {
                    reason_code: reason.ignored_reason_code(),
                });
            }
        }
        if delivery_id.is_empty()
            || change
                .source_event_id
                .as_deref()
                .is_some_and(|id| id.is_empty() || id == change.app_message_id)
        {
            return Err(BridgeError::App("missing external change identity".into()));
        }
        let revision = if change.source_event_id.is_none()
            && matches!(change.change, AppMessageChange::Revise { .. })
        {
            let value = delivery_id
                .strip_prefix("revision/")
                .and_then(|raw| raw.parse::<arkret_canonical::Timestamp>().ok())
                .map(|time| time.as_nanosecond())
                .or_else(|| {
                    delivery_id
                        .strip_prefix("revision-number/")
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(i128::from)
                })
                .or_else(|| {
                    delivery_id
                        .strip_prefix("revision-seconds/")
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|v| i128::from(v) * 1_000_000_000)
                });
            if value.is_none() {
                tracing::warn!("paused external edit without a stable action identity or revision");
                return Err(BridgeError::App("unverifiable external edit order".into()));
            }
            value
        } else {
            None
        };
        let external_target_event_id = change.app_message_id.clone();
        if external_target_event_id.is_empty() {
            return Err(BridgeError::App(
                "inbound app_message_id is required for change target lookup".into(),
            ));
        }
        let external_actor_id = change.app_user.clone();
        arkret_wire::validate_bounded_non_typed_identifier(&external_actor_id, 256)
            .map_err(|reason| BridgeError::App(reason.into()))?;
        let realm = self
            .store
            .clone()
            .portal_for_channel_async(change.app_channel.clone())
            .await?
            .map(|row| row.arkret_realm_id)
            .ok_or_else(|| {
                BridgeError::App(format!(
                    "channel {} has no realm mapping; cannot forward app change",
                    change.app_channel
                ))
            })?;
        let message_channel = MessageChannel::configured(&self.inner.config, &change.app_channel)?;
        self.inner
            .queue
            .run(&message_channel.queue_key("message")?, || {
                let managed_devices = self.managed_devices.clone();
                let store = self.store.clone();
                let message_channel = message_channel.clone();
                let external_target_event_id = external_target_event_id.clone();
                let external_actor_id = external_actor_id.clone();
                let realm_for_submit = realm.clone();
                let change = change.clone();
                async move {
                    let Some(target_event_id) = store
                        .clone()
                        .event_for_channel_message_target_async(
                            message_channel,
                            realm_for_submit.clone(),
                            external_target_event_id.clone(),
                        )
                        .await?
                    else {
                        return Ok::<AppChangeOutcome, BridgeError>(AppChangeOutcome::Ignored {
                            reason_code: "app_change_unmapped_target",
                        });
                    };
                    let realm = RealmId::new(realm_for_submit.clone())?;
                    let ghost = self.ghost_for_sender(&realm, &external_actor_id).await?;
                    let gateway_actor = managed_devices.gateway_for_realm(&realm).await?;
                    let scope = arkret::ScopeRef::Realm { realm_id: realm };
                    let origin = external_ref_for_change(&self.inner.config, &change)?;
                    let target = || {
                        arkret_wire::EventId::new(target_event_id.clone())
                            .map(|id| MessageId::from_event_id(&id))
                    };
                    let event_id = match change.change {
                        AppMessageChange::Redact(reason) => {
                            let payload =
                                redaction_payload_for_app_delete(&target_event_id, reason)?
                                    .expect("redaction reason checked before queue submission");
                            managed_devices
                                .submit_ghost_redaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    payload,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                        }
                        AppMessageChange::Revise {
                            body,
                            mentioned_users,
                        } => {
                            let content = self
                                .attach_mentions(
                                    scope.require_realm_id()?,
                                    &mentioned_users,
                                    text_content_block(&body, self.inbound_markdown),
                                )
                                .await?;
                            let message_id = target()?;
                            let creation_context = managed_devices
                                .ghost_revision_context(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    &message_id,
                                    &origin,
                                )
                                .await?;
                            let payload = arkret::MessageRevisePayload {
                                message_id,
                                creation_context,
                                content: Some(content),
                                track_name: None,
                                encrypted_content: None,
                                metadata: None,
                                encrypted_metadata: None,
                                reason: None,
                                participant_authority_digest: None,
                                audience_revision: None,
                            };
                            if let Some(revision) = revision {
                                let Some(id) = managed_devices
                                    .submit_versioned_ghost_revision(
                                        &gateway_actor,
                                        &ghost,
                                        &scope,
                                        payload,
                                        origin,
                                        revision,
                                    )
                                    .await?
                                else {
                                    return Ok(AppChangeOutcome::Ignored {
                                        reason_code: "app_change_already_current",
                                    });
                                };
                                id
                            } else {
                                managed_devices
                                    .submit_ghost_revision(
                                        &gateway_actor,
                                        &ghost,
                                        &scope,
                                        payload,
                                        origin,
                                        delivery_id,
                                    )
                                    .await?
                            }
                        }
                        AppMessageChange::SetReaction(desired) => {
                            let Some(id) = managed_devices
                                .submit_ghost_single_reaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    target()?,
                                    desired,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                            else {
                                return Ok(AppChangeOutcome::Ignored {
                                    reason_code: "app_reaction_unchanged",
                                });
                            };
                            id
                        }
                        AppMessageChange::Reaction(reaction) => {
                            managed_devices
                                .submit_ghost_reaction(
                                    &gateway_actor,
                                    &ghost,
                                    &scope,
                                    target()?,
                                    reaction,
                                    origin,
                                    delivery_id,
                                )
                                .await?
                        }
                    };
                    Ok(AppChangeOutcome::Submitted {
                        event_id,
                        target_event_id,
                    })
                }
            })
            .await
    }

    /// Shared submit path: resolve the portal `(realm_id, strand_id)`, assemble
    /// the spec `message_create_payload`, attach provenance, submit on the
    /// per-channel serial queue, and record the message mapping.
    async fn submit_content(
        &self,
        msg: &InboundAppMessage,
        content: ContentBlock,
        media: Vec<ExternalMediaRequest<'_>>,
    ) -> Result<String> {
        let external_event_id = msg.app_message_id.clone();
        if external_event_id.is_empty() {
            return Err(BridgeError::App(
                "inbound app_message_id is required for external event deduplication".into(),
            ));
        }

        let realm = self
            .store
            .clone()
            .portal_for_channel_async(msg.app_channel.clone())
            .await?
            .map(|row| row.arkret_realm_id)
            .ok_or_else(|| {
                BridgeError::App(format!(
                    "channel {} has no realm mapping; create an explicit channel-realm mapping",
                    msg.app_channel
                ))
            })?;
        let external_user_id = msg.app_user.clone();
        arkret_wire::validate_bounded_non_typed_identifier(&external_user_id, 256)
            .map_err(|reason| BridgeError::App(reason.into()))?;

        let message_channel = MessageChannel::configured(&self.inner.config, &msg.app_channel)?;
        let event_id = self
            .inner
            .queue
            .run(&message_channel.queue_key("message")?, || {
                let managed_devices = self.managed_devices.clone();
                let store = self.store.clone();
                let external_ref = external_ref_for_message(&self.inner.config, msg);
                let message_channel = message_channel.clone();
                let external_event_id = external_event_id.clone();
                let external_user_id = external_user_id.clone();
                let realm_for_submit = realm.clone();
                let realm_for_record = realm.clone();
                async move {
                    if let Some(existing_event_id) = store
                        .clone()
                        .event_for_channel_message_async(
                            message_channel.clone(),
                            external_event_id.clone(),
                            external_user_id.clone(),
                        )
                        .await?
                    {
                        return Ok::<String, BridgeError>(existing_event_id);
                    }
                    let external_ref = external_ref?;
                    let parent = if let Some(id) = &msg.reply_to_id {
                        let mapped = store
                            .clone()
                            .event_for_channel_message_target_async(
                                message_channel.clone(),
                                realm_for_submit.clone(),
                                id.clone(),
                            )
                            .await?
                            .ok_or_else(|| {
                                BridgeError::App(
                                    "reply lacks a unique parent in this portal".into(),
                                )
                            })?;
                        Some(
                            MessageId::from_event_id(&arkret_wire::EventId::new(mapped)?)
                                .to_string(),
                        )
                    } else {
                        None
                    };
                    let realm = RealmId::new(realm_for_submit.clone())?;
                    let ghost = self.ghost_for_sender(&realm, &external_user_id).await?;
                    let gateway_actor = managed_devices.gateway_for_realm(&realm).await?;
                    // Resolve custody first: first contact must not depend on
                    // a Service identity being able to read native history.
                    let strand_id = self
                        .ensure_portal_strand(&msg.app_channel, &realm_for_submit, &gateway_actor)
                        .await?;
                    let scope = arkret::ScopeRef::Realm { realm_id: realm };
                    let mut parts = Vec::new();
                    let mut blob_refs = Vec::new();
                    let mut remaining = InboundMediaFetchPolicy::default().max_bytes;
                    for (index, request) in media.into_iter().enumerate() {
                        let download = self
                            .download_external_media(
                                request.url,
                                request.authorization,
                                request.allowed_hosts,
                                InboundMediaFetchPolicy {
                                    max_bytes: remaining,
                                    ..Default::default()
                                },
                            )
                            .await?;
                        let bytes = download.bytes;
                        remaining = remaining.checked_sub(bytes.len()).ok_or_else(|| {
                            BridgeError::Rejected("message media budget exceeded".into())
                        })?;
                        let mime = request
                            .mime_hint
                            .or(download.content_type)
                            .unwrap_or_else(|| DEFAULT_MEDIA_MIME.to_owned());
                        let filename = request.filename;
                        let descriptor = managed_devices
                            .upload_verified_attachment(
                                &gateway_actor,
                                &scope,
                                &serde_json::to_string(&(&ghost, &external_ref, index))?,
                                &bytes,
                                &mime,
                            )
                            .await?;
                        let reference = descriptor.blob_ref().to_string();
                        let attachment = Attachment {
                            blob_ref: reference.clone(),
                            media_type: Some(mime),
                            filename,
                            size: Some(bytes.len() as u64),
                            caption: String::new(),
                            plaintext: None,
                        };
                        let mut block = media_content_block(&attachment)?;
                        for key in ["blob_ref", "media_type", "size_bytes"] {
                            block.extra.remove(key);
                        }
                        block
                            .extra
                            .insert("attachment".into(), serde_json::to_value(descriptor)?);
                        block.validate_media_carrier(true)?;
                        parts.push(block);
                        blob_refs.push(reference);
                    }
                    let content = if parts.is_empty() {
                        content
                    } else if parts.len() == 1 && content.body.is_empty() {
                        parts.remove(0)
                    } else {
                        let summary = if content.body.is_empty() {
                            parts
                                .iter()
                                .map(|p| p.body.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        } else {
                            let body = content.body.clone();
                            parts.insert(0, content);
                            body
                        };
                        let mut composite =
                            ContentBlock::new(arkret::ContentBlockKind::Composite, summary);
                        composite.parts = parts;
                        composite
                    };
                    let content = self
                        .attach_mentions(scope.require_realm_id()?, &msg.mentioned_users, content)
                        .await?;
                    let mut payload =
                        content::build_message_create_payload(&strand_id, content, blob_refs)?;
                    payload.reply_to_id = parent;
                    let event_id = managed_devices
                        .submit_ghost_message(
                            &gateway_actor,
                            &ghost,
                            &scope,
                            payload,
                            external_ref,
                            &external_event_id,
                        )
                        .await?;
                    store
                        .record_message_async(
                            message_channel,
                            AppMessageRef::Single(external_event_id),
                            external_user_id,
                            event_id.clone(),
                            realm_for_record,
                            msg.reply_to_id.clone(),
                        )
                        .await?;
                    Ok::<String, BridgeError>(event_id)
                }
            })
            .await?;
        Ok(event_id)
    }
}

#[cfg(test)]
mod sender_tests {
    use super::*;

    fn ghost(seed: u8) -> arkret_wire::GhostActorId {
        let realm = RealmId::from_event_id(&arkret::EventId::from_digest(
            arkret::DigestSuite::Sha256,
            [5; 32],
        ));
        arkret_wire::GhostActorId::new(arkret_wire::RealmGhostId::from_creation(
            realm,
            &arkret::EventId::from_digest(arkret::DigestSuite::Sha256, [seed; 32]),
        ))
    }

    #[tokio::test]
    async fn sender_disclosure_is_checked_again_after_local_binding() {
        let actor = ghost(1);
        let cached = resolve_sender(false, None, async { Ok(Some(actor.clone())) })
            .await
            .unwrap();
        assert_eq!(cached.as_ref(), Some(&actor));
        for local in [None, cached.as_ref()] {
            for reason in ["forbidden", "revoked", "unavailable"] {
                assert!(matches!(
                    resolve_sender(false, local, async { Err(BridgeError::App(reason.into())) }).await,
                    Err(BridgeError::App(detail)) if detail == reason
                ));
            }
        }
        assert!(
            resolve_sender(false, cached.as_ref(), async { Ok(None) })
                .await
                .is_err()
        );
        assert!(
            resolve_sender(false, cached.as_ref(), async { Ok(Some(ghost(2))) })
                .await
                .is_err()
        );
        assert!(
            resolve_sender(false, None, async { Ok(None) })
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn creation_only_never_requests_disclosure() {
        let actor = ghost(1);
        for local in [None, Some(&actor)] {
            let selected = resolve_sender(true, local, async { panic!("unexpected lookup") })
                .await
                .unwrap();
            assert_eq!(selected.as_ref(), local);
        }
    }
}
