use super::*;

impl<M: MessageBridge> MessageAdapter<M> {
    async fn vendor_call<T>(
        &self,
        channel: &str,
        method: &str,
        send: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let cfg = &self.ctx.core().config;
        let scope = match M::QUOTA {
            VendorQuota::Instance => ("", ""),
            VendorQuota::Method => (method, ""),
            VendorQuota::ChannelMethod => (method, channel),
        };
        let key = arkret_canonical::canonical::sha256_digest(serde_json::to_vec(&(
            bridge_protocol(cfg),
            bridge_tenant(cfg),
            scope,
        ))?);
        let db = &self.ctx.core().db;
        db.vendor_ready(std::slice::from_ref(&key))
            .await
            .map_err(BridgeError::before_send)?;
        let result = send.await;
        if let Err(BridgeError::RateLimited(delay)) = &result {
            let delay = delay.unwrap_or(Duration::from_secs(1));
            if let Err(error) = db.defer_vendor(&key, delay).await {
                tracing::warn!(%error,"could not persist provider cooldown");
            }
        }
        result
    }

    async fn apply_outbound_capability_guard(
        &self,
        realm_id: &str,
        event_id: &str,
        out: &mut OutboundAppMessage,
    ) {
        let limit = self.user.capabilities().max_native_attachments;
        if out.attachments.len() <= limit {
            return;
        }
        let omitted = out.attachments.len() - limit;
        out.attachments.truncate(limit);
        let error = BridgeError::App(format!(
            "{omitted} attachment(s) downgraded to text due to vendor capacity"
        ));
        self.ctx
            .report_outbound_bridge_error(realm_id, &out.app_channel, event_id, &error, false)
            .await;
    }
}

impl<M: MessageBridge> MessageAdapter<M> {
    async fn handle_content(
        &self,
        recipient: &runtime::managed_device::NativeContentRecipient,
        native: &runtime::managed_device::NativeContent,
    ) -> Result<()> {
        let event = &native.original().event;
        let arkret::ScopeRef::Realm { realm_id } = &event.scope_ref else {
            return Ok(());
        };
        let realm = realm_id;
        let realm_id = realm.to_string();
        let channels = self
            .ctx
            .store
            .clone()
            .channels_for_realm_async(realm_id.clone())
            .await?;
        if channels.is_empty() {
            return Ok(());
        }
        let gateway = self.ctx.managed_devices.gateway_for_realm(realm).await?;
        if gateway != *recipient.actor_id() {
            return Ok(());
        }
        // Identity is signed. The local Applet can manage unrelated bots;
        // its ID alone is not evidence that this message came from a portal.
        if event.actor_id == gateway || event.executed_by.as_ref() == Some(&gateway) {
            return Ok(());
        }
        let echo = |channel: &str| {
            event.actor_id.as_realm_ghost_id().is_some()
                && event.external_ref.as_ref().is_some_and(|source| {
                    let config = &self.ctx.core().config;
                    source.get("protocol").and_then(Value::as_str)
                        == Some(bridge_protocol(config).as_str())
                        && source.get("external_instance_id").and_then(Value::as_str)
                            == Some(bridge_tenant(config).as_str())
                        && source.get("external_location_id").and_then(Value::as_str)
                            == Some(channel)
                })
        };
        if event.kind != EventKind::MessageCreate {
            let target = match event.kind {
                EventKind::MessageRedact => {
                    if messaging_bridge_config(&self.ctx.core().config)?.disable_deletion_forwarding
                    {
                        return Ok(());
                    }
                    event.as_message_redact()?.message_id
                }
                EventKind::MessageRevise => event.as_message_revise()?.message_id,
                EventKind::ReactionAdd => MessageId::new(event.as_reaction_add()?.target_ref)?,
                EventKind::ReactionRemove => {
                    MessageId::new(event.as_reaction_remove()?.target_ref)?
                }
                _ => return Ok(()),
            };
            let targets = self
                .ctx
                .store
                .mutation_target(&realm_id, target.event_id().as_str())
                .await?;
            let Some(mapping) = targets.first() else {
                return Ok(());
            };
            let channel = mapping.app_channel_id.clone();
            if echo(&channel) {
                return Ok(());
            }
            let Some(bound) = channels
                .iter()
                .find(|row| row.app_channel_id == channel)
                .and_then(|row| row.portal_strand_id.as_deref())
            else {
                return Ok(());
            };
            let location = portal_location_ref(&self.ctx.core().config, &channel)?;
            self.ctx
                .managed_devices
                .find_portal_strand(
                    &gateway,
                    realm,
                    &location,
                    Some(bound),
                    runtime::managed_device::PortalAccess::Read,
                )
                .await?;
            // Redaction may already withhold the original. It removes content
            // from the exact recorded destination and discloses no new body.
            if event.kind != EventKind::MessageRedact {
                recipient.check_discussion_target(&target, bound).await?;
            }
            let id = &mapping.app_message_id;
            let method = match event.kind {
                EventKind::MessageRedact => "delete",
                EventKind::MessageRevise => "edit",
                _ => "reaction",
            };
            let result = self
                .vendor_call(&channel, method, async {
                    match event.kind {
                        EventKind::MessageRedact => {
                            self.user
                                .redact_group_in_app(
                                    self.ctx.clone(),
                                    &channel,
                                    &targets
                                        .iter()
                                        .map(|target| target.app_message_id.clone())
                                        .collect::<Vec<_>>(),
                                )
                                .await
                        }
                        EventKind::MessageRevise => {
                            let Some(content) = native.revised_content() else {
                                return Ok(());
                            };
                            let msg = OutboundAppMessage {
                                media_caption: mapping.media_caption,
                                parts: content::display_parts(content, &event.actor_id)?,
                                // §9.4.2 requires proof of a newly added target relative to
                                // the previous visible revision before an edit may notify.
                                mentioned_users: Vec::new(),
                                reply_to_id: None,
                                event_id: event.event_id.to_string(),
                                app_channel: channel.clone(),
                                sender_display: sender_display_for_event(
                                    self.ctx.store.clone(),
                                    event.actor_id.clone(),
                                    event.executed_by.clone(),
                                )
                                .await?,
                                attachments: Vec::new(),
                            };
                            self.user.revise_in_app(self.ctx.clone(), id, msg).await
                        }
                        _ => {
                            match recipient
                                .reaction_change(native, self.user.single_reaction_per_message())
                                .await
                            {
                                Ok(Some(change)) => {
                                    self.user
                                        .react_in_app(self.ctx.clone(), &channel, id, change)
                                        .await
                                }
                                Ok(None) => Ok(()),
                                Err(error) => Err(error),
                            }
                        }
                    }
                })
                .await;
            if let Err(error) = &result {
                if !error.is_retriable() {
                    // A deterministic vendor refusal must have a durable
                    // admin-visible outcome before it can leave the queue.
                    return self
                        .ctx
                        .emit_outbound_bridge_error(
                            &realm_id,
                            &channel,
                            event.event_id.as_str(),
                            error,
                            false,
                        )
                        .await;
                }
                self.ctx
                    .report_outbound_bridge_error(
                        &realm_id,
                        &channel,
                        event.event_id.as_str(),
                        error,
                        error.is_retriable(),
                    )
                    .await;
            }
            return result;
        }
        let payload = native
            .message()
            .ok_or_else(|| BridgeError::Arkret("verified native message body is absent".into()))?;
        if payload.track_name != PORTAL_STRAND_TRACK {
            return Err(BridgeError::Arkret(
                "unsupported portal Message track".into(),
            ));
        }
        let strand = payload.strand_id.as_str();
        let mut selected = channels
            .iter()
            .find(|row| row.portal_strand_id.as_deref() == Some(strand))
            .map(|row| row.app_channel_id.clone());
        if let Some(channel) = &selected {
            let location = portal_location_ref(&self.ctx.core().config, channel)?;
            self.ctx
                .managed_devices
                .find_portal_strand(
                    &gateway,
                    realm,
                    &location,
                    Some(strand),
                    runtime::managed_device::PortalAccess::Read,
                )
                .await?;
        } else {
            // Discovery is read-only here. Receiving unrelated Realm traffic
            // must never create a portal or implicitly bind a missing channel.
            for row in channels
                .into_iter()
                .filter(|row| row.portal_strand_id.is_none())
            {
                let channel = row.app_channel_id;
                let location = portal_location_ref(&self.ctx.core().config, &channel)?;
                let Some(found) = self
                    .ctx
                    .managed_devices
                    .find_portal_strand(
                        &gateway,
                        realm,
                        &location,
                        None,
                        runtime::managed_device::PortalAccess::Read,
                    )
                    .await?
                else {
                    continue;
                };
                self.ctx
                    .store
                    .clone()
                    .set_channel_portal_strand_async(
                        channel.clone(),
                        realm_id.clone(),
                        found.to_string(),
                    )
                    .await?;
                if found.as_str() == strand {
                    selected = Some(channel);
                    break;
                }
            }
        }
        let Some(channel) = selected else {
            return Ok(());
        };
        if echo(&channel) {
            return Ok(());
        }
        let message_channel = MessageChannel::configured(&self.ctx.core().config, &channel)?;
        let event_id = event.event_id.to_string();
        if self
            .ctx
            .store
            .clone()
            .app_message_for_event_async(
                message_channel.clone(),
                realm_id.clone(),
                event_id.clone(),
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
        let parts = content::display_parts(
            payload
                .content
                .as_ref()
                .ok_or_else(|| BridgeError::Rejected("no verified message content".into()))?,
            &event.actor_id,
        )?;
        let mut attachments = extract_attachments(payload)?;
        for attachment in attachments
            .iter_mut()
            .take(self.user.capabilities().max_native_attachments)
        {
            attachment.plaintext = Some(native.attachment_data(&attachment.blob_ref).ok_or_else(
                || BridgeError::App("attachment has no verified local plaintext".into()),
            )?);
        }
        let sender_display = sender_display_for_event(
            self.ctx.store.clone(),
            event.actor_id.clone(),
            event.executed_by.clone(),
        )
        .await?;
        let reply_to_id = if let Some(parent) = payload
            .reply_to_id
            .as_ref()
            .filter(|_| self.user.supports_replies())
        {
            let id = MessageId::new(parent.clone())?;
            let Some(mapping) = self
                .ctx
                .store
                .clone()
                .app_message_for_event_async(
                    message_channel.clone(),
                    realm_id.clone(),
                    id.event_id().to_string(),
                )
                .await?
            else {
                return self
                    .ctx
                    .emit_outbound_bridge_error(
                        &realm_id,
                        &channel,
                        &event_id,
                        &BridgeError::Rejected("no parent mapped in this portal".into()),
                        false,
                    )
                    .await;
            };
            Some(if self.user.replies_use_thread_root() {
                mapping.reply_to_id.unwrap_or(mapping.app_message_id)
            } else {
                mapping.app_message_id
            })
        } else {
            None
        };
        let mentioned_users = if self.user.supports_ghost_mentions() {
            self.ctx
                .authorized_mentions(recipient, native, &message_channel, &payload.strand_id)
                .await?
        } else {
            Vec::new()
        };
        let mut out = OutboundAppMessage {
            media_caption: false,
            parts,
            mentioned_users,
            reply_to_id: reply_to_id.clone(),
            event_id: event.event_id.to_string(),
            app_channel: channel.clone(),
            sender_display,
            attachments,
        };
        self.apply_outbound_capability_guard(&realm_id, &event_id, &mut out)
            .await;
        use store::Claim;
        let store = &self.ctx.store;
        let claim = store
            .claim_outbound(
                &message_channel,
                &event_id,
                &realm_id,
                &event.actor_id.to_string(),
                reply_to_id.as_deref(),
            )
            .await?;
        let decision = match claim {
            Claim::Send(attempt) => {
                let result = tokio::time::timeout(
                    store::SEND_TIMEOUT,
                    self.vendor_call(
                        &channel,
                        "send",
                        self.user.send_to_app(self.ctx.clone(), out),
                    ),
                )
                .await
                .unwrap_or_else(|_| Err(BridgeError::Runtime("outbound send timed out".into())));
                let (state, receipt, decision) = match result {
                    Ok(AppMessageRef::Single(id)) if id.trim().is_empty() => {
                        ("unmapped", None, Claim::Unmapped)
                    }
                    Ok(sent) if sent.valid() => {
                        let encoded = serde_json::to_string(&sent)?;
                        ("accepted", Some(encoded.clone()), Claim::Accepted(encoded))
                    }
                    Ok(_) => ("unknown", None, Claim::Unknown),
                    Err(error @ (BridgeError::NotSent(_) | BridgeError::RateLimited(_))) => {
                        store
                            .complete_outbound(&message_channel, &event_id, attempt, "retry", None)
                            .await?;
                        self.ctx
                            .report_outbound_bridge_error(
                                &realm_id, &channel, &event_id, &error, true,
                            )
                            .await;
                        return Err(error);
                    }
                    Err(BridgeError::Authentication) => {
                        ("authentication", None, Claim::Authentication)
                    }
                    Err(BridgeError::Rejected(_) | BridgeError::Config(_)) => {
                        ("rejected", None, Claim::Rejected)
                    }
                    Err(_) => ("unknown", None, Claim::Unknown),
                };
                store
                    .complete_outbound(
                        &message_channel,
                        &event_id,
                        attempt,
                        state,
                        receipt.as_deref(),
                    )
                    .await?;
                decision
            }
            saved => saved,
        };
        let app_message_id = match decision {
            Claim::Accepted(id) => id,
            // Some vendors acknowledge successful delivery without exposing a
            // message ID. Preserve that receipt without fabricating a mapping.
            Claim::Unmapped => {
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "ok",
                );
                return Ok(());
            }
            Claim::Rejected | Claim::Authentication | Claim::Unknown => {
                let error = if matches!(decision, Claim::Authentication) {
                    BridgeError::Authentication
                } else if matches!(decision, Claim::Rejected) {
                    BridgeError::Rejected("vendor rejected outbound message".into())
                } else {
                    tracing::error!(%event_id,%channel,"outbound receipt requires reconciliation");
                    BridgeError::DeliveryUnknown
                };
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "error",
                );
                return self
                    .ctx
                    .emit_outbound_bridge_error(&realm_id, &channel, &event_id, &error, false)
                    .await;
            }
            Claim::Send(_) => unreachable!(),
        };
        self.ctx
            .store
            .clone()
            .record_message_async(
                message_channel,
                serde_json::from_str(&app_message_id)?,
                event.actor_id.to_string(),
                event.event_id.to_string(),
                realm_id,
                reply_to_id,
            )
            .await
            .inspect_err(|_| {
                record_bridge_message(
                    &self.ctx.core().config.bridge.bridge_id,
                    MessageDirection::Outbound,
                    "error",
                )
            })?;
        record_bridge_message(
            &self.ctx.core().config.bridge.bridge_id,
            MessageDirection::Outbound,
            "ok",
        );
        Ok(())
    }
}

async fn sender_display_for_event(
    store: Arc<MessageStore>,
    actor_id: arkret::ActorId,
    executed_by: Option<arkret::ActorId>,
) -> Result<String> {
    let actor_id_text = actor_id.to_string();
    let actor_json = arkret::canonical::canonical_json_string(&actor_id)?;
    let mut display = match store.user_by_actor_json_async(actor_json).await? {
        Some(row) => row
            .display_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(row.external_user_id),
        None => actor_id_text,
    };
    if let Some(executed_by) = executed_by
        && executed_by != actor_id
    {
        display = format!("{display} via {executed_by}");
    }
    Ok(display)
}

#[async_trait]
impl<M: MessageBridge> BridgeApp for MessageAdapter<M> {
    fn native_attachments(&self) -> bool {
        self.user.capabilities().max_native_attachments > 0
    }
    fn name(&self) -> &str {
        self.user.name()
    }

    async fn run_until_shutdown(
        self: Arc<Self>,
        _ctx: Arc<BridgeContext>,
        stop: runtime::CancellationToken,
    ) -> Result<()> {
        self.user
            .clone()
            .run_until_shutdown(self.ctx.clone(), stop)
            .await
    }

    async fn run(self: Arc<Self>, _ctx: Arc<BridgeContext>) -> Result<()> {
        self.user.clone().run(self.ctx.clone()).await
    }

    async fn on_native_content(
        &self,
        _ctx: Arc<BridgeContext>,
        recipient: &runtime::managed_device::NativeContentRecipient,
        content: &runtime::managed_device::NativeContent,
    ) -> Result<()> {
        self.handle_content(recipient, content).await
    }

    fn webhook_router(self: Arc<Self>, _ctx: Arc<BridgeContext>) -> Result<Option<salvo::Router>> {
        self.user.clone().webhook_router(self.ctx.clone())
    }
}
