use super::*;
use crate::mls_adapter::MlsAdapter;
use crate::model::MessageType;
use crate::sync_engine::SyncEngine;

impl CoreEngine {
    pub(super) fn reconcile_conversation_membership(
        &mut self,
        conversation_id: String,
    ) -> CoreResult<CoreOutput> {
        if self.conversation_is_compromised(&conversation_id) {
            return Ok(CoreOutput::default());
        }
        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?;
        let peer_user_id = self.peer_user_for_conversation(&conversation_id)?;
        // One device per party. Once a conversation is established, a change
        // in the peer's device list is a change at the identity layer: it is
        // signed by a root key that a snapshot of the peer also holds, and
        // nothing out of band has confirmed it. It does not reach the group.
        // The accepted device is the one the session was set up with.
        let accepted = self
            .state
            .conversations
            .get(&conversation_id)
            .map(|state| state.last_known_peer_active_devices.clone())
            .unwrap_or_default();
        let peer_active_device_ids: Vec<String> = self
            .peer_active_device_ids(&peer_user_id)?
            .into_iter()
            .filter(|device_id| accepted.is_empty() || accepted.contains(device_id))
            .collect();
        if peer_active_device_ids.is_empty() {
            log::warn!(
                "reconcile: the peer's accepted device is no longer in its bundle for conversation {}",
                redact_id("conversation", &conversation_id)
            );
            // The group is exactly as it was, so the identity change that got
            // us here leaves nothing to recover from.
            if let Some(adapter) = self.state.mls_adapter.as_mut() {
                if adapter.has_conversation(&conversation_id) {
                    if let Ok(summary) = adapter.attempt_recovery(&conversation_id) {
                        self.state
                            .mls_summaries
                            .insert(conversation_id.clone(), summary);
                    }
                    self.clear_recovery_context_as_healthy(&conversation_id);
                }
            }
            return self.reconcile_unchanged(&conversation_id);
        }
        let reconcile = {
            let conversation_state = self
                .state
                .conversations
                .get(&conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            ConversationManager::reconcile_direct_membership(
                Some(conversation_state),
                ReconcileMembershipInput {
                    local_user_id: &local_identity.user_identity.user_id,
                    local_device_id: &local_identity.device_identity.device_id,
                    peer_user_id: &peer_user_id,
                    peer_active_device_ids: &peer_active_device_ids,
                },
            )?
        };
        // No membership deferral: a direct PCS rotation is created, merged and
        // enqueued in one step, so there is no in-flight handshake for a
        // membership change to collide with. `needs_rebootstrap` is computed
        // below, after the membership is applied.
        {
            let conversation_state = self
                .state
                .conversations
                .get_mut(&conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            ConversationManager::apply_reconciled_membership(
                conversation_state,
                &reconcile,
                &peer_active_device_ids,
                current_timestamp_hint(self.state.outbox.len()),
            );
        }
        let needs_rebootstrap = {
            let conversation_state = self
                .state
                .conversations
                .get(&conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            conversation_state.conversation.state == ConversationState::NeedsRebuild
                || conversation_state.recovery_status == RecoveryStatus::NeedsRebuild
                || self
                    .state
                    .mls_summaries
                    .get(&conversation_id)
                    .map(|summary| summary.status == MlsStateStatus::NeedsRebuild)
                    .unwrap_or(false)
        };

        // A new group needs its peer to accept an unsolicited Welcome, which
        // it does only for a rebuild this device can authenticate or one its
        // user asked for (`direct_rebuild`). Anything else would send a
        // Welcome the peer refuses and leave this side on a group of one.
        let may_bootstrap = self
            .state
            .conversations
            .get(&conversation_id)
            .is_some_and(|state| state.rebuild.may_bootstrap());
        if needs_rebootstrap && !may_bootstrap {
            log::info!(
                "reconcile: conversation {} waits for its peer to rebuild",
                redact_id("conversation", &conversation_id)
            );
            return self.reconcile_unchanged(&conversation_id);
        }

        if !reconcile.changed && !needs_rebootstrap {
            let device_id = self
                .state
                .local_identity
                .as_ref()
                .map(|identity| identity.device_identity.device_id.clone());
            let should_drive_recovery = {
                let has_recovery_context =
                    self.state.recovery_contexts.contains_key(&conversation_id);
                let conversation_needs_recovery = self
                    .state
                    .conversations
                    .get(&conversation_id)
                    .map(|state| state.recovery_status != RecoveryStatus::Healthy)
                    .unwrap_or(false);
                let has_pending_records = device_id
                    .as_deref()
                    .map(|device_id| {
                        self.has_pending_records_for_conversation(device_id, &conversation_id)
                    })
                    .unwrap_or(false);
                has_recovery_context || conversation_needs_recovery || has_pending_records
            };
            let mut output = CoreOutput {
                state_update: CoreStateUpdate {
                    conversations_changed: true,
                    ..CoreStateUpdate::default()
                },
                effects: vec![],
                view_model: Some(CoreViewModel {
                    conversations: vec![self.conversation_summary(&conversation_id)?],
                    ..CoreViewModel::default()
                }),
            };
            if should_drive_recovery {
                if let Some(device_id) = device_id.clone() {
                    output = merge_outputs(output, self.sync_inbox(device_id.clone(), None)?);
                    output =
                        merge_outputs(output, self.replay_pending_records_for_device(device_id)?);
                }
            }
            let still_pending = device_id
                .as_deref()
                .map(|device_id| self.awaits_welcome_for_conversation(device_id, &conversation_id))
                .unwrap_or(false);
            if still_pending {
                self.transition_recovery_phase(&conversation_id, RecoveryPhase::WaitingForSync);
            } else {
                if let Some(adapter) = self.state.mls_adapter.as_mut() {
                    if let Ok(summary) = adapter.attempt_recovery(&conversation_id) {
                        self.state
                            .mls_summaries
                            .insert(conversation_id.clone(), summary);
                    }
                }
                self.clear_recovery_context_as_healthy(&conversation_id);
            }
            output.view_model = Some(CoreViewModel {
                conversations: vec![self.conversation_summary(&conversation_id)?],
                ..output.view_model.unwrap_or_default()
            });
            let recovery_context_op = if self.state.recovery_contexts.contains_key(&conversation_id)
            {
                PersistOp::SaveRecoveryContext {
                    conversation_id: conversation_id.clone(),
                }
            } else {
                PersistOp::DeleteRecoveryContext {
                    conversation_id: conversation_id.clone(),
                }
            };
            output.effects.push(persist_effect(
                &self.state,
                vec![
                    PersistOp::SaveConversation {
                        conversation_id: conversation_id.clone(),
                    },
                    PersistOp::SaveMlsState {
                        conversation_id: conversation_id.clone(),
                    },
                    recovery_context_op,
                ],
            ));
            refresh_persist_effect_snapshots(&mut output, &self.state);
            return self.merge_with_transport_flush(output);
        }

        // A race loser re-enters to the KeyPackage the winning commit carried,
        // already checked against the winner's device key. No claim: a
        // package the host hands out may be older than a snapshot of the
        // winner, and the winner accepts a rebuild built to no other.
        let reentry = self
            .state
            .conversations
            .get(&conversation_id)
            .and_then(|state| state.rebuild.reentry.clone());
        if needs_rebootstrap {
            if let Some(reentry) = reentry {
                if !peer_active_device_ids.contains(&reentry.device_id) {
                    log::warn!(
                        "reconcile: the device that won the race is not the accepted one in conversation {}",
                        redact_id("conversation", &conversation_id)
                    );
                    return self.reconcile_unchanged(&conversation_id);
                }
                let device_public_key =
                    self.trusted_device_public_key(&peer_user_id, &reentry.device_id)?;
                return self.finalize_reconcile_membership_rebootstrap(
                    conversation_id,
                    peer_user_id.clone(),
                    peer_active_device_ids,
                    reconcile.member_devices.clone(),
                    vec![PeerDeviceKeyPackage {
                        user_id: peer_user_id,
                        device_id: reentry.device_id,
                        device_public_key,
                        key_package_b64: reentry.key_package_b64,
                    }],
                );
            }
        }

        if needs_rebootstrap {
            // Precondition validation already happened above via
            // `peer_active_device_ids` (only Active devices with a usable
            // *cached* last-resort KeyPackage reference are included). The
            // actual KeyPackage material used to rebuild the conversation,
            // however, no longer comes straight from this cache: each
            // device is queued for a one-time-pool claim first, and the
            // cached ref here is only consulted again as a fallback if that
            // device's claim comes back `pool_empty`.
            let remaining_devices: VecDeque<(String, String)> = peer_active_device_ids
                .iter()
                .map(|device_id| (peer_user_id.clone(), device_id.clone()))
                .collect();
            return self.start_key_package_claim_batch(
                KeyPackageClaimBatchKind::ReconcileMembershipRebootstrap {
                    conversation_id: conversation_id.clone(),
                    peer_user_id: peer_user_id.clone(),
                    peer_active_device_ids: peer_active_device_ids.clone(),
                    member_devices: reconcile.member_devices.clone(),
                },
                remaining_devices,
            );
        }

        // Same reasoning as the rebootstrap branch above: `reconcile.added_devices`
        // is already restricted to devices with a usable cached last-resort
        // KeyPackage reference (via `peer_active_device_ids`), but the actual
        // bytes are claimed from the pool first. An empty `added_devices` list
        // (e.g. a reconciliation that only revokes devices) still routes
        // through the claim batch machinery — it simply finalizes immediately
        // with no network round trip.
        let remaining_devices: VecDeque<(String, String)> = reconcile
            .added_devices
            .iter()
            .map(|device_id| (peer_user_id.clone(), device_id.clone()))
            .collect();
        self.start_key_package_claim_batch(
            KeyPackageClaimBatchKind::ReconcileMembershipAddDevices {
                conversation_id: conversation_id.clone(),
                peer_user_id: peer_user_id.clone(),
                peer_active_device_ids: peer_active_device_ids.clone(),
                revoked_devices: reconcile.revoked_devices.clone(),
            },
            remaining_devices,
        )
    }

    /// A reconcile that leaves the group as it is.
    fn reconcile_unchanged(&self, conversation_id: &str) -> CoreResult<CoreOutput> {
        let conversation_id_owned = conversation_id.to_string();
        let recovery_op = if self.state.recovery_contexts.contains_key(conversation_id) {
            PersistOp::SaveRecoveryContext {
                conversation_id: conversation_id_owned.clone(),
            }
        } else {
            PersistOp::DeleteRecoveryContext {
                conversation_id: conversation_id_owned.clone(),
            }
        };
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                conversations_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![
                    PersistOp::SaveConversation {
                        conversation_id: conversation_id_owned.clone(),
                    },
                    PersistOp::SaveMlsState {
                        conversation_id: conversation_id_owned,
                    },
                    recovery_op,
                ],
            )],
            view_model: Some(CoreViewModel {
                conversations: vec![self.conversation_summary(conversation_id)?],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn finalize_reconcile_membership_rebootstrap(
        &mut self,
        conversation_id: String,
        peer_user_id: String,
        peer_active_device_ids: Vec<String>,
        member_devices: Vec<ConversationMember>,
        resolved_key_packages: Vec<PeerDeviceKeyPackage>,
    ) -> CoreResult<CoreOutput> {
        let artifacts = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .create_conversation(&conversation_id, &resolved_key_packages)?;
        self.initialize_direct_pcs_after_create(&conversation_id)?;
        let summary = self
            .state
            .mls_adapter
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("mls adapter missing after rebuild"))?
            .export_group_summary(&conversation_id)?;
        self.state
            .mls_summaries
            .insert(conversation_id.clone(), summary);
        if let Some(conversation_state) = self.state.conversations.get_mut(&conversation_id) {
            conversation_state.conversation.state = ConversationState::Active;
            conversation_state.recovery_status = RecoveryStatus::NeedsRecovery;
            conversation_state.conversation.member_devices = member_devices;
            conversation_state.last_known_peer_active_devices =
                peer_active_device_ids.iter().cloned().collect();
        }

        // Everyone in the new group joins it from a Welcome, so the commit
        // that created it has no reader: a peer could only drop it as
        // superseded. A rebuild therefore sends the Welcome and the resends,
        // as a first contact sends only its Welcome.
        let mut welcomes = self.welcome_envelopes_for_artifacts(&conversation_id, &artifacts)?;
        let wrap_out = self
            .state
            .conversations
            .get_mut(&conversation_id)
            .and_then(|state| {
                let wrap_out = state.rebuild.wrap_out.map(|key| {
                    let base_epoch = state
                        .rebuild
                        .reentry
                        .as_ref()
                        .map_or(0, |reentry| reentry.base_epoch);
                    (key, base_epoch)
                });
                state.rebuild.bootstrapped();
                wrap_out
            });
        // After a lost race the Welcome rides under the losing commit's key,
        // which is what lets the winner tell it from a forgery, and carries
        // this device's one signature for the race.
        if let Some((key, base_epoch)) = wrap_out {
            for (envelope, welcome) in welcomes.iter_mut().zip(&artifacts.welcomes) {
                envelope.bytes = Some(self.wrap_rebuild_welcome(
                    &conversation_id,
                    &welcome.payload_b64,
                    &key,
                    base_epoch,
                )?);
            }
        }
        let welcome_ids: BTreeSet<String> = welcomes
            .iter()
            .map(|envelope| envelope.mid.clone())
            .collect();
        let generated = welcomes;
        self.enqueue_envelopes(peer_user_id, generated.clone());
        self.resend_unconfirmed_frames(&conversation_id)?;
        self.announce_lane_after_rebuild(&conversation_id);
        self.mark_recovery_needed(&conversation_id, RecoveryReason::MembershipChanged);
        self.merge_with_transport_flush(CoreOutput {
            state_update: CoreStateUpdate {
                conversations_changed: true,
                messages_changed: true,
                contacts_changed: true,
                system_statuses_changed: vec![SystemStatus::SyncInProgress],
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![
                    PersistOp::SaveConversation {
                        conversation_id: conversation_id.clone(),
                    },
                    PersistOp::SaveMlsState {
                        conversation_id: conversation_id.clone(),
                    },
                ],
            )],
            view_model: Some(CoreViewModel {
                conversations: vec![self.conversation_summary(&conversation_id)?],
                messages: generated
                    .iter()
                    .map(|envelope| MessageSummary {
                        conversation_id: conversation_id.clone(),
                        message_id: envelope.mid.clone(),
                        message_type: if welcome_ids.contains(&envelope.mid) {
                            MessageType::MlsWelcome
                        } else {
                            MessageType::MlsCommit
                        },
                    })
                    .collect(),
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn finalize_reconcile_membership_add_devices(
        &mut self,
        conversation_id: String,
        peer_user_id: String,
        peer_active_device_ids: Vec<String>,
        revoked_devices: Vec<String>,
        resolved_key_packages: Vec<PeerDeviceKeyPackage>,
    ) -> CoreResult<CoreOutput> {
        let mut generated = Vec::new();
        let output = CoreOutput::default();
        if !resolved_key_packages.is_empty() {
            let artifacts = self
                .state
                .mls_adapter
                .as_mut()
                .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
                .add_members(&conversation_id, &resolved_key_packages)?;
            generated.extend(self.commit_envelopes_for_artifacts(
                &conversation_id,
                &peer_active_device_ids,
                &artifacts,
            )?);
            generated.extend(self.welcome_envelopes_for_artifacts(&conversation_id, &artifacts)?);
        }
        if !revoked_devices.is_empty() {
            let artifacts = self
                .state
                .mls_adapter
                .as_mut()
                .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
                .remove_members(&conversation_id, &revoked_devices)?;
            generated.extend(self.commit_envelopes_for_remove(
                &conversation_id,
                &peer_active_device_ids,
                &artifacts,
            )?);
        }
        self.enqueue_envelopes(peer_user_id.clone(), generated.clone());
        if let Err(error) = self.enqueue_lane_rotation(&conversation_id) {
            log::warn!(
                "membership reconcile lane rotation failed conversation_id={}: {}",
                conversation_id,
                error.message()
            );
        }
        self.mark_recovery_needed(&conversation_id, RecoveryReason::MembershipChanged);
        self.merge_with_transport_flush(merge_outputs(
            output,
            CoreOutput {
                state_update: CoreStateUpdate {
                    conversations_changed: true,
                    messages_changed: true,
                    contacts_changed: true,
                    system_statuses_changed: vec![SystemStatus::SyncInProgress],
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(
                    &self.state,
                    vec![
                        PersistOp::SaveConversation {
                            conversation_id: conversation_id.clone(),
                        },
                        PersistOp::SaveMlsState {
                            conversation_id: conversation_id.clone(),
                        },
                    ],
                )],
                view_model: Some(CoreViewModel {
                    conversations: vec![self.conversation_summary(&conversation_id)?],
                    messages: generated
                        .iter()
                        .map(|envelope| MessageSummary {
                            conversation_id: conversation_id.clone(),
                            message_id: envelope.mid.clone(),
                            message_type: if crate::mls_adapter::MlsAdapter::payload_is_welcome(
                                envelope.payload_b64().unwrap_or_default(),
                            ) {
                                MessageType::MlsWelcome
                            } else {
                                MessageType::MlsCommit
                            },
                        })
                        .collect(),
                    ..CoreViewModel::default()
                }),
            },
        ))
    }

    pub(super) fn refresh_identity_state(&mut self, user_id: String) -> CoreResult<CoreOutput> {
        for conversation_id in self.affected_conversations_for_peer(&user_id) {
            if let Some(context) = self.state.recovery_contexts.get_mut(&conversation_id) {
                if context.phase == RecoveryPhase::WaitingForIdentityRefresh {
                    context.attempt_count = context.attempt_count.saturating_add(1);
                    context.last_error = None;
                }
            }
        }
        let bundle = self
            .state
            .contacts
            .get(&user_id)
            .ok_or_else(|| CoreError::invalid_input("contact does not exist"))?;
        let reference = bundle.bundle.identity_bundle_ref.clone().ok_or_else(|| {
            CoreError::invalid_state("contact identity bundle reference is missing")
        })?;
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                system_statuses_changed: vec![SystemStatus::IdentityRefreshNeeded],
                ..CoreStateUpdate::default()
            },
            effects: vec![CoreEffect::FetchIdentityBundle {
                fetch: FetchIdentityBundleRequest {
                    user_id,
                    reference: Some(reference),
                },
            }],
            view_model: None,
        })
    }

    pub(super) fn rebuild_conversation(
        &mut self,
        conversation_id: String,
    ) -> CoreResult<CoreOutput> {
        if self.conversation_is_compromised(&conversation_id) {
            return Ok(CoreOutput::default());
        }
        let (member_device_ids, last_message_type, peer_user_id) = {
            let conversation_state = self
                .state
                .conversations
                .get_mut(&conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            conversation_state.conversation.state = ConversationState::NeedsRebuild;
            conversation_state.recovery_status = RecoveryStatus::NeedsRebuild;
            (
                conversation_state
                    .conversation
                    .member_devices
                    .iter()
                    .map(|member| member.device_id.clone())
                    .collect::<Vec<_>>(),
                conversation_state.last_message_type,
                conversation_state.peer_user_id.clone(),
            )
        };
        if let Some(adapter) = self.state.mls_adapter.as_mut() {
            adapter.mark_needs_rebuild(&conversation_id);
            adapter.clear_conversation(&conversation_id);
        }
        self.ensure_recovery_context(&conversation_id, RecoveryReason::IdentityChanged);
        self.transition_recovery_phase(&conversation_id, RecoveryPhase::EscalatedToRebuild);
        if let Some(context) = self.state.recovery_contexts.get_mut(&conversation_id) {
            context
                .escalation_reason
                .get_or_insert(RecoveryEscalationReason::RecoveryPolicyExhausted);
        }
        self.state.mls_summaries.insert(
            conversation_id.clone(),
            MlsStateSummary {
                conversation_id: conversation_id.clone(),
                epoch: 0,
                member_device_ids,
                status: MlsStateStatus::NeedsRebuild,
                updated_at: 0,
            },
        );
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                conversations_changed: true,
                system_statuses_changed: vec![SystemStatus::ConversationNeedsRebuild],
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![
                    PersistOp::SaveConversation {
                        conversation_id: conversation_id.clone(),
                    },
                    PersistOp::SaveMlsState {
                        conversation_id: conversation_id.clone(),
                    },
                ],
            )],
            view_model: Some(CoreViewModel {
                conversations: vec![ConversationSummary {
                    conversation_id: conversation_id.clone(),
                    peer_user_id: peer_user_id.clone(),
                    state: "needs_rebuild".into(),
                    kind: Some(ConversationKind::Direct),
                    title: None,
                    display_name: self.contact_archive_display_name(&peer_user_id),
                    group_id: None,
                    member_count: None,
                    group_role: None,
                    group_cursor: None,
                    last_message_preview: None,
                    last_message_type,
                    message_count: None,
                    recovery: self.recovery_snapshot_for_conversation(&conversation_id),
                    forked_since_ms: None,
                    awaits_peer_reset: false,
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn start_foreground_sync(&mut self, reason: &str) -> CoreResult<CoreOutput> {
        let device_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .device_identity
            .device_id
            .clone();
        let output = merge_outputs(
            self.maintain_local_credentials(current_unix_millis(self.state.message_nonce))?,
            merge_outputs(
                self.migrate_legacy_removed_relationships()?,
                merge_outputs(
                    self.sync_inbox(device_id, Some(reason.to_string()))?,
                    self.retry_pending_welcome_pickups()?,
                ),
            ),
        );
        let output = merge_outputs(output, self.restore_degraded_output());
        let output = merge_outputs(
            output,
            self.initialize_locally_hosted_group_authorizations(),
        );
        self.merge_with_transport_flush(output)
    }

    pub(super) fn ensure_recovery_context(
        &mut self,
        conversation_id: &str,
        reason: RecoveryReason,
    ) -> &mut RecoveryContext {
        self.state
            .recovery_contexts
            .entry(conversation_id.to_string())
            .and_modify(|context| {
                context.reason = reason;
                if matches!(
                    context.phase,
                    RecoveryPhase::EscalatedToRebuild | RecoveryPhase::WaitingForExplicitReconcile
                ) {
                    return;
                }
                if matches!(reason, RecoveryReason::MissingCommit)
                    && matches!(context.phase, RecoveryPhase::WaitingForSync)
                {
                    context.phase = RecoveryPhase::WaitingForPendingReplay;
                }
            })
            .or_insert(RecoveryContext {
                conversation_id: conversation_id.to_string(),
                reason,
                phase: RecoveryPhase::WaitingForSync,
                attempt_count: 0,
                identity_refresh_retry_count: 0,
                last_error: None,
                escalation_reason: None,
                restore_failure_reason: None,
                restore_failure_detail: None,
                restore_recoverable: None,
                suggested_action: None,
            })
    }

    pub(super) fn mark_recovery_needed(&mut self, conversation_id: &str, reason: RecoveryReason) {
        let context = self.ensure_recovery_context(conversation_id, reason);
        if matches!(reason, RecoveryReason::MissingCommit)
            && matches!(context.phase, RecoveryPhase::WaitingForSync)
        {
            context.phase = RecoveryPhase::WaitingForPendingReplay;
        }
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.recovery_status = RecoveryStatus::NeedsRecovery;
        }
        if let Some(adapter) = self.state.mls_adapter.as_mut() {
            adapter.mark_recovery_needed(conversation_id);
        }
    }

    pub(super) fn transition_recovery_phase(
        &mut self,
        conversation_id: &str,
        next_phase: RecoveryPhase,
    ) {
        if let Some(context) = self.state.recovery_contexts.get_mut(conversation_id) {
            if context.phase != next_phase {
                context.phase = next_phase;
                context.attempt_count = context.attempt_count.saturating_add(1);
            }
        }
    }

    pub(super) fn clear_recovery_context_as_healthy(&mut self, conversation_id: &str) {
        // `Healthy` is the generic recovery/UI state.  It is deliberately
        // independent from the concrete PCS marker, which is set only by
        // `try_complete_direct_recover` after the old-domain gate succeeds.
        self.state.recovery_contexts.remove(conversation_id);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            if state.conversation.state != ConversationState::NeedsRebuild {
                state.recovery_status = RecoveryStatus::Healthy;
            }
        }
    }

    pub(super) fn escalate_conversation_to_rebuild(
        &mut self,
        conversation_id: &str,
        escalation_reason: RecoveryEscalationReason,
        message: impl Into<String>,
    ) -> CoreResult<CoreOutput> {
        if self.conversation_is_compromised(conversation_id) {
            return Ok(CoreOutput::default());
        }
        // A local MLS fault leaves nothing to authenticate a rebuild with, so
        // the peer's plain Welcome is what this side waits for.
        if escalation_reason == RecoveryEscalationReason::MlsMarkedUnrecoverable {
            if let Some(state) = self.state.conversations.get_mut(conversation_id) {
                state.rebuild.awaits_peer_welcome = true;
            }
        }
        let message = message.into();
        if let Some(context) = self.state.recovery_contexts.get_mut(conversation_id) {
            context.phase = RecoveryPhase::EscalatedToRebuild;
            context.escalation_reason = Some(escalation_reason);
            context.last_error = Some(message.clone());
        } else {
            self.state.recovery_contexts.insert(
                conversation_id.to_string(),
                RecoveryContext {
                    conversation_id: conversation_id.to_string(),
                    reason: RecoveryReason::IdentityChanged,
                    phase: RecoveryPhase::EscalatedToRebuild,
                    attempt_count: 0,
                    identity_refresh_retry_count: MAX_TRANSPORT_RETRIES,
                    last_error: Some(message.clone()),
                    escalation_reason: Some(escalation_reason),
                    restore_failure_reason: None,
                    restore_failure_detail: None,
                    restore_recoverable: None,
                    suggested_action: None,
                },
            );
        }
        self.rebuild_conversation(conversation_id.to_string())
    }

    pub(super) fn recovery_snapshot_for_conversation(
        &self,
        conversation_id: &str,
    ) -> Option<RecoveryDiagnostics> {
        let conversation = self.state.conversations.get(conversation_id)?;
        if conversation.recovery_status == RecoveryStatus::Healthy {
            return None;
        }
        let context = self.state.recovery_contexts.get(conversation_id);
        let local_device_id = self.local_device_id()?;
        let sync_state = self.state.sync_states.get(local_device_id);
        Some(RecoveryDiagnostics {
            conversation_id: conversation_id.to_string(),
            recovery_status: conversation.recovery_status,
            reason: context
                .map(|value| value.reason)
                .unwrap_or(RecoveryReason::MembershipChanged),
            phase: context
                .map(|value| value.phase)
                .unwrap_or(RecoveryPhase::EscalatedToRebuild),
            attempt_count: context.map(|value| value.attempt_count).unwrap_or(0),
            identity_refresh_retry_count: context
                .map(|value| value.identity_refresh_retry_count)
                .unwrap_or(0),
            last_fetched_seq: sync_state
                .map(|value| value.checkpoint.last_fetched_seq)
                .unwrap_or(0),
            last_acked_seq: sync_state
                .map(|value| value.checkpoint.last_acked_seq)
                .unwrap_or(0),
            mls_status: self
                .state
                .mls_summaries
                .get(conversation_id)
                .map(|value| value.status),
            escalation_reason: context.and_then(|value| value.escalation_reason),
            last_error: context.and_then(|value| value.last_error.clone()),
            recoverable: recovery_recoverable(
                conversation.conversation.state,
                context.and_then(|value| value.restore_recoverable),
            ),
            suggested_action: suggested_recovery_action(
                conversation.recovery_status,
                conversation.conversation.state,
                context.and_then(|value| value.suggested_action.clone()),
            ),
            restore_failure_reason: context.and_then(|value| value.restore_failure_reason.clone()),
            restore_failure_detail: context.and_then(|value| value.restore_failure_detail.clone()),
        })
    }

    pub(super) fn process_pending_recovery_batch(
        &mut self,
        device_id: &str,
        conversations: BTreeSet<String>,
        allow_pending_replay: bool,
    ) -> CoreResult<CoreOutput> {
        if conversations.is_empty() {
            return Ok(CoreOutput::default());
        }

        let has_quarantine = self
            .state
            .sync_states
            .get(device_id)
            .map(SyncEngine::has_quarantine)
            .unwrap_or(false);

        if has_quarantine && allow_pending_replay {
            return self.replay_pending_records_for_device(device_id.to_string());
        }

        let next_phase = if has_quarantine {
            RecoveryPhase::WaitingForPendingReplay
        } else {
            RecoveryPhase::WaitingForIdentityRefresh
        };
        for conversation_id in conversations {
            if self.state.conversations.contains_key(&conversation_id) {
                self.transition_recovery_phase(&conversation_id, next_phase);
            }
        }
        Ok(CoreOutput::default())
    }

    /// Whether a retained record is waiting on something that only a Welcome
    /// can supply.
    ///
    /// This is the *health* question, and it is deliberately narrower than
    /// "is anything retained". A record held merely because it arrived out of
    /// order is indistinguishable from a future-epoch forgery, so letting it
    /// pin the recovery context — and through it `recovery_status`, the UI
    /// banner and the send gate — would hand an adversary a lever on the
    /// conversation. Only a genuinely absent MLS group is a local deficit
    /// worth surfacing, and that is read from live state rather than from a
    /// stored label that could go stale.
    ///
    /// Progress is driven separately, by the retained copies being re-ingested;
    /// see `has_pending_records_for_conversation`.
    pub(super) fn awaits_welcome_for_conversation(
        &self,
        device_id: &str,
        conversation_id: &str,
    ) -> bool {
        let has_group = self
            .state
            .mls_adapter
            .as_ref()
            .is_some_and(|adapter| adapter.has_conversation(conversation_id));
        !has_group && self.has_pending_records_for_conversation(device_id, conversation_id)
    }

    pub(super) fn has_pending_records_for_conversation(
        &self,
        device_id: &str,
        conversation_id: &str,
    ) -> bool {
        self.state
            .sync_states
            .get(device_id)
            .map(|sync_state| {
                sync_state.quarantine.values().any(|record| {
                    self.conversation_id_for_lane(&record.envelope.lane)
                        .as_deref()
                        == Some(conversation_id)
                })
            })
            .unwrap_or(false)
    }

    pub(super) fn finish_mls_apply_pending(
        &mut self,
        device_id: &str,
        conversation_id: &str,
        pending_recovery_conversations: &mut BTreeSet<String>,
    ) {
        if self.has_pending_records_for_conversation(device_id, conversation_id) {
            // Keep driving re-ingest either way...
            pending_recovery_conversations.insert(conversation_id.to_string());
            // ...but only a missing Welcome keeps the conversation unhealthy.
            if self.awaits_welcome_for_conversation(device_id, conversation_id) {
                return;
            }
        }
        self.clear_recovery_context_as_healthy(conversation_id);
    }

    /// Reclaim quarantine slots holding commits the epoch has moved past.
    ///
    /// Commits only. An application message below the live epoch is *not*
    /// necessarily dead: `max_past_epochs(1)` keeps the previous epoch's
    /// secrets, so a frame at `live_epoch - 1` still decrypts. Sweeping by
    /// epoch alone would discard deliverable messages.
    ///
    /// No ack bookkeeping. Every record is acked in the batch that first sees
    /// it (see `RecordRetention`), so a quarantined seq is always at or below
    /// the ack cursor by the time this runs — this is pure reclamation of a
    /// bounded resource an adversary can otherwise keep full.
    pub(super) fn drop_superseded_commits(
        &mut self,
        device_id: &str,
        conversation_id: &str,
        live_epoch: u64,
    ) {
        let Some(sync_state) = self.state.sync_states.get(device_id) else {
            return;
        };
        let drop_seqs = sync_state
            .quarantine
            .iter()
            .filter_map(|(seq, record)| {
                if self
                    .conversation_id_for_lane(&record.envelope.lane)
                    .as_deref()
                    != Some(conversation_id)
                {
                    return None;
                }
                let payload = self.unwrap_inbound_bytes(
                    conversation_id,
                    record.envelope.payload_b64().unwrap_or_default(),
                )?;
                if MlsAdapter::classify_mls_payload(&payload) != Some(MessageType::MlsCommit) {
                    return None;
                }
                match MlsAdapter::protocol_message_epoch(&payload) {
                    Ok(epoch) if epoch < live_epoch => Some(*seq),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        if let Some(sync_state) = self.state.sync_states.get_mut(device_id) {
            for seq in drop_seqs {
                sync_state.quarantine.remove(&seq);
            }
        }
    }

    pub(super) fn recovery_reason_for_record(&self, conversation_id: &str) -> RecoveryReason {
        if self.state.mls_summaries.contains_key(conversation_id) {
            RecoveryReason::MissingCommit
        } else {
            RecoveryReason::MissingWelcome
        }
    }

    pub(super) fn handle_identity_refresh_failure(
        &mut self,
        user_id: &str,
        message: String,
    ) -> CoreResult<CoreOutput> {
        let affected_conversations = self.affected_conversations_for_peer(user_id);
        let mut should_retry = false;
        let mut retry_attempt = 1_u32;
        for conversation_id in &affected_conversations {
            if let Some(context) = self.state.recovery_contexts.get_mut(conversation_id) {
                if context.identity_refresh_retry_count < MAX_TRANSPORT_RETRIES {
                    context.identity_refresh_retry_count =
                        context.identity_refresh_retry_count.saturating_add(1);
                }
                retry_attempt = retry_attempt.max(u32::from(context.identity_refresh_retry_count));
                context.phase = RecoveryPhase::WaitingForIdentityRefresh;
                context.last_error = Some(message.clone());
                if context.identity_refresh_retry_count < MAX_TRANSPORT_RETRIES {
                    should_retry = true;
                }
            }
        }
        if should_retry {
            let timer_id = format!("refresh_identity:{user_id}");
            Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    contacts_changed: true,
                    system_statuses_changed: vec![SystemStatus::IdentityRefreshNeeded],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::ScheduleTimer {
                    timer: TimerEffect {
                        delay_ms: retry_delay_ms(&timer_id, retry_attempt),
                        timer_id,
                    },
                }],
                view_model: None,
            })
        } else {
            // Giving up on a fresh bundle is no reason to destroy a session:
            // the group works with the bundle already held, and failing a
            // fetch is the host's to do at will. Tearing the group down here
            // let a host put a conversation into the rebuild state, which is
            // exactly what a Welcome signed with a stolen device key needs.
            log::warn!(
                "identity refresh gave up for a peer; {} conversation(s) keep their sessions",
                affected_conversations.len()
            );
            Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    contacts_changed: true,
                    system_statuses_changed: vec![SystemStatus::IdentityRefreshNeeded],
                    ..CoreStateUpdate::default()
                },
                effects: Vec::new(),
                view_model: None,
            })
        }
    }
}
