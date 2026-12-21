use super::*;

/// See [`CoreEngine::peer_bundle_revision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerBundleRevision {
    Newer,
    Held,
}

impl CoreEngine {
    pub(super) fn import_deployment_bundle(
        &mut self,
        bundle: crate::model::DeploymentBundle,
    ) -> CoreResult<CoreOutput> {
        bundle.validate()?;
        let previous_inbox = self
            .state
            .deployment_bundle
            .as_ref()
            .map(|deployment| deployment.inbox_http_endpoint.clone());
        let inbox_moved = previous_inbox
            .as_ref()
            .is_some_and(|endpoint| endpoint != &bundle.inbox_http_endpoint);
        let left_behind = self.state.deployment_bundle.replace(bundle);
        // A new deployment is new content for a bundle already published, and
        // a peer accepts a bundle only at a higher revision: at the one it
        // holds it keeps what it has, so an unchanged revision would leave it
        // appending to the host this device just left.
        match self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| bundle.updated_at)
        {
            Some(previous) => {
                let updated_at = previous.saturating_add(1);
                if let Some(identity) = self.state.local_identity.as_mut() {
                    identity.device_status.updated_at = updated_at;
                }
                self.refresh_local_bundle_with_updated_at(updated_at)?;
            }
            None => self.refresh_local_bundle()?,
        }
        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: self.state.local_bundle.is_some(),
                checkpoints_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveDeployment, PersistOp::SaveLocalIdentity],
            )],
            view_model: None,
        };
        output
            .effects
            .extend(self.local_shared_state_publish_effects()?);
        if inbox_moved {
            // The new host numbers its records from 1, so its cursor starts
            // afresh; the old one goes on reading the host left behind, where
            // contacts write until they apply the lane notice (see
            // `previous_inbox`).
            if let (Ok(device_id), Some(left_behind)) =
                (self.local_device_id_required(), left_behind)
            {
                let ops = self.begin_previous_inbox_drain(left_behind, &device_id);
                output.effects.push(persist_effect(&self.state, ops));
            }
            // The new host's KeyPackage pool starts empty, and until it is
            // filled every claim there falls back to the last-resort package.
            if let Ok(pool_check) = self.key_package_pool_count_check_effect() {
                output.effects.push(pool_check);
            }
            output = merge_outputs(output, self.relocate_inbound_lanes()?);
            output = self.merge_with_transport_flush(output)?;
        }
        Ok(output)
    }

    pub(super) fn import_identity_bundle(
        &mut self,
        bundle: IdentityBundle,
    ) -> CoreResult<CoreOutput> {
        let relationship_status = self
            .state
            .contacts
            .get(&bundle.user_id)
            .map(|c| c.relationship_status.clone())
            .filter(|status| !Self::relationship_is_removed(status))
            .unwrap_or_default();
        self.import_identity_bundle_with_relationship_status(bundle, relationship_status)
    }

    pub(super) fn import_identity_bundle_with_relationship_status(
        &mut self,
        bundle: IdentityBundle,
        relationship_status: ContactRelationshipStatus,
    ) -> CoreResult<CoreOutput> {
        IdentityManager::verify_identity_bundle(&bundle)?;
        let bundle =
            match Self::peer_bundle_revision(self.state.contacts.get(&bundle.user_id), &bundle)? {
                PeerBundleRevision::Newer => bundle,
                // The contact is still imported; only the bundle stays as held.
                PeerBundleRevision::Held => self.state.contacts[&bundle.user_id].bundle.clone(),
            };
        let user_id = bundle.user_id.clone();
        let original_name = bundle.display_name.clone();
        let now = current_timestamp_hint(self.state.outbox.len());

        let existing = self.state.contacts.get(&user_id);
        let existing_display_name = existing.and_then(|c| c.display_name.clone());
        let existing_relationship_status = existing.map(|c| c.relationship_status.clone());
        let existing_verified_at = existing.and_then(|c| c.verified_at);
        let existing_verified_root_key = existing.and_then(|c| c.verified_root_key.clone());
        let existing_root_key = existing.map(|c| c.bundle.user_public_key.clone());
        let existing_key_changed_unverified =
            existing.map(|c| c.key_changed_unverified).unwrap_or(false);
        let relationship_status = if Self::relationship_is_removed(&relationship_status) {
            ContactRelationshipStatus::default()
        } else {
            relationship_status
        };
        let relationship_status =
            match (existing_relationship_status.as_ref(), &relationship_status) {
                (
                    Some(ContactRelationshipStatus::Available),
                    ContactRelationshipStatus::PendingOutbound,
                ) => ContactRelationshipStatus::Available,
                _ => relationship_status,
            };

        let mut persisted_contact = PersistedContact {
            user_id: user_id.clone(),
            bundle,
            display_name: existing_display_name,
            original_name,
            relationship_status,
            added_at: now,
            verified_at: existing_verified_at,
            verified_root_key: existing_verified_root_key,
            key_changed_unverified: existing_key_changed_unverified,
        };
        if let Some(previous_root_key) = existing_root_key.as_deref() {
            persisted_contact.note_root_key_before_update(previous_root_key);
        }
        persisted_contact.align_verification();

        self.state
            .contacts
            .insert(user_id.clone(), persisted_contact);
        let persist_ops = vec![PersistOp::SaveContact {
            user_id: user_id.clone(),
        }];
        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(&self.state, persist_ops)],
            view_model: None,
        };
        let _ = user_id;
        Ok(output)
    }

    pub(super) fn apply_identity_bundle_update(
        &mut self,
        bundle: IdentityBundle,
    ) -> CoreResult<CoreOutput> {
        IdentityManager::verify_identity_bundle(&bundle)?;
        if Self::peer_bundle_revision(self.state.contacts.get(&bundle.user_id), &bundle)?
            == PeerBundleRevision::Held
        {
            return self.replay_pending_and_flush(CoreOutput::default());
        }
        let user_id = bundle.user_id.clone();
        let affected_conversations = self.affected_conversations_for_peer(&user_id);

        // Preserve existing display_name, update original_name if bundle has display_name
        let existing = self.state.contacts.get(&user_id);
        let display_name = existing.and_then(|c| c.display_name.clone());
        let original_name = bundle
            .display_name
            .clone()
            .or(existing.and_then(|c| c.original_name.clone()));
        let added_at = existing
            .map(|c| c.added_at)
            .unwrap_or_else(|| current_timestamp_hint(self.state.outbox.len()));
        let relationship_status = existing
            .map(|c| c.relationship_status.clone())
            .unwrap_or_default();
        let verified_at = existing.and_then(|c| c.verified_at);
        let verified_root_key = existing.and_then(|c| c.verified_root_key.clone());
        let existing_root_key = existing.map(|c| c.bundle.user_public_key.clone());
        let existing_key_changed_unverified =
            existing.map(|c| c.key_changed_unverified).unwrap_or(false);

        let mut persisted_contact = PersistedContact {
            user_id: user_id.clone(),
            bundle,
            display_name,
            original_name,
            relationship_status,
            added_at,
            verified_at,
            verified_root_key,
            key_changed_unverified: existing_key_changed_unverified,
        };
        if let Some(previous_root_key) = existing_root_key.as_deref() {
            persisted_contact.note_root_key_before_update(previous_root_key);
        }
        persisted_contact.align_verification();

        self.state
            .contacts
            .insert(user_id.clone(), persisted_contact);

        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveContact {
                    user_id: user_id.clone(),
                }],
            )],
            view_model: None,
        };
        for conversation_id in affected_conversations {
            self.mark_recovery_needed(&conversation_id, RecoveryReason::IdentityChanged);
            self.transition_recovery_phase(
                &conversation_id,
                RecoveryPhase::WaitingForExplicitReconcile,
            );
            output = merge_outputs(
                output,
                self.reconcile_conversation_membership(conversation_id)?,
            );
        }
        self.replay_pending_and_flush(output)
    }

    fn replay_pending_and_flush(&mut self, mut output: CoreOutput) -> CoreResult<CoreOutput> {
        if let Some(device_id) = self
            .state
            .local_identity
            .as_ref()
            .map(|identity| identity.device_identity.device_id.clone())
        {
            output = merge_outputs(output, self.replay_pending_records_for_device(device_id)?);
        }
        self.merge_with_transport_flush(output)
    }

    /// Whether a peer bundle is a publication this device has not seen yet.
    ///
    /// Only a higher revision is. At the revision already held the holder
    /// keeps what it has: a host that served an earlier bundle, or anyone
    /// replaying one signed at the held revision, cannot change it. A lower
    /// revision is refused outright. A different root key is an identity
    /// change, which the revision of the old identity does not govern.
    fn peer_bundle_revision(
        existing: Option<&PersistedContact>,
        incoming: &IdentityBundle,
    ) -> CoreResult<PeerBundleRevision> {
        let Some(existing) = existing else {
            return Ok(PeerBundleRevision::Newer);
        };
        if existing.bundle.user_public_key != incoming.user_public_key {
            return Ok(PeerBundleRevision::Newer);
        }
        match incoming
            .publication_revision
            .cmp(&existing.bundle.publication_revision)
        {
            std::cmp::Ordering::Greater => Ok(PeerBundleRevision::Newer),
            std::cmp::Ordering::Equal => Ok(PeerBundleRevision::Held),
            std::cmp::Ordering::Less => Err(CoreError::new(
                "identity_bundle_rolled_back",
                "identity bundle publication_revision is older than the one already held",
            )),
        }
    }

    pub(super) fn create_or_load_identity(
        &mut self,
        mnemonic: Option<String>,
        device_name: Option<String>,
        display_name: Option<String>,
    ) -> CoreResult<CoreOutput> {
        let display_name_was_provided = display_name.is_some();
        let display_name = normalize_display_name(display_name)?;
        let effective_display_name = if display_name_was_provided {
            display_name
        } else {
            self.local_display_name()
        };

        let identity = if let Some(existing) = self.state.local_identity.clone() {
            if let Some(provided_mnemonic) = mnemonic.as_deref() {
                let recovered = IdentityManager::recover_user_root(provided_mnemonic)?;
                if recovered.user_identity.user_id != existing.user_identity.user_id {
                    return Err(CoreError::invalid_input(
                        "provided mnemonic does not match persisted local identity",
                    ));
                }
            }
            existing
        } else {
            IdentityManager::create_or_recover(mnemonic.as_deref(), device_name.as_deref())?
        };
        let (adapter, package) = crate::mls_adapter::MlsAdapter::bootstrap(&identity)?;
        let user_id = identity.user_identity.user_id.clone();
        let device_id = identity.device_identity.device_id.clone();
        self.state.local_identity = Some(identity);
        self.state.mls_adapter = Some(adapter);
        self.state.key_package_inventory.clear();
        self.install_published_key_package(
            package,
            crate::mls_adapter::PublishedKeyPackageState::Retired,
        );
        self.state.local_display_name = effective_display_name.clone();
        self.state
            .sync_states
            .insert(device_id.clone(), SyncEngine::new_device_state(&device_id));
        self.refresh_local_bundle()?;
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                identity_changed: true,
                checkpoints_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
            )],
            view_model: Some(CoreViewModel {
                identity: Some(LocalIdentitySummary {
                    user_id,
                    device_id: device_id.clone(),
                    display_name: effective_display_name,
                }),
                banners: vec![SystemBanner {
                    status: SystemStatus::IdentityRefreshNeeded,
                    message: format!("local identity ready for {device_id}"),
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn create_additional_device_identity(
        &mut self,
        mnemonic: Option<String>,
        device_name: Option<String>,
        display_name: Option<String>,
    ) -> CoreResult<CoreOutput> {
        self.ensure_identity_publication_idle()?;
        let display_name_was_provided = display_name.is_some();
        let display_name = normalize_display_name(display_name)?;
        let effective_display_name = if display_name_was_provided {
            display_name
        } else {
            self.local_display_name()
        };
        let mnemonic = mnemonic.ok_or_else(|| {
            CoreError::invalid_input("mnemonic is required to create an additional device")
        })?;
        let recovered = IdentityManager::recover_user_root(&mnemonic)?;
        if let Some(existing) = self.state.local_identity.as_ref() {
            if existing.user_identity.user_id != recovered.user_identity.user_id {
                return Err(CoreError::invalid_input(
                    "provided mnemonic does not match persisted local identity",
                ));
            }
        }
        let _ = device_name;
        let identity = IdentityManager::create_new_device_for_user(&recovered, None)?;
        let (adapter, package) = crate::mls_adapter::MlsAdapter::bootstrap(&identity)?;
        let user_id = identity.user_identity.user_id.clone();
        let device_id = identity.device_identity.device_id.clone();
        self.state.local_identity = Some(identity);
        self.state.mls_adapter = Some(adapter);
        self.state.key_package_inventory.clear();
        self.install_published_key_package(
            package,
            crate::mls_adapter::PublishedKeyPackageState::Retired,
        );
        self.state.local_display_name = effective_display_name.clone();
        self.state
            .sync_states
            .insert(device_id.clone(), SyncEngine::new_device_state(&device_id));
        self.refresh_local_bundle()?;
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                identity_changed: true,
                checkpoints_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
            )],
            view_model: Some(CoreViewModel {
                identity: Some(LocalIdentitySummary {
                    user_id,
                    device_id: device_id.clone(),
                    display_name: effective_display_name,
                }),
                banners: vec![SystemBanner {
                    status: SystemStatus::IdentityRefreshNeeded,
                    message: format!("additional local device ready for {device_id}"),
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn rotate_local_key_package(&mut self) -> CoreResult<CoreOutput> {
        if self.state.pending_identity_publication.is_some() {
            return Err(CoreError::new(
                "keypackage_refresh_pending",
                "an identity publication is already awaiting confirmation",
            ));
        }
        let now_ms = current_unix_millis(self.state.message_nonce);
        self.stage_local_key_package_rotation(now_ms, false)
    }

    pub(super) fn local_credential_maintenance_due(&self, now_ms: u64) -> bool {
        if let Some(pending) = self.state.pending_identity_publication.as_ref() {
            return now_ms >= pending.next_retry_at;
        }
        if self.state.deployment_bundle.is_none() || self.state.mls_adapter.is_none() {
            return false;
        }
        let Some(device_id) = self
            .state
            .local_identity
            .as_ref()
            .map(|identity| identity.device_identity.device_id.as_str())
        else {
            return false;
        };
        let key_package_due = self
            .state
            .published_key_package
            .as_ref()
            .map(|package| package.should_rotate_at(now_ms, device_id))
            .unwrap_or(true);
        key_package_due || self.local_inbox_capability_due(now_ms, device_id)
    }

    pub(super) fn maintain_local_credentials(&mut self, now_ms: u64) -> CoreResult<CoreOutput> {
        let swept = self.sweep_expired_key_packages(now_ms)?;
        let quiet = self.expire_quiet_direct_state();
        let mut output = self.maintain_local_credentials_after_sweep(now_ms)?;
        if !swept.is_empty() {
            output.effects.push(persist_effect(&self.state, swept));
        }
        if !quiet.is_empty() {
            output.effects.push(persist_effect(&self.state, quiet));
        }
        Ok(output)
    }

    /// Expire what each direct session keeps for a race or as fork evidence:
    /// pending commits with their keys and KeyPackage secrets, the frames
    /// kept for a resend, and witnesses. A send or a receipt does this too,
    /// but a session with no traffic, or one marked compromised, would
    /// otherwise keep them for as long as it stays that way, and a snapshot
    /// would find them.
    fn expire_quiet_direct_state(&mut self) -> Vec<PersistOp> {
        let now_ms = current_unix_millis(self.state.message_nonce);
        let conversation_ids: Vec<String> = self.state.conversations.keys().cloned().collect();
        let mut ops = Vec::new();
        for conversation_id in conversation_ids {
            let before = self.kept_for_races(&conversation_id);
            self.expire_direct_pending(&conversation_id);
            if let Some(state) = self.state.conversations.get_mut(&conversation_id) {
                state.fork.prune(now_ms);
            }
            if self.kept_for_races(&conversation_id) != before {
                ops.push(PersistOp::SaveConversation { conversation_id });
            }
        }
        ops
    }

    /// How much a session keeps for a race or as fork evidence, by count.
    fn kept_for_races(&self, conversation_id: &str) -> Option<[usize; 4]> {
        let state = self.state.conversations.get(conversation_id)?;
        Some([
            state.pcs.pending_commits.len(),
            state.pcs.unconfirmed.len(),
            state.fork.witnesses.len(),
            state.fork.rebuild_welcomes.len(),
        ])
    }

    /// Delete the private keys of every inventoried KeyPackage that has
    /// passed its lifetime and the clock-skew margin, and return what must be
    /// persisted for the deletion to reach disk.
    ///
    /// Expiry is the earliest safe moment. MLS refuses an expired package, so
    /// no Welcome can need its keys any more. Before that, a claimed package
    /// may still be waiting for its Welcome, and a retired last-resort one is
    /// still named in contacts' cached bundles; the runtime reports only how
    /// many pool entries remain, not which.
    pub(super) fn sweep_expired_key_packages(&mut self, now_ms: u64) -> CoreResult<Vec<PersistOp>> {
        let Some(adapter) = self.state.mls_adapter.as_ref() else {
            return Ok(Vec::new());
        };
        let advertised = self
            .state
            .published_key_package
            .as_ref()
            .map(|package| package.key_package_ref.clone());
        let expired: Vec<String> = self
            .state
            .key_package_inventory
            .iter()
            .filter(|item| {
                Some(&item.key_package_ref) != advertised.as_ref()
                    && now_ms
                        >= item
                            .expires_at
                            .saturating_add(crate::mls_adapter::KEY_PACKAGE_CLOCK_SKEW_MS)
            })
            .map(|item| item.key_package_ref.clone())
            .collect();
        if expired.is_empty() {
            return Ok(Vec::new());
        }
        for key_package_ref in &expired {
            let item = self
                .state
                .key_package_inventory
                .iter()
                .find(|item| &item.key_package_ref == key_package_ref)
                .ok_or_else(|| CoreError::invalid_state("inventoried key package vanished"))?;
            adapter.delete_key_package(&item.key_package_b64)?;
        }
        self.state
            .key_package_inventory
            .retain(|item| !expired.contains(&item.key_package_ref));
        Ok(self.provider_store_persist_ops())
    }

    /// What to persist after the provider store changed outside any one
    /// conversation. The deployment row carries the KeyPackage inventory and
    /// the one copy of the store. Only without a deployment do the rows carry
    /// the store, and then one of them is enough, because a restore takes the
    /// newest dump.
    pub(super) fn provider_store_persist_ops(&self) -> Vec<PersistOp> {
        if self.state.deployment_bundle.is_some() {
            return vec![PersistOp::SaveDeployment];
        }
        self.state
            .mls_summaries
            .keys()
            .next()
            .map(|conversation_id| PersistOp::SaveMlsState {
                conversation_id: conversation_id.clone(),
            })
            .into_iter()
            .collect()
    }

    fn maintain_local_credentials_after_sweep(&mut self, now_ms: u64) -> CoreResult<CoreOutput> {
        let timer = CoreEffect::ScheduleTimer {
            timer: TimerEffect {
                timer_id: "credential_maintenance".into(),
                delay_ms: 24 * 60 * 60 * 1000,
            },
        };
        if self.state.deployment_bundle.is_none() || self.state.mls_adapter.is_none() {
            return Ok(CoreOutput {
                effects: vec![timer],
                ..CoreOutput::default()
            });
        }
        if let Some(pending) = self.state.pending_identity_publication.clone() {
            let mut effects = vec![timer];
            if now_ms >= pending.next_retry_at {
                effects.insert(
                    0,
                    self.identity_bundle_publish_effect(
                        &pending.candidate_bundle,
                        pending.operation_id,
                        pending.expected_etag.as_deref(),
                    )?,
                );
            }
            return Ok(CoreOutput {
                effects,
                ..CoreOutput::default()
            });
        }
        let device_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .device_identity
            .device_id
            .clone();
        let key_package_due = self
            .state
            .published_key_package
            .as_ref()
            .map(|package| package.should_rotate_at(now_ms, &device_id))
            .unwrap_or(true);
        if key_package_due {
            return self.stage_local_key_package_rotation(now_ms, true);
        }
        if self.local_inbox_capability_due(now_ms, &device_id) {
            return self.stage_local_inbox_capability_renewal(now_ms, true);
        }
        {
            // Best-effort top-up check for the one-time KeyPackage pool,
            // right after the existing last-resort rotation check. This is
            // background maintenance: failures here (see
            // `handle_key_package_pool_count`/the ReplenishKeyPackagePool
            // arms in transport.rs) are never surfaced to the user.
            let pool_check = self.key_package_pool_count_check_effect()?;
            return Ok(CoreOutput {
                effects: vec![pool_check, timer],
                ..CoreOutput::default()
            });
        }
    }

    fn local_inbox_capability_due(&self, now_ms: u64, device_id: &str) -> bool {
        self.state
            .local_bundle
            .as_ref()
            .and_then(|bundle| {
                bundle
                    .devices
                    .iter()
                    .find(|device| device.device_id == device_id)
            })
            .and_then(|device| device.inbox_append_capability.as_ref())
            .is_none_or(|capability| {
                capability.expires_at
                    <= now_ms.saturating_add(
                        crate::capability::INBOX_APPEND_CAPABILITY_RENEWAL_WINDOW_MS,
                    )
            })
    }

    fn stage_local_key_package_rotation(
        &mut self,
        now_ms: u64,
        schedule_next_check: bool,
    ) -> CoreResult<CoreOutput> {
        let previous_bundle = self.state.local_bundle.clone();
        let package = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .rotate_key_package(now_ms)?;
        self.install_published_key_package(
            package,
            crate::mls_adapter::PublishedKeyPackageState::Retired,
        );
        let updated_at = self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| bundle.updated_at.saturating_add(1))
            .unwrap_or(now_ms.max(1));
        if let Some(identity) = self.state.local_identity.as_mut() {
            identity.device_status.updated_at = updated_at;
        }
        self.refresh_local_bundle_with_updated_at_at(updated_at, now_ms)?;
        let candidate_bundle =
            self.state.local_bundle.clone().ok_or_else(|| {
                CoreError::invalid_state("candidate identity bundle is unavailable")
            })?;
        let operation_id = format!(
            "credential_maintenance:{}",
            candidate_bundle.publication_revision
        );
        if candidate_bundle.identity_bundle_ref.is_some() {
            if let Some(previous_bundle) = previous_bundle {
                self.state.local_bundle = Some(previous_bundle.clone());
                self.state.pending_identity_publication =
                    Some(crate::persistence::PendingIdentityPublication {
                        operation_id: operation_id.clone(),
                        reason: "keypackage_rotation".into(),
                        previous_bundle,
                        candidate_bundle: candidate_bundle.clone(),
                        expected_etag: None,
                        stage: crate::persistence::PendingIdentityPublicationStage::AwaitingPublish,
                        attempt_count: 0,
                        next_retry_at: now_ms,
                    });
            }
        }
        let mut effects = vec![persist_effect(
            &self.state,
            vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
        )];
        if candidate_bundle.identity_bundle_ref.is_some() {
            effects.push(self.identity_bundle_publish_effect(
                &candidate_bundle,
                operation_id,
                None,
            )?);
        }
        if schedule_next_check {
            effects.push(CoreEffect::ScheduleTimer {
                timer: TimerEffect {
                    timer_id: "credential_maintenance".into(),
                    delay_ms: 24 * 60 * 60 * 1000,
                },
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                system_statuses_changed: vec![SystemStatus::SyncInProgress],
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: Some(CoreViewModel {
                banners: vec![SystemBanner {
                    status: SystemStatus::SyncInProgress,
                    message: "TapChat is refreshing your secure contact information. Existing conversations still work.".into(),
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    fn stage_local_inbox_capability_renewal(
        &mut self,
        now_ms: u64,
        schedule_next_check: bool,
    ) -> CoreResult<CoreOutput> {
        let previous_bundle = self
            .state
            .local_bundle
            .clone()
            .ok_or_else(|| CoreError::invalid_state("local identity bundle is unavailable"))?;
        let updated_at = previous_bundle.updated_at.saturating_add(1);
        if let Some(identity) = self.state.local_identity.as_mut() {
            identity.device_status.updated_at = updated_at;
        }
        self.refresh_local_bundle_with_updated_at_at(updated_at, now_ms)?;
        let candidate_bundle =
            self.state.local_bundle.clone().ok_or_else(|| {
                CoreError::invalid_state("candidate identity bundle is unavailable")
            })?;
        let operation_id = format!(
            "credential_maintenance:{}",
            candidate_bundle.publication_revision
        );
        if candidate_bundle.identity_bundle_ref.is_some() {
            self.state.local_bundle = Some(previous_bundle.clone());
            self.state.pending_identity_publication =
                Some(crate::persistence::PendingIdentityPublication {
                    operation_id: operation_id.clone(),
                    reason: "inbox_capability_renewal".into(),
                    previous_bundle,
                    candidate_bundle: candidate_bundle.clone(),
                    expected_etag: None,
                    stage: crate::persistence::PendingIdentityPublicationStage::AwaitingPublish,
                    attempt_count: 0,
                    next_retry_at: now_ms,
                });
        }
        let mut effects = vec![persist_effect(
            &self.state,
            vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
        )];
        if candidate_bundle.identity_bundle_ref.is_some() {
            effects.push(self.identity_bundle_publish_effect(
                &candidate_bundle,
                operation_id,
                None,
            )?);
        }
        if schedule_next_check {
            effects.push(CoreEffect::ScheduleTimer {
                timer: TimerEffect {
                    timer_id: "credential_maintenance".into(),
                    delay_ms: 24 * 60 * 60 * 1000,
                },
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                system_statuses_changed: vec![SystemStatus::SyncInProgress],
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: Some(CoreViewModel {
                banners: vec![SystemBanner {
                    status: SystemStatus::SyncInProgress,
                    message: "TapChat is refreshing your secure contact information. Existing conversations still work.".into(),
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    /// Rotates the last-resort KeyPackage after an inbound Welcome — but
    /// only when that Welcome actually consumed the currently-advertised
    /// last-resort KeyPackage. A Welcome built from a claimed one-time pool
    /// entry must not trigger this: the pool entry was already atomically
    /// removed server-side on claim, and the periodic maintenance timer
    /// (not this reactive path) is what notices a shrinking pool and tops
    /// it back up.
    pub(super) fn rotate_local_key_package_after_welcome(
        &mut self,
        welcome_payload_b64: &str,
    ) -> CoreResult<Vec<CoreEffect>> {
        let Some(published) = self.state.published_key_package.clone() else {
            return Ok(Vec::new());
        };
        let targets_last_resort = self
            .state
            .mls_adapter
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .welcome_targets_key_package(welcome_payload_b64, &published.key_package_b64)
            .unwrap_or(false);
        if !targets_last_resort {
            return Ok(Vec::new());
        }
        let now_ms = current_unix_millis(self.state.message_nonce);
        let pending = self.state.pending_identity_publication.clone();
        let confirmed_bundle = self.state.local_bundle.clone();
        if let Some(pending) = pending.as_ref() {
            // A delayed Welcome may arrive while another identity publication is
            // awaiting confirmation. Build on that candidate so the consumed
            // KeyPackage replacement cannot overwrite a pending share-id or
            // capability change, while keeping the confirmed bundle visible
            // locally until the server acknowledges the combined candidate.
            self.state.local_bundle = Some(pending.candidate_bundle.clone());
        }
        let package = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .rotate_key_package(now_ms)?;
        self.install_published_key_package(
            package,
            crate::mls_adapter::PublishedKeyPackageState::Consumed,
        );
        let updated_at = {
            let identity = self
                .state
                .local_identity
                .as_mut()
                .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?;
            let candidate_revision = pending
                .as_ref()
                .map(|publication| publication.candidate_bundle.publication_revision)
                .unwrap_or_default();
            identity.device_status.updated_at = identity
                .device_status
                .updated_at
                .max(candidate_revision)
                .saturating_add(1);
            identity.device_status.updated_at
        };
        self.refresh_local_bundle_with_updated_at_at(updated_at, now_ms)?;
        let candidate_bundle =
            self.state.local_bundle.clone().ok_or_else(|| {
                CoreError::invalid_state("candidate identity bundle is unavailable")
            })?;

        let (operation_id, expected_etag) = if let Some(mut pending) = pending {
            let operation_id = pending.operation_id.clone();
            let expected_etag = pending.expected_etag.clone();
            pending.candidate_bundle = candidate_bundle.clone();
            pending.stage = crate::persistence::PendingIdentityPublicationStage::AwaitingPublish;
            pending.next_retry_at = now_ms;
            self.state.pending_identity_publication = Some(pending);
            self.state.local_bundle = confirmed_bundle;
            (operation_id, expected_etag)
        } else if candidate_bundle.identity_bundle_ref.is_some() {
            let operation_id = format!(
                "credential_maintenance:{}",
                candidate_bundle.publication_revision
            );
            if let Some(previous_bundle) = confirmed_bundle {
                self.state.local_bundle = Some(previous_bundle.clone());
                self.state.pending_identity_publication =
                    Some(crate::persistence::PendingIdentityPublication {
                        operation_id: operation_id.clone(),
                        reason: "keypackage_rotation_after_welcome".into(),
                        previous_bundle,
                        candidate_bundle: candidate_bundle.clone(),
                        expected_etag: None,
                        stage: crate::persistence::PendingIdentityPublicationStage::AwaitingPublish,
                        attempt_count: 0,
                        next_retry_at: now_ms,
                    });
            }
            (operation_id, None)
        } else {
            (String::new(), None)
        };
        let mut effects = vec![persist_effect(
            &self.state,
            vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
        )];
        if candidate_bundle.identity_bundle_ref.is_some() {
            effects.push(self.identity_bundle_publish_effect(
                &candidate_bundle,
                operation_id,
                expected_etag.as_deref(),
            )?);
        }
        Ok(effects)
    }

    fn install_published_key_package(
        &mut self,
        mut package: crate::mls_adapter::PublishedKeyPackage,
        prior_state: crate::mls_adapter::PublishedKeyPackageState,
    ) {
        if let Some(current) = self.state.published_key_package.as_ref() {
            if let Some(existing) = self
                .state
                .key_package_inventory
                .iter_mut()
                .find(|item| item.key_package_ref == current.key_package_ref)
            {
                existing.state = prior_state;
            } else {
                let mut retained = current.clone();
                retained.state = prior_state;
                self.state.key_package_inventory.push(retained);
            }
        }
        package.state = crate::mls_adapter::PublishedKeyPackageState::Advertised;
        self.state
            .key_package_inventory
            .retain(|item| item.key_package_ref != package.key_package_ref);
        self.state.key_package_inventory.push(package.clone());
        self.state.published_key_package = Some(package);
    }

    pub(super) fn apply_local_device_status_update(
        &mut self,
        status: crate::model::DeviceStatusKind,
    ) -> CoreResult<CoreOutput> {
        let device_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .device_identity
            .device_id
            .clone();
        self.update_local_device_status(device_id, status)
    }

    pub(super) fn update_local_device_status(
        &mut self,
        target_device_id: String,
        status: crate::model::DeviceStatusKind,
    ) -> CoreResult<CoreOutput> {
        self.ensure_identity_publication_idle()?;
        let local_device_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .device_identity
            .device_id
            .clone();
        let updated_at = if target_device_id == local_device_id {
            let identity = self
                .state
                .local_identity
                .as_mut()
                .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?;
            identity.device_status.status = status;
            identity.device_status.updated_at = identity.device_status.updated_at.saturating_add(1);
            identity.device_status.updated_at
        } else {
            let local_bundle =
                self.state.local_bundle.as_mut().ok_or_else(|| {
                    CoreError::invalid_state("local identity bundle is unavailable")
                })?;
            let device = local_bundle
                .devices
                .iter_mut()
                .find(|device| device.device_id == target_device_id)
                .ok_or_else(|| {
                    CoreError::invalid_input(
                        "target device is not present in local identity bundle",
                    )
                })?;
            device.status = status;
            local_bundle.updated_at = local_bundle.updated_at.saturating_add(1);
            local_bundle.updated_at
        };
        self.refresh_local_bundle_with_updated_at(updated_at)?;
        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveLocalIdentity, PersistOp::SaveDeployment],
            )],
            view_model: None,
        };
        output
            .effects
            .extend(self.local_shared_state_publish_effects()?);
        Ok(output)
    }

    pub(super) fn create_conversation(
        &mut self,
        peer_user_id: String,
        conversation_kind: ConversationKind,
    ) -> CoreResult<CoreOutput> {
        if conversation_kind != ConversationKind::Direct {
            return Err(CoreError::unsupported(
                "phase 5 only supports direct conversations",
            ));
        }
        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .clone();
        let relationship_status = self
            .state
            .contacts
            .get(&peer_user_id)
            .map(|contact| contact.relationship_status.clone())
            .ok_or_else(|| CoreError::invalid_input("peer contact is missing"))?;
        if !Self::relationship_allows_session_setup(&relationship_status) {
            return Err(Self::relationship_closed_error(&peer_user_id));
        }
        let contact_bundle = self.direct_peer_contact_bundle(&peer_user_id)?.clone();
        let now_ms = current_unix_millis(self.state.message_nonce);
        let peer_device_ids: Vec<String> = contact_bundle
            .devices
            .iter()
            .filter(|device| {
                matches!(device.status, crate::model::DeviceStatusKind::Active)
                    && device
                        .keypackage_ref
                        .as_ref()
                        .is_some_and(|keypackage_ref| keypackage_ref.is_usable_at(now_ms))
            })
            .map(|d| d.device_id.clone())
            .collect();
        if peer_device_ids.is_empty()
            && self
                .active_direct_conversation_for_peer(&peer_user_id)
                .is_none()
        {
            if contact_bundle.devices.iter().any(|device| {
                matches!(device.status, crate::model::DeviceStatusKind::Active)
                    && device.keypackage_ref.as_ref().is_some_and(|keypackage| {
                        keypackage.created_at
                            > now_ms
                                .saturating_add(crate::mls_adapter::KEY_PACKAGE_CLOCK_TOLERANCE_MS)
                    })
            }) {
                return Err(CoreError::new(
                    "device_clock_invalid",
                    "contact key package was created too far in the future",
                ));
            }
            return Err(CoreError::new(
                "keypackage_expired",
                "peer identity bundle does not contain a usable key package",
            ));
        }
        if let Some((conversation_id, existing)) =
            self.active_direct_conversation_for_peer(&peer_user_id)
        {
            let existing_last_message_type = existing.last_message_type;
            let existing_state = existing.conversation.state;
            let missing_mls_state = !self.state.mls_summaries.contains_key(&conversation_id);
            if missing_mls_state {
                self.mark_recovery_needed(&conversation_id, RecoveryReason::MissingWelcome);
            }
            let recovery = self.recovery_snapshot_for_conversation(&conversation_id);
            let state = if missing_mls_state {
                "needs_recovery".into()
            } else {
                format!("{:?}", existing_state).to_lowercase()
            };
            let effects = if missing_mls_state {
                vec![persist_effect(
                    &self.state,
                    vec![
                        PersistOp::SaveConversation {
                            conversation_id: conversation_id.clone(),
                        },
                        PersistOp::SaveRecoveryContext {
                            conversation_id: conversation_id.clone(),
                        },
                    ],
                )]
            } else {
                Vec::new()
            };
            return Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    conversations_changed: missing_mls_state,
                    ..CoreStateUpdate::default()
                },
                effects,
                view_model: Some(CoreViewModel {
                    conversations: vec![ConversationSummary {
                        conversation_id,
                        peer_user_id: peer_user_id.clone(),
                        state,
                        kind: Some(ConversationKind::Direct),
                        title: None,
                        display_name: self.contact_archive_display_name(&peer_user_id),
                        group_id: None,
                        member_count: None,
                        group_role: None,
                        group_cursor: None,
                        last_message_preview: None,
                        last_message_type: existing_last_message_type,
                        message_count: None,
                        recovery,
                        forked_since_ms: None,
                        awaits_peer_reset: false,
                    }],
                    ..CoreViewModel::default()
                }),
            });
        }

        let conversation_id = self.new_direct_relationship_conversation_id(
            &local_identity.user_identity.user_id,
            &peer_user_id,
        );
        // The actual MLS `create_conversation` call (and everything that
        // depends on its artifacts: persistence, envelope generation, view
        // model) is deferred to `finalize_direct_conversation_creation`,
        // which runs once every target device's one-time KeyPackage has
        // been claimed from its owner's runtime (falling back to the
        // cached last-resort KeyPackage on `pool_empty`). Claims are
        // strictly sequential, one device in flight at a time.
        let remaining_devices: std::collections::VecDeque<(String, String)> = peer_device_ids
            .iter()
            .map(|device_id| (peer_user_id.clone(), device_id.clone()))
            .collect();
        self.start_key_package_claim_batch(
            KeyPackageClaimBatchKind::Direct {
                peer_user_id: peer_user_id.clone(),
                conversation_id,
                peer_device_ids,
            },
            remaining_devices,
        )
    }

    pub(super) fn finalize_direct_conversation_creation(
        &mut self,
        peer_user_id: String,
        conversation_id: String,
        peer_device_ids: Vec<String>,
        peer_keypackages: Vec<PeerDeviceKeyPackage>,
    ) -> CoreResult<CoreOutput> {
        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .clone();
        let local_conversation = ConversationManager::create_direct_conversation_with_id(
            conversation_id.clone(),
            &local_identity.user_identity.user_id,
            &local_identity.device_identity.device_id,
            &peer_user_id,
            &peer_device_ids,
        )?;
        let (c1, c2) = super::lanes::new_lane_pair();
        let artifacts = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .create_conversation_with_reply_lane(
                &conversation_id,
                &peer_keypackages,
                Some(&c2),
                self.state
                    .local_bundle
                    .as_ref()
                    .and_then(|bundle| bundle.identity_bundle_ref.as_deref()),
                Some(&crate::mls_adapter::CreatorRootProof::of(&local_identity)),
            )?;
        let summary = self
            .state
            .mls_adapter
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("mls adapter missing after create"))?
            .export_group_summary(&conversation_id)?;
        self.state
            .mls_summaries
            .insert(conversation_id.clone(), summary);
        self.state
            .conversations
            .insert(conversation_id.clone(), local_conversation);
        self.assign_initiator_lanes(&conversation_id, c1, c2.clone());
        self.initialize_direct_pcs_after_create(&conversation_id)?;
        if let Some(state) = self.state.conversations.get_mut(&conversation_id) {
            state.awaiting_peer = true;
        }
        let register_c2 = self.register_accepted_lane(c2)?;

        let mut generated = Vec::new();
        for welcome in &artifacts.welcomes {
            generated.push(self.build_envelope(
                &conversation_id,
                &welcome.recipient_device_id,
                MessageType::MlsWelcome,
                welcome.payload_b64.clone(),
            )?);
        }
        self.enqueue_envelopes(peer_user_id.clone(), generated.clone());
        if let Err(error) = self.flush_pending_direct_app(&conversation_id) {
            log::warn!(
                "pending direct app after conversation create failed conversation_id={}: {error}",
                redact_id("conv", &conversation_id)
            );
        }
        let persist_ops = vec![
            PersistOp::SaveConversation {
                conversation_id: conversation_id.clone(),
            },
            PersistOp::SaveMlsState {
                conversation_id: conversation_id.clone(),
            },
        ];
        self.merge_with_transport_flush(merge_outputs(
            register_c2,
            CoreOutput {
                state_update: CoreStateUpdate {
                    conversations_changed: true,
                    messages_changed: true,
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(&self.state, persist_ops)],
                view_model: Some(CoreViewModel {
                    conversations: vec![ConversationSummary {
                        conversation_id: conversation_id.clone(),
                        peer_user_id: peer_user_id.clone(),
                        state: "active".into(),
                        kind: Some(ConversationKind::Direct),
                        title: None,
                        display_name: self.contact_archive_display_name(&peer_user_id),
                        group_id: None,
                        member_count: None,
                        group_role: None,
                        group_cursor: None,
                        last_message_preview: None,
                        last_message_type: Some(MessageType::MlsWelcome),
                        message_count: None,
                        recovery: None,
                        forked_since_ms: None,
                        awaits_peer_reset: false,
                    }],
                    messages: generated
                        .iter()
                        .map(|envelope| MessageSummary {
                            conversation_id: conversation_id.clone(),
                            message_id: envelope.mid.clone(),
                            message_type: MessageType::MlsWelcome,
                        })
                        .collect(),
                    ..CoreViewModel::default()
                }),
            },
        ))
    }

    pub(super) fn send_text_message(
        &mut self,
        conversation_id: String,
        plaintext: String,
    ) -> CoreResult<CoreOutput> {
        self.ensure_conversation_ready_for_send(&conversation_id)?;
        if plaintext.trim().is_empty() {
            return Err(CoreError::invalid_input("plaintext must not be empty"));
        }
        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?;
        let sender_user_id = local_identity.user_identity.user_id.clone();
        let sender_device_id = local_identity.device_identity.device_id.clone();
        let peer_user_id = self.peer_user_for_conversation(&conversation_id)?;
        let recipient_device_ids = self.recipient_device_ids(&conversation_id)?;
        let app_message_nonce = self.next_message_nonce();
        let app_message_id =
            self.next_app_message_id(&conversation_id, &sender_device_id, app_message_nonce);
        let sent_at = current_unix_millis(app_message_nonce);
        let protected_message = ProtectedAppMessage::new_text(
            app_message_id.clone(),
            conversation_id.clone(),
            sender_user_id,
            sender_device_id,
            peer_user_id.clone(),
            recipient_device_ids.clone(),
            plaintext.clone(),
            sent_at,
        )?;
        let protected_bytes = protected_message.to_json_bytes()?;
        self.rotate_direct_pcs_before_encrypting(&conversation_id)?;
        let payload = self.encrypt_direct_application(&conversation_id, &protected_bytes)?;
        self.keep_unconfirmed_frame(&conversation_id, &protected_bytes, Vec::new());
        let envelopes = recipient_device_ids
            .iter()
            .map(|device_id| {
                self.build_envelope(
                    &conversation_id,
                    device_id,
                    MessageType::MlsApplication,
                    payload.payload_b64.clone(),
                )
            })
            .collect::<CoreResult<Vec<_>>>()?;
        // Cache plaintext for display until message is synced
        self.enqueue_envelopes_with_plaintext(
            peer_user_id.clone(),
            envelopes.clone(),
            plaintext.clone(),
            Some(app_message_id.clone()),
        );
        self.observe_direct_application(&conversation_id);
        self.maybe_rotate_direct_pcs(&conversation_id)?;
        self.merge_with_transport_flush(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: true,
                conversations_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                self.direct_send_persist_ops(&conversation_id),
            )],
            view_model: Some(CoreViewModel {
                // The protected application id is the only user-visible
                // identity. Envelope ids are per-recipient transport details.
                messages: vec![MessageSummary {
                    conversation_id,
                    message_id: app_message_id,
                    message_type: MessageType::MlsApplication,
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn refresh_local_bundle(&mut self) -> CoreResult<()> {
        let updated_at = self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| bundle.updated_at)
            .unwrap_or_else(|| {
                self.state
                    .local_identity
                    .as_ref()
                    .map(|identity| identity.device_status.updated_at)
                    .unwrap_or_default()
            });
        self.refresh_local_bundle_with_updated_at(updated_at)
    }

    pub(super) fn refresh_local_bundle_with_updated_at(
        &mut self,
        updated_at: u64,
    ) -> CoreResult<()> {
        self.refresh_local_bundle_with_updated_at_at(
            updated_at,
            current_unix_millis(self.state.message_nonce),
        )
    }

    fn refresh_local_bundle_with_updated_at_at(
        &mut self,
        updated_at: u64,
        now_ms: u64,
    ) -> CoreResult<()> {
        let Some(local_identity) = self.state.local_identity.as_ref() else {
            return Ok(());
        };
        let Some(deployment) = self.state.deployment_bundle.as_ref() else {
            self.state.local_bundle = None;
            return Ok(());
        };
        let package = self
            .state
            .published_key_package
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("published key package missing"))?;
        let mut signing_identity = local_identity.clone();
        signing_identity.device_status.updated_at = updated_at;
        let mut devices = self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| {
                bundle
                    .devices
                    .iter()
                    .filter(|device| device.device_id != local_identity.device_identity.device_id)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for device in &mut devices {
            if device
                .keypackage_ref
                .as_ref()
                .is_some_and(|keypackage| !keypackage.is_usable_at(now_ms))
            {
                device.keypackage_ref = None;
            }
            if device
                .inbox_append_capability
                .as_ref()
                .is_some_and(|capability| capability.expires_at <= now_ms)
            {
                device.inbox_append_capability = None;
            }
        }
        let bundle_share_id = self
            .state
            .local_bundle
            .as_ref()
            .and_then(|bundle| bundle.bundle_share_id.clone());
        devices.push(
            crate::capability::CapabilityManager::build_device_contact_profile_with_lifetime(
                &signing_identity,
                deployment,
                package.key_package_ref.clone(),
                package.lifecycle_version,
                package.not_before,
                package.created_at,
                package.expires_at,
                now_ms,
            )?,
        );
        devices.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        let bundle = IdentityManager::export_identity_bundle_with_devices(
            &signing_identity,
            deployment,
            devices,
            bundle_share_id,
            self.state.local_display_name.clone(),
        )?;
        self.state.local_bundle = Some(bundle);
        Ok(())
    }

    pub(super) fn rotate_contact_share_link(&mut self) -> CoreResult<CoreOutput> {
        if self.state.pending_identity_publication.is_some() {
            return Err(CoreError::new(
                "contact_share_rotation_unverified",
                "another identity publication is awaiting verification",
            ));
        }
        let previous_bundle = self
            .state
            .local_bundle
            .clone()
            .ok_or_else(|| CoreError::invalid_state("local identity bundle is unavailable"))?;
        let updated_at = self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| bundle.updated_at.saturating_add(1))
            .unwrap_or_else(|| {
                self.state
                    .local_identity
                    .as_ref()
                    .map(|identity| identity.device_status.updated_at.saturating_add(1))
                    .unwrap_or(1)
            });
        self.refresh_local_bundle_with_share_id(updated_at, None)?;
        let operation_id = format!("contact_share_rotation:{updated_at}");
        let candidate_bundle =
            self.state.local_bundle.clone().ok_or_else(|| {
                CoreError::invalid_state("candidate identity bundle is unavailable")
            })?;
        self.state.local_bundle = Some(previous_bundle.clone());
        self.state.pending_identity_publication =
            Some(crate::persistence::PendingIdentityPublication {
                operation_id: operation_id.clone(),
                reason: "share_link_rotation".into(),
                previous_bundle,
                candidate_bundle: candidate_bundle.clone(),
                expected_etag: None,
                stage: crate::persistence::PendingIdentityPublicationStage::AwaitingPublish,
                attempt_count: 0,
                next_retry_at: current_unix_millis(self.state.message_nonce),
            });
        let mut effects = vec![persist_effect(&self.state, vec![PersistOp::SaveDeployment])];
        effects.push(self.identity_bundle_publish_effect(&candidate_bundle, operation_id, None)?);
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn refresh_local_bundle_with_share_id(
        &mut self,
        updated_at: u64,
        bundle_share_id: Option<String>,
    ) -> CoreResult<()> {
        let Some(local_identity) = self.state.local_identity.as_ref() else {
            return Ok(());
        };
        let Some(deployment) = self.state.deployment_bundle.as_ref() else {
            self.state.local_bundle = None;
            return Ok(());
        };
        let package = self
            .state
            .published_key_package
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("published key package missing"))?;
        let mut signing_identity = local_identity.clone();
        signing_identity.device_status.updated_at = updated_at;
        let mut devices = self
            .state
            .local_bundle
            .as_ref()
            .map(|bundle| {
                bundle
                    .devices
                    .iter()
                    .filter(|device| device.device_id != local_identity.device_identity.device_id)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let now_ms = current_unix_millis(self.state.message_nonce);
        for device in &mut devices {
            if device
                .keypackage_ref
                .as_ref()
                .is_some_and(|keypackage| !keypackage.is_usable_at(now_ms))
            {
                device.keypackage_ref = None;
            }
            if device
                .inbox_append_capability
                .as_ref()
                .is_some_and(|capability| capability.expires_at <= now_ms)
            {
                device.inbox_append_capability = None;
            }
        }
        devices.push(
            crate::capability::CapabilityManager::build_device_contact_profile_with_lifetime(
                &signing_identity,
                deployment,
                package.key_package_ref.clone(),
                package.lifecycle_version,
                package.not_before,
                package.created_at,
                package.expires_at,
                now_ms,
            )?,
        );
        devices.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        let bundle = IdentityManager::export_identity_bundle_with_devices(
            &signing_identity,
            deployment,
            devices,
            bundle_share_id,
            self.state.local_display_name.clone(),
        )?;
        self.state.local_bundle = Some(bundle);
        Ok(())
    }

    pub(super) fn affected_conversations_for_peer(&self, peer_user_id: &str) -> Vec<String> {
        self.state
            .conversations
            .iter()
            .filter_map(|(conversation_id, state)| {
                if state.peer_user_id == peer_user_id
                    && matches!(
                        state.conversation.state,
                        ConversationState::Active | ConversationState::NeedsRebuild
                    )
                {
                    Some(conversation_id.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    pub(super) fn active_direct_conversation_for_peer(
        &self,
        peer_user_id: &str,
    ) -> Option<(String, &LocalConversationState)> {
        self.state
            .conversations
            .iter()
            .filter(|(_, state)| {
                if state.peer_user_id == peer_user_id
                    && state.conversation.kind == ConversationKind::Direct
                    && matches!(
                        state.conversation.state,
                        ConversationState::Active | ConversationState::NeedsRebuild
                    )
                {
                    true
                } else {
                    false
                }
            })
            .max_by_key(|(conversation_id, state)| {
                self.direct_conversation_selection_rank(conversation_id, state)
            })
            .map(|(conversation_id, state)| (conversation_id.clone(), state))
    }

    pub(super) fn direct_conversation_selection_rank(
        &self,
        conversation_id: &str,
        state: &LocalConversationState,
    ) -> (bool, bool, bool, u64, u64) {
        (
            state.conversation.state == ConversationState::Active,
            state.recovery_status == RecoveryStatus::Healthy,
            self.state.mls_summaries.contains_key(conversation_id),
            state.conversation.updated_at,
            Self::direct_relationship_nonce(conversation_id),
        )
    }

    pub(super) fn direct_relationship_nonce(conversation_id: &str) -> u64 {
        conversation_id
            .split_once(":rel:")
            .and_then(|(_, suffix)| suffix.split(':').next())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
    }

    pub(super) fn direct_conversations_for_peer(&self, peer_user_id: &str) -> Vec<String> {
        self.state
            .conversations
            .iter()
            .filter_map(|(conversation_id, state)| {
                if state.peer_user_id == peer_user_id
                    && state.conversation.kind == ConversationKind::Direct
                    && state.conversation.state != ConversationState::Archived
                {
                    Some(conversation_id.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    pub(super) fn new_direct_relationship_conversation_id(
        &mut self,
        _local_user_id: &str,
        _peer_user_id: &str,
    ) -> String {
        crate::model::random_opaque_id()
    }

    pub(super) fn migrate_legacy_removed_relationships(&mut self) -> CoreResult<CoreOutput> {
        let mut legacy_peer_user_ids = self
            .state
            .contacts
            .iter()
            .filter_map(|(user_id, contact)| {
                Self::relationship_is_removed(&contact.relationship_status)
                    .then_some(user_id.clone())
            })
            .collect::<BTreeSet<_>>();
        for conversation in self.state.conversations.values() {
            if conversation.conversation.kind == ConversationKind::Direct
                && conversation.conversation.state == ConversationState::Closed
            {
                legacy_peer_user_ids.insert(conversation.peer_user_id.clone());
            }
        }

        let conversation_ids = self
            .state
            .conversations
            .iter()
            .filter_map(|(conversation_id, state)| {
                let legacy_peer = legacy_peer_user_ids.contains(&state.peer_user_id);
                let legacy_closed = state.conversation.state == ConversationState::Closed;
                if state.conversation.kind == ConversationKind::Direct
                    && state.conversation.state != ConversationState::Archived
                    && (legacy_peer || legacy_closed)
                {
                    Some(conversation_id.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        if legacy_peer_user_ids.is_empty() && conversation_ids.is_empty() {
            return Ok(CoreOutput::default());
        }

        let local_device_id = self.local_identity_device_id()?;
        let mut persist_ops = Vec::new();
        let mut message_summaries = Vec::new();

        for conversation_id in &conversation_ids {
            let peer_user_id = self
                .state
                .conversations
                .get(conversation_id)
                .map(|conversation| conversation.peer_user_id.clone())
                .unwrap_or_default();
            let nonce = self.next_message_nonce();
            let system_message = StoredMessage {
                message_id: format!("{conversation_id}:system:legacy_archive"),
                app_message_id: None,
                mls_ciphertext_sha256: None,
                sender_user_id: None,
                sender_device_id: local_device_id.clone(),
                recipient_device_id: peer_user_id,
                message_type: MessageType::ControlContactRemoved,
                created_at: current_unix_millis(nonce),
                plaintext: Some("This legacy chat was archived.".into()),
                storage_refs: Vec::new(),
                delivery_state: None,
                message_request_id: None,
            };
            if let Some(summary) = self.archive_conversation_with_message(
                conversation_id,
                system_message,
                "legacy_migration",
            ) {
                message_summaries.push(summary);
            }
            persist_ops.extend(self.clear_direct_runtime_state(conversation_id)?);
            persist_ops.push(PersistOp::SaveConversation {
                conversation_id: conversation_id.clone(),
            });
        }

        for user_id in &legacy_peer_user_ids {
            if self.state.contacts.remove(user_id).is_some() {
                persist_ops.push(PersistOp::DeleteContact {
                    user_id: user_id.clone(),
                });
            }
        }

        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: !legacy_peer_user_ids.is_empty(),
                conversations_changed: !conversation_ids.is_empty(),
                messages_changed: !message_summaries.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(&self.state, persist_ops)],
            view_model: Some(CoreViewModel {
                contacts: self.contact_summaries(),
                messages: message_summaries,
                ..CoreViewModel::default()
            }),
        };
        if self.state.deployment_bundle.is_some() && !legacy_peer_user_ids.is_empty() {
            output = merge_outputs(
                output,
                self.revoke_contact_lanes_bulk(legacy_peer_user_ids.into_iter().collect())?,
            );
        }
        Ok(output)
    }

    pub(super) fn peer_active_device_ids(&self, peer_user_id: &str) -> CoreResult<Vec<String>> {
        let bundle = self.direct_peer_contact_bundle(peer_user_id)?;
        let now_ms = current_unix_millis(self.state.message_nonce);
        let devices: Vec<String> = bundle
            .devices
            .iter()
            .filter(|device| {
                matches!(device.status, crate::model::DeviceStatusKind::Active)
                    && device
                        .keypackage_ref
                        .as_ref()
                        .is_some_and(|keypackage_ref| keypackage_ref.is_usable_at(now_ms))
            })
            .map(|device| device.device_id.clone())
            .collect();
        if devices.is_empty() {
            return Err(CoreError::new(
                "keypackage_expired",
                "peer identity bundle does not contain a usable key package",
            ));
        }
        Ok(devices)
    }

    pub(super) fn peer_user_for_conversation(&self, conversation_id: &str) -> CoreResult<String> {
        self.state
            .conversations
            .get(conversation_id)
            .map(|state| state.peer_user_id.clone())
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))
    }

    pub(super) fn recipient_device_ids(&self, conversation_id: &str) -> CoreResult<Vec<String>> {
        let local_user_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .user_identity
            .user_id
            .clone();
        let mut device_ids = self
            .state
            .conversations
            .get(conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?
            .conversation
            .member_devices
            .iter()
            .filter(|member| member.user_id != local_user_id)
            .map(|member| member.device_id.clone())
            .collect::<Vec<_>>();
        device_ids.sort();
        device_ids.dedup();
        Ok(device_ids)
    }

    pub(super) fn direct_peer_contact_bundle(
        &self,
        peer_user_id: &str,
    ) -> CoreResult<&IdentityBundle> {
        let bundle = self
            .state
            .contacts
            .get(peer_user_id)
            .ok_or_else(|| CoreError::invalid_input("peer contact is missing"))?;
        if bundle.bundle.identity_bundle_ref.is_none() {
            return Err(CoreError::invalid_input(
                "peer identity bundle reference is missing",
            ));
        }
        if !bundle
            .bundle
            .devices
            .iter()
            .any(|device| matches!(device.status, crate::model::DeviceStatusKind::Active))
        {
            return Err(CoreError::invalid_input(
                "peer identity bundle does not contain any active devices",
            ));
        }
        Ok(&bundle.bundle)
    }

    pub(super) fn enqueue_envelopes(&mut self, peer_user_id: String, envelopes: Vec<Envelope>) {
        for envelope in envelopes {
            self.state.outbox.push(envelope.clone());
            self.state.pending_outbox.push(PendingOutboxItem {
                envelope,
                peer_user_id: peer_user_id.clone(),
                retries: 0,
                in_flight: false,
                app_message_id: None,
                plaintext_cache: None,
                identity_refresh_attempted: false,
                durable: false,
            });
        }
    }

    /// Enqueue envelopes with plaintext cache for sent messages

    pub(super) fn enqueue_envelopes_with_plaintext(
        &mut self,
        peer_user_id: String,
        envelopes: Vec<Envelope>,
        plaintext: String,
        app_message_id: Option<String>,
    ) {
        for envelope in envelopes {
            self.state.outbox.push(envelope.clone());
            self.state.pending_outbox.push(PendingOutboxItem {
                envelope,
                peer_user_id: peer_user_id.clone(),
                retries: 0,
                in_flight: false,
                app_message_id: app_message_id.clone(),
                plaintext_cache: Some(plaintext.clone()),
                identity_refresh_attempted: false,
                durable: false,
            });
        }
    }

    pub(super) fn conversation_has_direct_mls(&self, conversation_id: &str) -> bool {
        self.state
            .mls_adapter
            .as_ref()
            .is_some_and(|adapter| adapter.has_conversation(conversation_id))
    }

    /// Build one protected application frame per recipient device.
    ///
    /// `storage_refs` must be supplied here rather than assigned to the
    /// returned envelopes: the sender proof covers them, so anything attached
    /// after this function returns is unsigned.
    pub(super) fn build_protected_app_envelopes(
        &mut self,
        conversation_id: &str,
        kind: ProtectedPayloadKind,
        body: String,
        storage_refs: Vec<StorageRef>,
    ) -> CoreResult<(Vec<Envelope>, String)> {
        self.rotate_direct_pcs_before_encrypting(conversation_id)?;
        let peer_user_id = self.peer_user_for_conversation(conversation_id)?;
        let known_devices = self
            .direct_peer_contact_bundle(&peer_user_id)
            .map(|bundle| {
                bundle
                    .devices
                    .iter()
                    .map(|device| device.device_id.clone())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        let mut recipient_device_ids = self.recipient_device_ids(conversation_id)?;
        if !known_devices.is_empty() {
            recipient_device_ids.retain(|device_id| known_devices.contains(device_id));
        }
        if recipient_device_ids.is_empty() {
            return Err(CoreError::invalid_state(
                "conversation has no recipient devices",
            ));
        }
        let (sender_user_id, sender_device_id) = self
            .state
            .local_identity
            .as_ref()
            .map(|identity| {
                (
                    identity.user_identity.user_id.clone(),
                    identity.device_identity.device_id.clone(),
                )
            })
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?;
        let nonce = self.next_message_nonce();
        let sent_at = current_unix_millis(nonce);
        let app_message_id = self.next_app_message_id(conversation_id, &sender_device_id, nonce);
        let protected = ProtectedAppMessage::new_with_kind(
            app_message_id.clone(),
            conversation_id.to_string(),
            sender_user_id,
            sender_device_id,
            peer_user_id,
            recipient_device_ids.clone(),
            kind,
            body,
            sent_at,
        )?;
        let bytes = protected.to_json_bytes()?;
        let payload = self.encrypt_direct_application(conversation_id, &bytes)?;
        if resent_after_a_race(kind) {
            self.keep_unconfirmed_frame(conversation_id, &bytes, storage_refs.clone());
        }
        let mut envelopes = Vec::new();
        for device_id in &recipient_device_ids {
            envelopes.push(self.build_envelope_with_storage_refs(
                conversation_id,
                device_id,
                MessageType::MlsApplication,
                payload.payload_b64.clone(),
                storage_refs.clone(),
            )?);
        }
        Ok((envelopes, app_message_id))
    }

    pub(super) fn enqueue_protected_app(
        &mut self,
        conversation_id: &str,
        kind: ProtectedPayloadKind,
        body: String,
    ) -> CoreResult<String> {
        let peer_user_id = self.peer_user_for_conversation(conversation_id)?;
        let (envelopes, app_message_id) =
            self.build_protected_app_envelopes(conversation_id, kind, body, Vec::new())?;
        self.enqueue_envelopes_with_plaintext(
            peer_user_id,
            envelopes,
            String::new(),
            Some(app_message_id.clone()),
        );
        Ok(app_message_id)
    }

    /// Keep a protected payload just encrypted, in case a race takes the epoch
    /// it went out in; see [`crate::direct_pcs::UnconfirmedFrame`].
    fn keep_unconfirmed_frame(
        &mut self,
        conversation_id: &str,
        protected: &[u8],
        storage_refs: Vec<StorageRef>,
    ) {
        let sent_at_ms = current_unix_millis(self.state.message_nonce);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state
                .pcs
                .keep_unconfirmed(crate::direct_pcs::UnconfirmedFrame {
                    protected: String::from_utf8_lossy(protected).into_owned(),
                    storage_refs,
                    sent_at_ms,
                });
        }
    }

    /// Send again, in the session's current group, what was sent in a group
    /// that a race replaced. The loser calls this once its rebuild Welcome is
    /// queued, so the frames follow the Welcome in the peer's inbox; the
    /// winner once it has joined. The payloads go unchanged, so the peer drops
    /// any it already has by their application id.
    pub(super) fn resend_unconfirmed_frames(&mut self, conversation_id: &str) -> CoreResult<()> {
        let frames = match self.state.conversations.get_mut(conversation_id) {
            Some(state) => std::mem::take(&mut state.pcs.unconfirmed),
            None => return Ok(()),
        };
        if frames.is_empty() {
            return Ok(());
        }
        let peer_user_id = self.peer_user_for_conversation(conversation_id)?;
        let recipient_device_ids = self.recipient_device_ids(conversation_id)?;
        let mut envelopes = Vec::new();
        for frame in frames {
            let payload =
                self.encrypt_direct_application(conversation_id, frame.protected.as_bytes())?;
            for device_id in &recipient_device_ids {
                envelopes.push(self.build_envelope_with_storage_refs(
                    conversation_id,
                    device_id,
                    MessageType::MlsApplication,
                    payload.payload_b64.clone(),
                    frame.storage_refs.clone(),
                )?);
            }
        }
        self.enqueue_envelopes(peer_user_id, envelopes);
        Ok(())
    }

    /// The one place a 1:1 application plaintext reaches MLS: padded first,
    /// whatever its kind, so that its length shows only its block count (see
    /// [`crate::lane_wrap::pad_application_plaintext`]). What is kept for a
    /// resend stays unpadded and comes back through here.
    fn encrypt_direct_application(
        &mut self,
        conversation_id: &str,
        protected: &[u8],
    ) -> CoreResult<crate::mls_adapter::OutboundMlsMessage> {
        let padded = crate::lane_wrap::pad_application_plaintext(protected)?;
        self.state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .encrypt_application(conversation_id, &padded)
    }

    pub(super) fn enqueue_or_create_direct_app(
        &mut self,
        peer_user_id: &str,
        kind: ProtectedPayloadKind,
        body: String,
    ) -> CoreResult<CoreOutput> {
        if let Some((conversation_id, _)) = self.active_direct_conversation_for_peer(peer_user_id) {
            if self.conversation_has_direct_mls(&conversation_id) {
                self.enqueue_protected_app(&conversation_id, kind, body)?;
                return self.merge_with_transport_flush(CoreOutput {
                    state_update: CoreStateUpdate {
                        messages_changed: true,
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![persist_effect(
                        &self.state,
                        self.direct_send_persist_ops(&conversation_id),
                    )],
                    view_model: None,
                });
            }
        }
        let output =
            self.create_conversation(peer_user_id.to_string(), ConversationKind::Direct)?;
        if let Some(conversation_id) = self.pending_direct_conversation_id_for_peer(peer_user_id) {
            self.state
                .pending_direct_app
                .entry(conversation_id)
                .or_default()
                .push(PendingDirectApp { kind, body });
            return Ok(output);
        }
        if let Some((conversation_id, _)) = self.active_direct_conversation_for_peer(peer_user_id) {
            if self.conversation_has_direct_mls(&conversation_id) {
                self.enqueue_protected_app(&conversation_id, kind, body)?;
                return self.merge_with_transport_flush(output);
            }
        }
        Ok(output)
    }

    fn pending_direct_conversation_id_for_peer(&self, peer_user_id: &str) -> Option<String> {
        self.state
            .pending_key_package_claim_batches
            .values()
            .find_map(|batch| match &batch.kind {
                KeyPackageClaimBatchKind::Direct {
                    peer_user_id: pending_peer,
                    conversation_id,
                    ..
                } if pending_peer == peer_user_id => Some(conversation_id.clone()),
                _ => None,
            })
    }

    pub(super) fn flush_pending_direct_app(&mut self, conversation_id: &str) -> CoreResult<()> {
        let pending = self
            .state
            .pending_direct_app
            .remove(conversation_id)
            .unwrap_or_default();
        for item in pending {
            self.enqueue_protected_app(conversation_id, item.kind, item.body)?;
        }
        Ok(())
    }

    pub(super) fn contact_user_id_for_device(&self, device_id: &str) -> Option<String> {
        self.state.contacts.iter().find_map(|(user_id, contact)| {
            contact
                .bundle
                .devices
                .iter()
                .any(|device| device.device_id == device_id)
                .then(|| user_id.clone())
        })
    }

    pub(super) fn evaluate_direct_application_plaintext(
        &self,
        record: &InboxRecord,
        local_user_id: &str,
        local_device_id: &str,
        application: DecryptedApplicationMessage,
    ) -> ApplicationPlaintextDecision {
        let Some(mls_sender) = Self::parse_mls_sender_identity(&application.sender_identity) else {
            return ApplicationPlaintextDecision::RejectedProtocol {
                reason: "MLS sender identity is malformed".into(),
            };
        };
        let Some(conversation_id) = self.conversation_id_for_lane(&record.envelope.lane) else {
            return ApplicationPlaintextDecision::RejectedProtocol {
                reason: "envelope lane does not match a local conversation".into(),
            };
        };
        let Some(peer_user_id) = self
            .state
            .conversations
            .get(&conversation_id)
            .map(|conversation| conversation.peer_user_id.clone())
        else {
            return ApplicationPlaintextDecision::RejectedProtocol {
                reason: "envelope lane does not match a local conversation".into(),
            };
        };
        if mls_sender.user_id != peer_user_id {
            return ApplicationPlaintextDecision::RejectedProtocol {
                reason: "MLS sender identity does not match conversation peer".into(),
            };
        }

        // Padded on the send side to a length that shows only its block count
        // (`encrypt_direct_application`); anything else did not come from it.
        let Some(protected_bytes) =
            crate::lane_wrap::strip_application_padding(&application.plaintext)
        else {
            return ApplicationPlaintextDecision::RejectedProtocol {
                reason: "application plaintext is not padded".into(),
            };
        };
        match ProtectedAppMessage::from_json_slice(protected_bytes) {
            Ok(protected) => {
                if protected.sender_user_id != mls_sender.user_id
                    || protected.sender_device_id != mls_sender.device_id
                    || protected.sender_user_id != peer_user_id
                {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "protected sender does not match MLS sender".into(),
                    };
                }
                if protected.conversation_id != conversation_id {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "protected conversation_id does not match local conversation"
                            .into(),
                    };
                }
                if protected.recipient_user_id != local_user_id {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "protected recipient_user_id does not match local user".into(),
                    };
                }
                if record.envelope.recipient_device_id != local_device_id {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "envelope recipient_device_id does not match local device".into(),
                    };
                }
                if !protected
                    .audience_device_ids
                    .iter()
                    .any(|device_id| device_id == local_device_id)
                {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "local device is not in protected audience".into(),
                    };
                }
                let app_prefix = format!("app:{}:", protected.conversation_id);
                let app_suffix = format!(":{}", protected.sender_device_id);
                if !protected.app_message_id.starts_with(&app_prefix)
                    || !protected.app_message_id.ends_with(&app_suffix)
                {
                    return ApplicationPlaintextDecision::RejectedProtocol {
                        reason: "protected app_message_id does not bind conversation and sender"
                            .into(),
                    };
                }
                if self.conversation_has_app_message(&conversation_id, &protected.app_message_id) {
                    return ApplicationPlaintextDecision::DuplicateAppMessage {
                        app_message_id: protected.app_message_id,
                    };
                }
                match protected.payload_kind {
                    ProtectedPayloadKind::LaneRotation => {
                        let body: crate::model::LaneRotationBody =
                            match serde_json::from_str(&protected.body) {
                                Ok(body) => body,
                                Err(_) => {
                                    return ApplicationPlaintextDecision::RejectedProtocol {
                                        reason: "lane rotation body is malformed".into(),
                                    };
                                }
                            };
                        if !crate::model::is_opaque_id(&body.inbound_lane) {
                            return ApplicationPlaintextDecision::RejectedProtocol {
                                reason: "lane rotation inbound_lane is not an opaque id".into(),
                            };
                        }
                        if body.bundle.user_id != peer_user_id {
                            return ApplicationPlaintextDecision::RejectedProtocol {
                                reason:
                                    "lane rotation bundle user_id does not match conversation peer"
                                        .into(),
                            };
                        }
                        if IdentityManager::verify_identity_bundle(&body.bundle).is_err() {
                            return ApplicationPlaintextDecision::RejectedProtocol {
                                reason: "lane rotation bundle failed verification".into(),
                            };
                        }
                        // Every rotation announces the same bundle again, so
                        // the held revision is the ordinary case here, not an
                        // error; only a lower one is.
                        if Self::peer_bundle_revision(
                            self.state.contacts.get(&body.bundle.user_id),
                            &body.bundle,
                        )
                        .is_err()
                        {
                            return ApplicationPlaintextDecision::RejectedProtocol {
                                reason: "lane rotation bundle publication_revision rolled back"
                                    .into(),
                            };
                        }
                        ApplicationPlaintextDecision::LaneRotation {
                            bundle: body.bundle,
                            inbound_lane: body.inbound_lane,
                            app_message_id: protected.app_message_id,
                        }
                    }
                    // An attachment rides the session as its manifest: the same
                    // string the sender cached, so both sides resolve the blob
                    // descriptors from one authenticated copy.
                    ProtectedPayloadKind::Text | ProtectedPayloadKind::Attachment => {
                        ApplicationPlaintextDecision::Accepted {
                            plaintext: protected.body,
                            app_message_id: Some(protected.app_message_id),
                        }
                    }
                    ProtectedPayloadKind::ContactAccepted => {
                        ApplicationPlaintextDecision::ContactAccepted {
                            app_message_id: protected.app_message_id,
                        }
                    }
                    ProtectedPayloadKind::ContactRemoved => {
                        ApplicationPlaintextDecision::ContactRemoved {
                            app_message_id: protected.app_message_id,
                        }
                    }
                    ProtectedPayloadKind::GroupWelcomePickup => {
                        let body: GroupWelcomePickupBody =
                            match serde_json::from_str(&protected.body) {
                                Ok(body) => body,
                                Err(_) => {
                                    return ApplicationPlaintextDecision::RejectedProtocol {
                                        reason: "group welcome pickup body is malformed".into(),
                                    };
                                }
                            };
                        if body.welcome_pickup_descriptor.validate().is_err() {
                            return ApplicationPlaintextDecision::RejectedProtocol {
                                reason: "group welcome pickup descriptor is invalid".into(),
                            };
                        }
                        ApplicationPlaintextDecision::GroupWelcomePickup {
                            group_id: body.group_id,
                            title: body.title,
                            descriptor: body.welcome_pickup_descriptor,
                            app_message_id: protected.app_message_id,
                        }
                    }
                }
            }
            Err(error) => ApplicationPlaintextDecision::RejectedProtocol {
                reason: format!(
                    "application plaintext is not a protected app message: {}",
                    error.message()
                ),
            },
        }
    }

    pub(super) fn parse_mls_sender_identity(value: &str) -> Option<ParsedMlsSenderIdentity> {
        let parts = value.split('|').collect::<Vec<_>>();
        if parts.len() != 2 || parts[0].trim().is_empty() || parts[1].trim().is_empty() {
            return None;
        }
        Some(ParsedMlsSenderIdentity {
            user_id: parts[0].to_string(),
            device_id: parts[1].to_string(),
        })
    }

    pub(super) fn conversation_has_app_message(
        &self,
        conversation_id: &str,
        app_message_id: &str,
    ) -> bool {
        self.state
            .conversations
            .get(conversation_id)
            .is_some_and(|state| {
                state
                    .messages
                    .iter()
                    .any(|message| message.app_message_id.as_deref() == Some(app_message_id))
            })
    }

    pub(super) fn store_accepted_application_message(
        &mut self,
        record: &InboxRecord,
        plaintext: String,
        app_message_id: Option<String>,
        mls_ciphertext_sha256: String,
    ) -> CoreResult<bool> {
        if plaintext.is_empty() {
            return Ok(false);
        }
        let conversation_id = self
            .conversation_id_for_lane(&record.envelope.lane)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let peer_user_id = self
            .state
            .conversations
            .get(&conversation_id)
            .map(|conversation| conversation.peer_user_id.clone())
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let created_at = current_unix_millis(record.seq);
        let storage_refs = record
            .envelope
            .storage_ref
            .as_ref()
            .map(|reference| {
                vec![StorageRef {
                    kind: "overflow".into(),
                    object_ref: reference.object_ref.clone(),
                    size_bytes: reference.size,
                    mime_type: "application/octet-stream".into(),
                    file_name: None,
                    expires_at: None,
                }]
            })
            .unwrap_or_default();
        let state = self
            .state
            .conversations
            .get_mut(&conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let duplicate = state.messages.iter().any(|message| {
            message.message_id == record.message_id
                || app_message_id
                    .as_deref()
                    .is_some_and(|app_id| message.app_message_id.as_deref() == Some(app_id))
        });
        if duplicate {
            return Ok(false);
        }
        state.messages.push(StoredMessage {
            message_id: record.message_id.clone(),
            app_message_id,
            mls_ciphertext_sha256: Some(mls_ciphertext_sha256),
            sender_user_id: Some(peer_user_id),
            sender_device_id: String::new(),
            recipient_device_id: record.envelope.recipient_device_id.clone(),
            message_type: MessageType::MlsApplication,
            created_at,
            plaintext: Some(plaintext),
            storage_refs,
            delivery_state: None,
            message_request_id: None,
        });
        state.last_message_type = Some(MessageType::MlsApplication);
        state.conversation.updated_at = created_at;
        Ok(true)
    }

    pub(super) fn remember_app_message_id(
        &mut self,
        record: &InboxRecord,
        app_message_id: String,
        mls_ciphertext_sha256: String,
    ) -> CoreResult<bool> {
        let conversation_id = self
            .conversation_id_for_lane(&record.envelope.lane)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let peer_user_id = self
            .state
            .conversations
            .get(&conversation_id)
            .map(|conversation| conversation.peer_user_id.clone())
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let state = self
            .state
            .conversations
            .get_mut(&conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        let duplicate = state.messages.iter().any(|message| {
            message.message_id == record.message_id
                || message.app_message_id.as_deref() == Some(app_message_id.as_str())
        });
        if duplicate {
            return Ok(false);
        }
        state.messages.push(StoredMessage {
            message_id: record.message_id.clone(),
            app_message_id: Some(app_message_id),
            mls_ciphertext_sha256: Some(mls_ciphertext_sha256),
            sender_user_id: Some(peer_user_id),
            sender_device_id: String::new(),
            recipient_device_id: record.envelope.recipient_device_id.clone(),
            message_type: MessageType::MlsApplication,
            created_at: current_unix_millis(record.seq),
            plaintext: None,
            storage_refs: Vec::new(),
            delivery_state: None,
            message_request_id: None,
        });
        Ok(true)
    }

    pub(super) fn ensure_conversation_ready_for_send(
        &mut self,
        conversation_id: &str,
    ) -> CoreResult<()> {
        if conversation_id.trim().is_empty() {
            return Err(CoreError::invalid_input(
                "conversation_id must not be empty",
            ));
        }
        // Get conversation state info first (immutable borrow)
        let (conv_state, recovery_status, peer_user_id) = {
            let conversation = self
                .state
                .conversations
                .get(conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            (
                conversation.conversation.state,
                conversation.recovery_status,
                conversation.peer_user_id.clone(),
            )
        };

        if conv_state == ConversationState::Compromised {
            return Err(CoreError::new(
                "conversation_compromised",
                "the counterparty's device key signed two conflicting commits",
            ));
        }
        if conv_state == ConversationState::NeedsRebuild {
            return Err(CoreError::invalid_state(
                "conversation needs rebuild before sending new messages",
            ));
        }
        if matches!(
            conv_state,
            ConversationState::Closed | ConversationState::Archived
        ) {
            return Err(Self::relationship_closed_error(&peer_user_id));
        }
        if !self.state.mls_summaries.contains_key(conversation_id)
            || !self
                .state
                .mls_adapter
                .as_ref()
                .is_some_and(|adapter| adapter.has_conversation(conversation_id))
        {
            return Err(CoreError::temporary_failure(
                "conversation setup is still syncing",
            ));
        }

        // Check if conversation is still recovering
        if recovery_status == RecoveryStatus::NeedsRecovery {
            // The authoritative signal is the active recovery context: if a
            // context still exists, recovery has not converged and we must
            // fail-closed so the sender does not overclaim delivery.
            //
            // `mls_summaries` staying `Active` is *not* sufficient evidence
            // that recovery completed -- e.g. after a peer device change the
            // MLS group may still be cryptographically valid for the old
            // roster while a new commit is being prepared. Trusting the MLS
            // status alone here caused the sender to accept new messages
            // during recovery and regress the "fail-closed during recovery"
            // guarantee.
            if self.state.recovery_contexts.contains_key(conversation_id) {
                return Err(CoreError::temporary_failure(
                    "conversation membership is still recovering",
                ));
            }
            // No active recovery context left: recovery completed in a prior
            // step but the conversation's recovery_status field was never
            // cleared. Treat the conversation as healthy going forward.
            if let Some(state) = self.state.conversations.get_mut(conversation_id) {
                state.recovery_status = RecoveryStatus::Healthy;
            }
        }
        let contact_status = self
            .state
            .contacts
            .get(&peer_user_id)
            .map(|contact| contact.relationship_status.clone())
            .ok_or_else(|| CoreError::invalid_input("peer contact is missing"))?;
        if !Self::relationship_allows_user_message(&contact_status) {
            return Err(Self::relationship_closed_error(&peer_user_id));
        }
        self.direct_peer_contact_bundle(&peer_user_id)?;
        Ok(())
    }

    pub(super) fn conversation_summary(
        &self,
        conversation_id: &str,
    ) -> CoreResult<ConversationSummary> {
        let conversation = self
            .state
            .conversations
            .get(conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        if conversation.conversation.kind == ConversationKind::Group {
            let group_state = self
                .state
                .group_states
                .values()
                .find(|state| state.conversation_id == conversation_id);
            return Ok(ConversationSummary {
                conversation_id: conversation_id.to_string(),
                peer_user_id: conversation.peer_user_id.clone(),
                state: match conversation.recovery_status {
                    RecoveryStatus::Healthy => "active".into(),
                    RecoveryStatus::NeedsRecovery => "needs_recovery".into(),
                    RecoveryStatus::NeedsRebuild => "needs_rebuild".into(),
                },
                kind: Some(ConversationKind::Group),
                title: group_state.map(|state| state.manifest.title.clone()),
                display_name: None,
                group_id: group_state.map(|state| state.group_id.clone()),
                member_count: group_state.map(|state| {
                    state
                        .manifest
                        .members
                        .iter()
                        .filter(|member| member.status == GroupMemberStatus::Active)
                        .count()
                }),
                group_role: group_state.and_then(|state| state.local_role),
                group_cursor: group_state
                    .and_then(|state| self.state.group_cursors.get(&state.group_id).cloned()),
                last_message_preview: None,
                last_message_type: conversation.last_message_type,
                message_count: Some(conversation.messages.len()),
                recovery: self.recovery_snapshot_for_conversation(conversation_id),
                forked_since_ms: None,
                awaits_peer_reset: false,
            });
        }
        Ok(ConversationSummary {
            conversation_id: conversation_id.to_string(),
            peer_user_id: conversation.peer_user_id.clone(),
            state: match conversation.conversation.state {
                ConversationState::Active => match conversation.recovery_status {
                    RecoveryStatus::Healthy => "active".into(),
                    RecoveryStatus::NeedsRecovery => "needs_recovery".into(),
                    RecoveryStatus::NeedsRebuild => "needs_rebuild".into(),
                },
                ConversationState::NeedsRebuild => "needs_rebuild".into(),
                ConversationState::Closed => "closed".into(),
                ConversationState::Archived => "archived".into(),
                ConversationState::Dissolved => "dissolved".into(),
                ConversationState::Compromised => "compromised".into(),
            },
            kind: Some(ConversationKind::Direct),
            title: None,
            display_name: conversation
                .archive_metadata
                .as_ref()
                .and_then(|metadata| metadata.peer_display_name.clone())
                .or_else(|| self.contact_archive_display_name(&conversation.peer_user_id)),
            group_id: None,
            member_count: None,
            group_role: None,
            group_cursor: None,
            last_message_preview: None,
            last_message_type: conversation.last_message_type,
            message_count: None,
            recovery: self.recovery_snapshot_for_conversation(conversation_id),
            forked_since_ms: conversation.fork.forked_since_ms,
            awaits_peer_reset: conversation.rebuild.awaits_peer_welcome,
        })
    }

    pub(super) fn set_local_display_name(
        &mut self,
        display_name: Option<String>,
    ) -> CoreResult<CoreOutput> {
        self.ensure_identity_publication_idle()?;
        let display_name = normalize_display_name(display_name)?;
        self.state.local_display_name = display_name.clone();

        if self.state.local_identity.is_some() {
            let updated_at = self
                .state
                .local_bundle
                .as_ref()
                .map(|bundle| bundle.updated_at.saturating_add(1))
                .or_else(|| {
                    self.state
                        .local_identity
                        .as_ref()
                        .map(|identity| identity.device_status.updated_at.saturating_add(1))
                })
                .unwrap_or(1);
            self.refresh_local_bundle_with_updated_at(updated_at)?;
        } else if let Some(ref mut bundle) = self.state.local_bundle {
            bundle.display_name = display_name.clone();
            bundle.updated_at = bundle.updated_at.saturating_add(1);
        }

        let mut effects = if self.state.local_bundle.is_some() {
            self.local_shared_state_publish_effects()?
        } else {
            vec![]
        };
        effects.push(persist_effect(&self.state, vec![PersistOp::SaveDeployment]));

        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                identity_changed: true,
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: Some(CoreViewModel {
                identity: self.local_identity_summary(),
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn set_contact_display_name(
        &mut self,
        user_id: String,
        display_name: Option<String>,
    ) -> CoreResult<CoreOutput> {
        let display_name = normalize_display_name(display_name)?;

        // Check if contact exists
        if !self.state.contacts.contains_key(&user_id) {
            return Err(CoreError::invalid_input("contact does not exist"));
        }

        // Update display_name
        if let Some(contact) = self.state.contacts.get_mut(&user_id) {
            contact.display_name = display_name.clone();
        }

        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveContact { user_id }],
            )],
            view_model: Some(CoreViewModel {
                contacts: self
                    .state
                    .contacts
                    .iter()
                    .map(|(uid, c)| self.contact_summary(uid, c))
                    .collect(),
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn set_contact_verified(
        &mut self,
        user_id: String,
        verified: bool,
    ) -> CoreResult<CoreOutput> {
        if !self.state.contacts.contains_key(&user_id) {
            return Err(CoreError::invalid_input("contact does not exist"));
        }
        let now = current_unix_millis(self.state.message_nonce);
        if let Some(contact) = self.state.contacts.get_mut(&user_id) {
            contact.set_verified(verified, now);
        }

        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveContact { user_id }],
            )],
            view_model: Some(CoreViewModel {
                contacts: self.contact_summaries(),
                ..CoreViewModel::default()
            }),
        })
    }

    fn ensure_identity_publication_idle(&self) -> CoreResult<()> {
        let Some(pending) = self.state.pending_identity_publication.as_ref() else {
            return Ok(());
        };
        let code = if pending.reason == "share_link_rotation" {
            "contact_share_rotation_unverified"
        } else {
            "keypackage_refresh_pending"
        };
        Err(CoreError::new(
            code,
            "identity publication is awaiting server confirmation",
        ))
    }

    pub(super) fn contact_summary(
        &self,
        user_id: &str,
        contact: &PersistedContact,
    ) -> ContactSummary {
        ContactSummary {
            user_id: user_id.to_string(),
            display_name: contact
                .display_name
                .clone()
                .or(contact.original_name.clone()),
            device_count: contact.bundle.devices.len(),
            relationship_status: contact.relationship_status.clone(),
            verified: contact.is_verified(),
            key_changed_unverified: contact.key_changed_unverified,
        }
    }

    pub(super) fn set_contact_relationship_status(
        &mut self,
        user_id: &str,
        status: ContactRelationshipStatus,
    ) -> bool {
        let Some(contact) = self.state.contacts.get_mut(user_id) else {
            return false;
        };
        if contact.relationship_status == status {
            return false;
        }
        contact.relationship_status = status;
        true
    }

    pub(super) fn contact_summaries(&self) -> Vec<ContactSummary> {
        self.state
            .contacts
            .iter()
            .filter(|(_, contact)| !Self::relationship_is_removed(&contact.relationship_status))
            .map(|(uid, c)| self.contact_summary(uid, c))
            .collect()
    }

    pub(super) fn relationship_closed_error(peer_user_id: &str) -> CoreError {
        CoreError::new(
            "relationship_closed",
            format!("direct relationship with {peer_user_id} is closed"),
        )
    }

    pub(super) fn relationship_allows_session_setup(status: &ContactRelationshipStatus) -> bool {
        matches!(
            status,
            ContactRelationshipStatus::Available | ContactRelationshipStatus::PendingOutbound
        )
    }

    pub(super) fn relationship_allows_user_message(status: &ContactRelationshipStatus) -> bool {
        matches!(status, ContactRelationshipStatus::Available)
    }

    pub(super) fn relationship_can_promote_from_peer_accept(
        status: &ContactRelationshipStatus,
    ) -> bool {
        matches!(status, ContactRelationshipStatus::PendingOutbound)
    }

    pub(super) fn relationship_is_removed(status: &ContactRelationshipStatus) -> bool {
        matches!(
            status,
            ContactRelationshipStatus::RemovedByMe | ContactRelationshipStatus::RemovedByPeer
        )
    }

    pub(super) fn contact_label(&self, user_id: &str) -> String {
        self.state
            .contacts
            .get(user_id)
            .and_then(|contact| {
                contact
                    .display_name
                    .clone()
                    .or_else(|| contact.original_name.clone())
                    .or_else(|| contact.bundle.display_name.clone())
            })
            .unwrap_or_else(|| user_id.to_string())
    }

    pub(super) fn contact_archive_display_name(&self, user_id: &str) -> Option<String> {
        self.state.contacts.get(user_id).and_then(|contact| {
            contact
                .display_name
                .clone()
                .or_else(|| contact.original_name.clone())
                .or_else(|| contact.bundle.display_name.clone())
        })
    }

    pub(super) fn next_system_message(
        &mut self,
        conversation_id: &str,
        message_type: MessageType,
        sender_user_id: Option<String>,
        sender_device_id: String,
        recipient_device_id: String,
        plaintext: String,
        tag: &str,
    ) -> StoredMessage {
        let nonce = self.next_message_nonce();
        StoredMessage {
            message_id: format!("{conversation_id}:system:{tag}:{nonce}"),
            app_message_id: None,
            mls_ciphertext_sha256: None,
            sender_user_id,
            sender_device_id,
            recipient_device_id,
            message_type,
            created_at: current_unix_millis(nonce),
            plaintext: Some(plaintext),
            storage_refs: Vec::new(),
            delivery_state: None,
            message_request_id: None,
        }
    }

    pub(super) fn push_system_message(
        &mut self,
        conversation_id: &str,
        message: StoredMessage,
    ) -> Option<String> {
        let conversation = self.state.conversations.get_mut(conversation_id)?;
        if conversation
            .messages
            .iter()
            .any(|existing| existing.message_id == message.message_id)
        {
            return None;
        }
        let message_id = message.message_id.clone();
        conversation.last_message_type = Some(message.message_type);
        conversation.messages.push(message);
        Some(message_id)
    }

    pub(super) fn archive_conversation_with_message(
        &mut self,
        conversation_id: &str,
        message: StoredMessage,
        archive_reason: &str,
    ) -> Option<MessageSummary> {
        let message_id = message.message_id.clone();
        let message_type = message.message_type;
        let created_at = message.created_at;
        let archive_metadata =
            self.state
                .conversations
                .get(conversation_id)
                .and_then(|conversation| {
                    if conversation.conversation.kind != ConversationKind::Direct {
                        return None;
                    }
                    let peer_user_id = conversation.peer_user_id.clone();
                    let peer_display_name = self
                        .contact_archive_display_name(&peer_user_id)
                        .or_else(|| {
                            conversation
                                .archive_metadata
                                .as_ref()
                                .and_then(|metadata| metadata.peer_display_name.clone())
                        });
                    Some(ConversationArchiveMetadata {
                        peer_user_id,
                        peer_display_name,
                        archive_reason: archive_reason.to_string(),
                        archived_at: created_at,
                    })
                });
        if let Some(conversation) = self.state.conversations.get_mut(conversation_id) {
            conversation.conversation.state = ConversationState::Archived;
            conversation.conversation.updated_at =
                conversation.conversation.updated_at.max(created_at);
            conversation.recovery_status = RecoveryStatus::Healthy;
            conversation.archive_metadata = archive_metadata;
        }
        self.push_system_message(conversation_id, message)
            .map(|_| MessageSummary {
                conversation_id: conversation_id.to_string(),
                message_id,
                message_type,
            })
    }

    pub(super) fn clear_direct_runtime_state(
        &mut self,
        conversation_id: &str,
    ) -> CoreResult<Vec<PersistOp>> {
        let conversation_message_ids = self
            .state
            .conversations
            .get(conversation_id)
            .map(|conversation| {
                conversation
                    .messages
                    .iter()
                    .map(|message| message.message_id.clone())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        self.state.mls_summaries.remove(conversation_id);
        self.state.recovery_contexts.remove(conversation_id);

        let matching_outbox_lanes: Vec<String> = self
            .state
            .pending_outbox
            .iter()
            .map(|item| item.envelope.lane.clone())
            .filter(|lane| self.conversation_id_for_lane(lane).as_deref() == Some(conversation_id))
            .collect();
        let removed_outbox_message_ids: Vec<String> = self
            .state
            .pending_outbox
            .iter()
            .filter(|item| matching_outbox_lanes.contains(&item.envelope.lane))
            .map(|item| item.envelope.mid.clone())
            .collect();
        self.state
            .pending_outbox
            .retain(|item| !matching_outbox_lanes.contains(&item.envelope.lane));

        let removed_blob_task_ids: Vec<String> = self
            .state
            .pending_blob_uploads
            .iter()
            .filter(|(_, task)| task.conversation_id == conversation_id)
            .map(|(task_id, _)| task_id.clone())
            .chain(
                self.state
                    .pending_blob_downloads
                    .iter()
                    .filter(|(_, task)| task.conversation_id == conversation_id)
                    .map(|(task_id, _)| task_id.clone()),
            )
            .collect();
        self.state
            .pending_blob_uploads
            .retain(|_, task| task.conversation_id != conversation_id);
        self.state
            .pending_blob_downloads
            .retain(|_, task| task.conversation_id != conversation_id);

        let removed_ack_device_ids: Vec<String> = self
            .state
            .pending_acks
            .iter()
            .filter(|(_, ack)| conversation_message_ids.contains(&ack.ack.device_id))
            .map(|(device_id, _)| device_id.clone())
            .collect();
        for device_id in &removed_ack_device_ids {
            self.state.pending_acks.remove(device_id);
        }

        let inbound_lanes = self
            .state
            .conversations
            .get(conversation_id)
            .and_then(|conversation| conversation.lanes.as_ref())
            .map(|lanes| BTreeSet::from([lanes.inbound_lane.clone(), lanes.outbound_lane.clone()]))
            .unwrap_or_default();
        let changed_sync_device_ids: Vec<String> = self
            .state
            .sync_states
            .iter_mut()
            .filter_map(|(device_id, sync_state)| {
                let before = sync_state.quarantine.len();
                sync_state
                    .quarantine
                    .retain(|_, record| !inbound_lanes.contains(&record.envelope.lane));
                (sync_state.quarantine.len() != before).then(|| device_id.clone())
            })
            .collect();

        // No commit of this session can be raced any more.
        let abandoned = self
            .state
            .conversations
            .get_mut(conversation_id)
            .map(|state| std::mem::take(&mut state.pcs.pending_commits))
            .unwrap_or_default();
        self.discard_pending_commits(abandoned);
        if let Some(ref mut mls_adapter) = self.state.mls_adapter {
            mls_adapter.delete_group(conversation_id)?;
        }

        let mut persist_ops = vec![
            PersistOp::DeleteMlsState {
                conversation_id: conversation_id.to_string(),
            },
            PersistOp::DeleteRecoveryContext {
                conversation_id: conversation_id.to_string(),
            },
        ];
        persist_ops.extend(
            removed_outbox_message_ids
                .into_iter()
                .map(|message_id| PersistOp::DeleteOutgoingEnvelope { message_id }),
        );
        persist_ops.extend(
            removed_blob_task_ids
                .into_iter()
                .map(|task_id| PersistOp::DeletePendingBlobTransfer { task_id }),
        );
        persist_ops.extend(
            removed_ack_device_ids
                .into_iter()
                .map(|device_id| PersistOp::DeletePendingAck { device_id }),
        );
        persist_ops.extend(
            changed_sync_device_ids
                .into_iter()
                .map(|device_id| PersistOp::SaveSyncState { device_id }),
        );
        Ok(persist_ops)
    }

    pub(super) fn direct_relationship_open_for_record(
        &self,
        peer_user_id: &str,
        conversation_id: &str,
    ) -> bool {
        self.state
            .conversations
            .get(conversation_id)
            .is_some_and(|conversation| {
                conversation.conversation.kind == ConversationKind::Direct
                    && conversation.peer_user_id == peer_user_id
                    && !matches!(
                        conversation.conversation.state,
                        ConversationState::Archived
                            | ConversationState::Closed
                            | ConversationState::Dissolved
                    )
            })
    }

    pub(super) fn promote_pending_outbound_contact(
        &mut self,
        peer_user_id: &str,
        reason: &str,
    ) -> CoreResult<CoreOutput> {
        let Some(contact) = self.state.contacts.get(peer_user_id) else {
            return Ok(CoreOutput::default());
        };
        if !Self::relationship_can_promote_from_peer_accept(&contact.relationship_status) {
            return Ok(CoreOutput::default());
        }
        if !self.set_contact_relationship_status(peer_user_id, ContactRelationshipStatus::Available)
        {
            return Ok(CoreOutput::default());
        }
        log::info!(
            "contact relationship promoted to available peer_user_id={} reason={}",
            peer_user_id,
            reason
        );
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::SaveContact {
                    user_id: peer_user_id.to_string(),
                }],
            )],
            view_model: Some(CoreViewModel {
                contacts: self.contact_summaries(),
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn should_ignore_closed_relationship_record(
        &self,
        _local_user_id: &str,
        record: &InboxRecord,
    ) -> bool {
        let Some(conversation_id) = self.conversation_id_for_lane(&record.envelope.lane) else {
            return false;
        };
        let Some(conversation) = self.state.conversations.get(&conversation_id) else {
            return false;
        };
        let contact_removed = self
            .state
            .contacts
            .get(&conversation.peer_user_id)
            .is_some_and(|contact| Self::relationship_is_removed(&contact.relationship_status));
        let conversation_closed = matches!(
            conversation.conversation.state,
            ConversationState::Closed | ConversationState::Archived
        );
        contact_removed || conversation_closed
    }

    pub(super) fn apply_peer_contact_removed(
        &mut self,
        peer_user_id: &str,
        conversation_id: &str,
    ) -> CoreResult<CoreOutput> {
        if self
            .state
            .contacts
            .get(peer_user_id)
            .is_some_and(|contact| Self::relationship_is_removed(&contact.relationship_status))
        {
            return Ok(CoreOutput::default());
        }
        let local_device_id = self.local_identity_device_id()?;
        let peer_label = self.contact_label(peer_user_id);
        let revoke = if self.state.deployment_bundle.is_some() {
            self.revoke_contact_lanes(peer_user_id.to_string())?
        } else {
            CoreOutput::default()
        };
        self.set_contact_relationship_status(
            peer_user_id,
            ContactRelationshipStatus::RemovedByPeer,
        );
        let system_message = self.next_system_message(
            conversation_id,
            MessageType::ControlContactRemoved,
            Some(peer_user_id.to_string()),
            String::new(),
            local_device_id,
            format!("{peer_label} removed you. This chat was archived."),
            "contact_removed_by_peer",
        );
        let mut persist_ops = Vec::new();
        let mut message_summaries = Vec::new();
        if let Some(summary) = self.archive_conversation_with_message(
            conversation_id,
            system_message,
            "removed_by_peer",
        ) {
            message_summaries.push(summary);
        }
        persist_ops.extend(self.clear_direct_runtime_state(conversation_id)?);
        if self.state.conversations.contains_key(conversation_id) {
            persist_ops.push(PersistOp::SaveConversation {
                conversation_id: conversation_id.to_string(),
            });
        }
        persist_ops.push(PersistOp::SaveContact {
            user_id: peer_user_id.to_string(),
        });
        Ok(merge_outputs(
            revoke,
            CoreOutput {
                state_update: CoreStateUpdate {
                    contacts_changed: true,
                    conversations_changed: true,
                    messages_changed: !message_summaries.is_empty(),
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(&self.state, persist_ops)],
                view_model: Some(CoreViewModel {
                    contacts: self.contact_summaries(),
                    messages: message_summaries,
                    ..CoreViewModel::default()
                }),
            },
        ))
    }

    pub(super) fn delete_contact(&mut self, user_id: String) -> CoreResult<CoreOutput> {
        if !self.state.contacts.contains_key(&user_id) {
            return Err(CoreError::invalid_input("contact does not exist"));
        }

        let local_user_id = self.local_identity_user_id()?;
        let local_device_id = self.local_identity_device_id()?;
        let peer_label = self.contact_label(&user_id);
        let mut conversation_ids = self.direct_conversations_for_peer(&user_id);
        conversation_ids.extend(
            self.state
                .pending_outbox
                .iter()
                .filter(|item| item.peer_user_id == user_id)
                .filter_map(|item| self.conversation_id_for_lane(&item.envelope.lane)),
        );
        conversation_ids.extend(
            self.state
                .mls_summaries
                .keys()
                .filter(|conversation_id| {
                    self.state
                        .conversations
                        .get(*conversation_id)
                        .is_some_and(|conversation| conversation.peer_user_id == user_id)
                })
                .cloned(),
        );
        conversation_ids.sort();
        conversation_ids.dedup();
        let mut control_envelopes = Vec::new();
        for conversation_id in &conversation_ids {
            if !self.conversation_has_direct_mls(conversation_id) {
                continue;
            }
            match self.build_protected_app_envelopes(
                conversation_id,
                ProtectedPayloadKind::ContactRemoved,
                "{}".into(),
                Vec::new(),
            ) {
                Ok((envelopes, _)) => control_envelopes.extend(envelopes),
                Err(error) => log::warn!(
                    "contact removed encrypt failed conversation_id={}: {}",
                    redact_id("conv", conversation_id),
                    error.message()
                ),
            }
        }
        let control_message_ids = control_envelopes
            .iter()
            .map(|envelope| envelope.mid.clone())
            .collect::<Vec<_>>();

        let mut persist_ops: Vec<PersistOp> = Vec::new();
        let mut message_summaries = Vec::new();
        for conversation_id in &conversation_ids {
            let system_message = self.next_system_message(
                conversation_id,
                MessageType::ControlContactRemoved,
                Some(local_user_id.clone()),
                local_device_id.clone(),
                user_id.clone(),
                format!("You removed {peer_label}. This chat was archived."),
                "contact_removed_by_me",
            );
            if let Some(summary) = self.archive_conversation_with_message(
                conversation_id,
                system_message,
                "removed_by_me",
            ) {
                message_summaries.push(summary);
            }
            persist_ops.extend(self.clear_direct_runtime_state(conversation_id)?);
            if self.state.conversations.contains_key(conversation_id) {
                persist_ops.push(PersistOp::SaveConversation {
                    conversation_id: conversation_id.clone(),
                });
            }
        }
        self.enqueue_envelopes(user_id.clone(), control_envelopes.clone());
        persist_ops.extend(
            control_message_ids
                .into_iter()
                .map(|message_id| PersistOp::SaveOutgoingEnvelope { message_id }),
        );

        let transport_output = if control_envelopes.is_empty() {
            CoreOutput::default()
        } else {
            self.flush_pending_transport()?
        };

        self.state.contacts.remove(&user_id);
        persist_ops.push(PersistOp::DeleteContact {
            user_id: user_id.clone(),
        });

        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                conversations_changed: !conversation_ids.is_empty(),
                messages_changed: !message_summaries.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(&self.state, persist_ops)],
            view_model: Some(CoreViewModel {
                contacts: self.contact_summaries(),
                messages: message_summaries,
                ..CoreViewModel::default()
            }),
        };
        if self.state.deployment_bundle.is_some() {
            output = merge_outputs(output, self.revoke_contact_lanes(user_id)?);
        }
        Ok(merge_outputs(output, transport_output))
    }

    pub(super) fn commit_envelopes_for_artifacts(
        &mut self,
        conversation_id: &str,
        peer_active_device_ids: &[String],
        artifacts: &CreateConversationArtifacts,
    ) -> CoreResult<Vec<Envelope>> {
        peer_active_device_ids
            .iter()
            .map(|device_id| {
                self.build_envelope(
                    conversation_id,
                    device_id,
                    MessageType::MlsCommit,
                    artifacts.commit_b64.clone(),
                )
            })
            .collect()
    }

    pub(super) fn welcome_envelopes_for_artifacts(
        &mut self,
        conversation_id: &str,
        artifacts: &CreateConversationArtifacts,
    ) -> CoreResult<Vec<Envelope>> {
        artifacts
            .welcomes
            .iter()
            .map(|welcome| {
                self.build_envelope(
                    conversation_id,
                    &welcome.recipient_device_id,
                    MessageType::MlsWelcome,
                    welcome.payload_b64.clone(),
                )
            })
            .collect()
    }

    pub(super) fn commit_envelopes_for_remove(
        &mut self,
        conversation_id: &str,
        peer_active_device_ids: &[String],
        artifacts: &RemoveMembersArtifacts,
    ) -> CoreResult<Vec<Envelope>> {
        peer_active_device_ids
            .iter()
            .map(|device_id| {
                self.build_envelope(
                    conversation_id,
                    device_id,
                    MessageType::MlsCommit,
                    artifacts.commit_b64.clone(),
                )
            })
            .collect()
    }

    pub(super) fn next_message_id(
        &self,
        conversation_id: &str,
        suffix: &str,
        message_nonce: u64,
    ) -> String {
        format!("msg:{conversation_id}:{message_nonce}:{suffix}")
    }

    pub(super) fn next_app_message_id(
        &self,
        conversation_id: &str,
        sender_device_id: &str,
        message_nonce: u64,
    ) -> String {
        format!("app:{conversation_id}:{message_nonce}:{sender_device_id}")
    }

    pub(super) fn conversation_is_direct(&self, conversation_id: &str) -> bool {
        self.state
            .conversations
            .get(conversation_id)
            .is_some_and(|state| state.conversation.kind == ConversationKind::Direct)
    }

    /// Called after this device created the group itself. Its leaf key was
    /// generated for the group, so the rotation clock starts now with no debt.
    pub(super) fn initialize_direct_pcs_after_create(
        &mut self,
        conversation_id: &str,
    ) -> CoreResult<()> {
        self.reset_direct_pcs(conversation_id, false)
    }

    /// Called after this device joined the group from a Welcome. Its leaf is
    /// then the one the KeyPackage carried.
    ///
    /// Whether that leaf may stay until the ordinary schedule depends on how
    /// old it is against our own healing, which the caller knows:
    /// - a first join may keep it: exposure up to a party's own next rotation
    ///   is what the ideal allows;
    /// - a race re-entry joins us from the fresh package our winning commit
    ///   carried, as new as that rotation, so it may keep it too, unless we
    ///   rotated again before the rebuild arrived and joining undid that;
    /// - a peer's reset joins us from a published package, possibly older
    ///   than a snapshot, after we had healed in the session it replaces.
    ///
    /// `rotate_now` replaces the leaf at once, on the settled state of the
    /// same turn.
    pub(super) fn initialize_direct_pcs_after_join(
        &mut self,
        conversation_id: &str,
        rotate_now: bool,
    ) -> CoreResult<()> {
        self.reset_direct_pcs(conversation_id, rotate_now)
    }

    fn reset_direct_pcs(&mut self, conversation_id: &str, rotate_now: bool) -> CoreResult<()> {
        if !self.conversation_is_direct(conversation_id) {
            return Ok(());
        }
        let now_ms = current_unix_millis(self.state.message_nonce);
        let state = self
            .state
            .conversations
            .get_mut(conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
        // The group those commits were pending in is gone. What was sent in it
        // while they were pending waits to be sent again in the new one.
        let abandoned = std::mem::take(&mut state.pcs);
        state.pcs = crate::direct_pcs::DirectPcsState {
            self_rotated_at_ms: Some(now_ms),
            rotate_now,
            unconfirmed: abandoned.unconfirmed,
            ..Default::default()
        };
        // The old group has been replaced.  Its previous inbound wrap cannot
        // authenticate frames in the new group and must not survive in the
        // persisted conversation snapshot.
        if let Some(lanes) = state.lanes.as_mut() {
            lanes.clear_previous_inbound_wrap();
        }
        self.discard_pending_commits(abandoned.pending_commits);
        Ok(())
    }

    /// Complete the concrete PCS recovery step after the peer has followed a
    /// local successor.  The gate deliberately sits after pending resolution
    /// rather than at rotation time because the previous inbound wrap and
    /// race material may still be needed for a delayed authenticated frame.
    ///
    /// This is an implementation witness for the abstract `Recover` event.
    /// It returns whether the marker and old-domain state changed.  Callers
    /// that observe `true` must include the conversation and MLS state in
    /// their normal persistence batch.
    pub(crate) fn try_complete_direct_recover(&mut self, conversation_id: &str) -> bool {
        if !self.conversation_is_direct(conversation_id) {
            return false;
        }
        // A restored legacy row still contains a self-contained provider dump
        // in every conversation row.  Do not expose a PCS marker until the
        // shared-store rewrite has completed.
        if self.state.mls_rows_carry_store {
            return false;
        }
        let Some(state) = self.state.conversations.get(conversation_id) else {
            return false;
        };
        if state.pcs.pcs_successor_accepted_epoch.is_none()
            || !state.pcs.pending_commits.is_empty()
            || !state.pcs.unconfirmed.is_empty()
            || !state.rebuild.is_empty()
        {
            return false;
        }
        let has_pending_outbox = self.state.pending_outbox.iter().any(|item| {
            self.conversation_id_for_lane(&item.envelope.lane)
                .as_deref()
                == Some(conversation_id)
        });
        if has_pending_outbox {
            return false;
        }
        let Some(epoch) = self
            .state
            .mls_adapter
            .as_ref()
            .and_then(|adapter| adapter.export_group_summary(conversation_id).ok())
            .map(|summary| summary.epoch)
        else {
            return false;
        };
        let Some(state) = self.state.conversations.get_mut(conversation_id) else {
            return false;
        };
        if state.pcs.pcs_recovered_epoch == Some(epoch) {
            return false;
        }
        if let Some(lanes) = state.lanes.as_mut() {
            lanes.clear_previous_inbound_wrap();
        }
        state.pcs.pcs_successor_accepted_epoch = None;
        state.pcs.pcs_recovered_epoch = Some(epoch);
        true
    }

    /// A frame of the peer's authenticated in `peer_epoch` of the session.
    ///
    /// If this device was still waiting for the peer to join, it has now, and
    /// what waited in the outbox may go. Our commits that created that epoch
    /// or an earlier one are no longer pending, and what they kept for a race
    /// goes. The KeyPackage matters most: while its private keys exist, a
    /// snapshot could open a re-entry to it.
    pub(super) fn peer_seen_in_session(&mut self, conversation_id: &str, peer_epoch: u64) {
        let resolved = self
            .state
            .conversations
            .get_mut(conversation_id)
            .map(|state| {
                state.awaiting_peer = false;
                state.pcs.resolve_pending(peer_epoch)
            })
            .unwrap_or_default();
        let successor_accepted = !resolved.is_empty();
        if successor_accepted {
            if let Some(state) = self.state.conversations.get_mut(conversation_id) {
                state.pcs.pcs_successor_accepted_epoch = Some(peer_epoch);
            }
        }
        self.discard_pending_commits(resolved);
        self.try_complete_direct_recover(conversation_id);
    }

    /// Whether an outbox item waits for its session's peer to join; see
    /// [`crate::conversation::LocalConversationState::awaiting_peer`]. Only
    /// the Welcome goes before that.
    pub(crate) fn outbox_item_is_held(
        &self,
        item: &crate::ffi_api::types::PendingOutboxItem,
    ) -> bool {
        !MlsAdapter::payload_is_welcome(item.envelope.payload_b64().unwrap_or_default())
            && self
                .conversation_id_for_lane(&item.envelope.lane)
                .and_then(|conversation_id| self.state.conversations.get(&conversation_id))
                .is_some_and(|state| state.awaiting_peer)
    }

    /// Drop the pending commits no race can reach any more; see
    /// [`crate::direct_pcs::DirectPcsState::expire_pending`]. Decided on every
    /// send and every settled receive, so how long their keys outlive their
    /// use is bounded by time, however quiet the peer.
    fn expire_direct_pending(&mut self, conversation_id: &str) {
        let now_ms = current_unix_millis(self.state.message_nonce);
        let expired = self
            .state
            .conversations
            .get_mut(conversation_id)
            .map(|state| {
                let awaited = state
                    .rebuild
                    .expected
                    .as_ref()
                    .and_then(|expected| expected.key_package_b64.clone());
                state.pcs.expire_pending(now_ms, awaited.as_deref())
            })
            .unwrap_or_default();
        self.discard_pending_commits(expired);
    }

    fn discard_pending_commits(&mut self, commits: Vec<PendingCommit>) {
        let Some(adapter) = self.state.mls_adapter.as_ref() else {
            return;
        };
        for key_package_b64 in commits
            .iter()
            .filter_map(|own| own.key_package_b64.as_deref())
        {
            // A package a Welcome consumed is already gone; deleting it again
            // is a no-op.
            if let Err(error) = adapter.delete_key_package(key_package_b64) {
                log::warn!("discard_pending_commits: {error}");
            }
        }
    }

    /// Count one application message against this device's rotation debt.
    ///
    /// Deliberately does *not* decide whether to rotate. That decision is made
    /// on settled state — see [`Self::maybe_rotate_direct_pcs`].
    pub(super) fn observe_direct_application(&mut self, conversation_id: &str) {
        if !self.conversation_is_direct(conversation_id) {
            return;
        }
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.pcs.note_application_message();
        }
    }

    /// Called just before a direct application message is encrypted. A
    /// rotation that is already due happens first, so the message goes out in
    /// the new epoch. The time bound heals a quiet conversation only this way:
    /// decided after encrypting, the first message once the bound had passed
    /// would still travel in the epoch a snapshot exposed. The decision after
    /// sending stays, since it is the one that counts the message itself.
    ///
    /// Inside a rotation the announcement it sends comes through here too; by
    /// then the rotation has been recorded, so nothing is due.
    ///
    /// Not while an inbound batch is open: rotation is decided on its settled
    /// end (see [`Self::maybe_rotate_direct_pcs`]). The one direct frame sent
    /// part-way through a batch is the empty `ContactAccepted`, which carries
    /// nothing of the user's.
    pub(super) fn rotate_direct_pcs_before_encrypting(
        &mut self,
        conversation_id: &str,
    ) -> CoreResult<()> {
        if self.state.inbound_batch_depth > 0 {
            return Ok(());
        }
        self.maybe_rotate_direct_pcs(conversation_id).map(|_| ())
    }

    /// Replace this device's leaf key if the rotation schedule says it is due,
    /// and enqueue the commit. Returns whether a rotation happened.
    ///
    /// Unilateral by construction: create, merge and enqueue happen in one
    /// step, so healing never waits on the counterparty. `designated_committer`
    /// only decides who goes first (see `DirectPcsState::should_rotate`) and
    /// who wins a same-epoch collision (see [`Self::direct_pcs_arbitration`]).
    ///
    /// Must be called on settled state — never part-way through an inbound
    /// batch. A device returning from a long absence drains a backlog whose
    /// tail may hold the peer's own commit; deciding per record would fire
    /// before reading it and manufacture a collision that did not exist.
    pub(super) fn maybe_rotate_direct_pcs(&mut self, conversation_id: &str) -> CoreResult<bool> {
        if !self.conversation_is_direct(conversation_id)
            || self.conversation_is_compromised(conversation_id)
        {
            return Ok(false);
        }
        self.expire_direct_pending(conversation_id);
        // A commit the peer cannot yet receive would leave it an epoch behind
        // for good; see `LocalConversationState::awaiting_peer`.
        if self
            .state
            .conversations
            .get(conversation_id)
            .is_some_and(|state| state.awaiting_peer)
        {
            return Ok(false);
        }
        let Some(adapter) = self.state.mls_adapter.as_ref() else {
            return Ok(false);
        };
        if !adapter.has_conversation(conversation_id) {
            return Ok(false);
        }
        let member_device_ids = adapter.member_device_ids(conversation_id)?;
        let epoch = adapter.export_group_summary(conversation_id)?.epoch;
        let local_device_id = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))?
            .device_identity
            .device_id
            .clone();
        let is_designated = designated_committer(&member_device_ids, epoch)? == local_device_id;
        let now_ms = current_unix_millis(self.state.message_nonce);
        let due = self
            .state
            .conversations
            .get(conversation_id)
            .is_some_and(|state| state.pcs.should_rotate(is_designated, now_ms));
        if !due {
            return Ok(false);
        }
        // Resolved before the merge so nothing fallible stands between merging
        // the commit and putting it in the outbox: a merge whose commit never
        // reaches the peer strands it forever, because the bytes are gone once
        // the pending commit is consumed.
        let peer_user_id = self.peer_user_for_conversation(conversation_id)?;
        let recipient_device_ids = self.recipient_device_ids(conversation_id)?;
        let outbound_prev = self.export_outbound_commit_wrap_key(conversation_id)?;
        let inbound_prev = self.capture_previous_inbound_wrap(conversation_id)?;
        let inbound_commit_key = inbound_prev.as_ref().and_then(|wrap| wrap.commit_key);
        let rotated = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .rotate_direct_self_update(conversation_id)?;
        self.install_previous_inbound_wrap(conversation_id, inbound_prev);
        let summary = self
            .state
            .mls_adapter
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
            .export_group_summary(conversation_id)?;
        self.state
            .mls_summaries
            .insert(conversation_id.to_string(), summary);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.pcs.mark_rotated(
                PendingCommit {
                    base_epoch: rotated.base_epoch,
                    commit_hash: rotated.commit_hash,
                    won_arbitration: is_designated,
                    wrap_key: Some(outbound_prev),
                    inbound_key: inbound_commit_key,
                    key_package_b64: Some(rotated.key_package_b64),
                    made_at_ms: now_ms,
                },
                now_ms,
            );
        }
        let mut envelopes = Vec::new();
        for device_id in &recipient_device_ids {
            let mut envelope = self.build_envelope(
                conversation_id,
                device_id,
                MessageType::MlsCommit,
                rotated.commit_b64.clone(),
            )?;
            // `build_envelope` wraps with the post-merge key. The peer is
            // still on the previous epoch, so re-wrap with the outbound commit
            // key we exported before the self-update.
            envelope.bytes = Some(self.wrap_outbound_frame_with_key(
                conversation_id,
                MessageType::MlsCommit,
                &rotated.commit_b64,
                &outbound_prev,
            )?);
            envelopes.push(envelope);
        }
        self.enqueue_envelopes(peer_user_id.clone(), envelopes);
        self.enqueue_lane_rotation(conversation_id)?;
        Ok(true)
    }

    pub(super) fn enqueue_lane_rotation(&mut self, conversation_id: &str) -> CoreResult<()> {
        let bundle = self
            .state
            .local_bundle
            .clone()
            .ok_or_else(|| CoreError::invalid_state("local identity bundle is missing"))?;
        let inbound_lane = self
            .state
            .conversations
            .get(conversation_id)
            .and_then(|conversation| conversation.lanes.as_ref())
            .map(|lanes| lanes.inbound_lane.clone())
            .ok_or_else(|| CoreError::invalid_state("conversation has no inbound lane"))?;
        if !crate::model::is_opaque_id(&inbound_lane) {
            return Err(CoreError::invalid_state(
                "inbound lane is not a 128-bit hex id",
            ));
        }
        let body = serde_json::to_string(&crate::model::LaneRotationBody {
            bundle,
            inbound_lane,
        })
        .map_err(|error| {
            CoreError::invalid_input(format!("lane rotation encode failed: {error}"))
        })?;
        self.enqueue_protected_app(conversation_id, ProtectedPayloadKind::LaneRotation, body)?;
        Ok(())
    }

    /// Announce the inbound lane again once a rebuild has settled a race. A
    /// notice sent in the epoch the race took was never opened: the loser's
    /// went out after its losing commit, and the winner's after a commit the
    /// loser abandoned. Every refresh repeats the notice, but the next one may
    /// be days away, and after a move the peer writes to the host this device
    /// left until then.
    pub(super) fn announce_lane_after_rebuild(&mut self, conversation_id: &str) {
        if let Err(error) = self.enqueue_lane_rotation(conversation_id) {
            log::warn!(
                "lane announcement after rebuild failed conversation_id={}: {}",
                redact_id("conv", conversation_id),
                error.message()
            );
        }
    }

    fn bundle_device_ids(bundle: &IdentityBundle) -> BTreeSet<String> {
        bundle
            .devices
            .iter()
            .map(|device| device.device_id.clone())
            .collect()
    }

    pub(super) fn apply_announced_peer_bundle(
        &mut self,
        conversation_id: &str,
        expected_user_id: &str,
        bundle: IdentityBundle,
        inbound_lane: String,
    ) -> CoreResult<CoreOutput> {
        if bundle.user_id != expected_user_id {
            return Ok(CoreOutput::default());
        }
        IdentityManager::verify_identity_bundle(&bundle)?;
        let revision =
            Self::peer_bundle_revision(self.state.contacts.get(&bundle.user_id), &bundle)?;
        let mut persist_ops = Vec::new();
        let mut output = CoreOutput::default();
        // At the held revision the bundle stays as it is; the address the
        // announcement names is still followed, since the session itself
        // authenticated it.
        if revision == PeerBundleRevision::Newer {
            (persist_ops, output) = self.replace_announced_peer_bundle(bundle)?;
        }

        let current_outbound = self
            .state
            .conversations
            .get(conversation_id)
            .and_then(|conversation| conversation.lanes.as_ref())
            .map(|lanes| lanes.outbound_lane.clone());
        if current_outbound.as_deref() != Some(inbound_lane.as_str())
            && self
                .state
                .conversations
                .get(conversation_id)
                .and_then(|conversation| conversation.lanes.as_ref())
                .is_some()
        {
            let readdressed = self.switch_outbound_lane(conversation_id, inbound_lane)?;
            output.state_update.conversations_changed = true;
            persist_ops.push(PersistOp::SaveConversation {
                conversation_id: conversation_id.to_string(),
            });
            persist_ops.extend(
                readdressed
                    .into_iter()
                    .map(|message_id| PersistOp::SaveOutgoingEnvelope { message_id }),
            );
        }
        if !persist_ops.is_empty() {
            output
                .effects
                .insert(0, persist_effect(&self.state, persist_ops));
        }
        Ok(output)
    }

    /// Store an announced bundle of a higher revision, and reconcile the
    /// conversations it concerns if its devices changed.
    fn replace_announced_peer_bundle(
        &mut self,
        bundle: IdentityBundle,
    ) -> CoreResult<(Vec<PersistOp>, CoreOutput)> {
        let previous_devices = self
            .state
            .contacts
            .get(&bundle.user_id)
            .map(|contact| Self::bundle_device_ids(&contact.bundle))
            .unwrap_or_default();
        let new_devices = Self::bundle_device_ids(&bundle);
        let devices_changed = previous_devices != new_devices;
        let user_id = bundle.user_id.clone();

        let existing = self.state.contacts.get(&user_id);
        let display_name = existing.and_then(|contact| contact.display_name.clone());
        let original_name = bundle
            .display_name
            .clone()
            .or(existing.and_then(|contact| contact.original_name.clone()));
        let added_at = existing
            .map(|contact| contact.added_at)
            .unwrap_or_else(|| current_timestamp_hint(self.state.outbox.len()));
        let relationship_status = existing
            .map(|contact| contact.relationship_status.clone())
            .unwrap_or_default();
        let verified_at = existing.and_then(|contact| contact.verified_at);
        let verified_root_key = existing.and_then(|contact| contact.verified_root_key.clone());
        let existing_root_key = existing.map(|contact| contact.bundle.user_public_key.clone());
        let existing_key_changed_unverified = existing
            .map(|contact| contact.key_changed_unverified)
            .unwrap_or(false);

        let mut persisted_contact = PersistedContact {
            user_id: user_id.clone(),
            bundle,
            display_name,
            original_name,
            relationship_status,
            added_at,
            verified_at,
            verified_root_key,
            key_changed_unverified: existing_key_changed_unverified,
        };
        if let Some(previous_root_key) = existing_root_key.as_deref() {
            persisted_contact.note_root_key_before_update(previous_root_key);
        }
        persisted_contact.align_verification();
        self.state
            .contacts
            .insert(user_id.clone(), persisted_contact);

        let persist_ops = vec![PersistOp::SaveContact {
            user_id: user_id.clone(),
        }];
        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                contacts_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: Vec::new(),
            view_model: None,
        };

        if devices_changed {
            for affected in self.affected_conversations_for_peer(&user_id) {
                self.mark_recovery_needed(&affected, RecoveryReason::IdentityChanged);
                self.transition_recovery_phase(
                    &affected,
                    RecoveryPhase::WaitingForExplicitReconcile,
                );
                output = merge_outputs(output, self.reconcile_conversation_membership(affected)?);
            }
        }
        Ok((persist_ops, output))
    }

    fn relocate_inbound_lanes(&mut self) -> CoreResult<CoreOutput> {
        let conversation_ids = self
            .state
            .conversations
            .iter()
            .filter(|(_, conversation)| {
                conversation.conversation.kind == ConversationKind::Direct
                    && conversation.lanes.is_some()
            })
            .map(|(conversation_id, _)| conversation_id.clone())
            .collect::<Vec<_>>();
        if conversation_ids.is_empty() {
            return Ok(CoreOutput::default());
        }

        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                conversations_changed: true,
                checkpoints_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: Vec::new(),
            view_model: None,
        };
        let mut persist_ops = Vec::new();
        for conversation_id in conversation_ids {
            let new_inbound = crate::model::random_opaque_id();
            self.replace_inbound_lane(&conversation_id, new_inbound.clone())?;
            output = merge_outputs(output, self.register_accepted_lane(new_inbound)?);
            self.enqueue_lane_rotation(&conversation_id)?;
            persist_ops.push(PersistOp::SaveConversation { conversation_id });
        }
        persist_ops.push(PersistOp::SaveLocalIdentity);
        output
            .effects
            .push(persist_effect(&self.state, persist_ops));
        Ok(output)
    }

    /// Arbitrate an inbound commit against a pending commit of ours on the
    /// same base epoch. `None` means there is no collision and the caller
    /// should take the ordinary ingest path.
    ///
    /// Reachable only when *we* committed at that epoch and the peer has not
    /// been seen to follow, and only for a record the inbound gate already
    /// bound to an established contact's device key — so it cannot be
    /// manufactured, and a replay of some older commit carries the wrong base
    /// epoch.
    pub(super) fn direct_pcs_arbitration(
        &mut self,
        conversation_id: &str,
        incoming: &crate::direct_frame::AuthenticatedDirectCommit,
        received_at_ms: u64,
    ) -> CoreResult<Option<CoreOutput>> {
        if !self.conversation_is_direct(conversation_id) {
            return Ok(None);
        }
        let Some(own) = self
            .state
            .conversations
            .get(conversation_id)
            .and_then(|state| {
                state
                    .pcs
                    .arbitrate(incoming.base_epoch, &incoming.commit_hash)
                    .cloned()
            })
        else {
            return Ok(None);
        };
        if own.won_arbitration {
            // We won. The peer will find our commit, lose, and re-enter by a
            // new group built to the KeyPackage our commit carried; its
            // Welcome will come wrapped under the key its losing commit came
            // under, which is the only thing that tells it from a Welcome a
            // stolen device key signed. Remember that key and that package.
            //
            // The losing commit is also the peer's one signature on this
            // epoch, so it is witnessed like a merged one: a replay of it is
            // the same commit, and only a different one is a double sign.
            log::warn!(
                "direct_pcs_arbitration: discarding a commit that lost to ours in conversation {}",
                redact_id("conversation", conversation_id)
            );
            self.record_peer_commit_witness(
                conversation_id,
                incoming,
                incoming.wrap_key,
                received_at_ms,
            );
            let now_ms = current_unix_millis(self.state.message_nonce);
            if let Some(state) = self.state.conversations.get_mut(conversation_id) {
                state.rebuild.expected = Some(crate::direct_rebuild::ExpectedRebuild {
                    device_id: incoming.device_id.clone(),
                    key: incoming.wrap_key,
                    at_ms: now_ms,
                    base_epoch: incoming.base_epoch,
                    key_package_b64: own.key_package_b64.clone(),
                });
            }
            return Ok(Some(CoreOutput {
                effects: vec![persist_effect(
                    &self.state,
                    vec![PersistOp::SaveConversation {
                        conversation_id: conversation_id.to_string(),
                    }],
                )],
                ..CoreOutput::default()
            }));
        }
        // We lost. Our own commit for this epoch is already merged and
        // openmls cannot un-merge, and we never held the winning epoch, so the
        // only route back to a shared group is to re-enter: a new group built
        // to the KeyPackage the winning commit carried, which is fresh and
        // whose private keys only the winner holds. Nothing the host hands
        // out is consulted. The package is checked before anything is torn
        // down: a commit without a usable one cannot be re-entered to, and is
        // dropped rather than leaving this side without a session.
        let peer_user_id = self.peer_user_for_conversation(conversation_id)?;
        let reentry = incoming
            .key_package_b64
            .clone()
            .and_then(|key_package_b64| {
                let device_public_key = self
                    .trusted_device_public_key(&peer_user_id, &incoming.device_id)
                    .ok()?;
                let peer = crate::mls_adapter::PeerDeviceKeyPackage {
                    user_id: peer_user_id.clone(),
                    device_id: incoming.device_id.clone(),
                    device_public_key,
                    key_package_b64,
                };
                crate::mls_adapter::MlsAdapter::validate_peer_key_package(&peer).ok()?;
                Some(crate::direct_rebuild::ReentryTarget {
                    device_id: peer.device_id,
                    key_package_b64: peer.key_package_b64,
                    base_epoch: incoming.base_epoch,
                })
            });
        let Some(reentry) = reentry else {
            log::warn!(
                "direct_pcs_arbitration: a winning commit without a usable KeyPackage in conversation {}; dropped",
                redact_id("conversation", conversation_id)
            );
            return Ok(Some(CoreOutput::default()));
        };
        log::warn!(
            "direct_pcs_arbitration: lost a same-epoch commit race, re-entering conversation {}",
            redact_id("conversation", conversation_id)
        );
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.rebuild.wrap_out = own.wrap_key;
            state.rebuild.reentry = Some(reentry);
        }
        // `escalate_conversation_to_rebuild` only tears down, so the re-entry
        // is driven in the same turn: a collision nobody asked for must not
        // leave the conversation dead waiting for the user to press repair.
        let torn_down = self.escalate_conversation_to_rebuild(
            conversation_id,
            RecoveryEscalationReason::PcsCommitRace,
            "direct PCS commit lost a same-epoch race with the peer",
        )?;
        let rebuilt = self.reconcile_conversation_membership(conversation_id.to_string())?;
        Ok(Some(merge_outputs(torn_down, rebuilt)))
    }

    pub(super) fn conversation_is_compromised(&self, conversation_id: &str) -> bool {
        self.state
            .conversations
            .get(conversation_id)
            .is_some_and(|state| state.conversation.state == ConversationState::Compromised)
    }

    /// Keep what a double sign on this commit's base epoch would be checked
    /// against; see [`crate::direct_fork`]. For every peer commit that
    /// authenticated, whether it merged or lost a race to ours.
    pub(super) fn record_peer_commit_witness(
        &mut self,
        conversation_id: &str,
        commit: &crate::direct_frame::AuthenticatedDirectCommit,
        wrap_key: [u8; crate::lane_wrap::WRAP_KEY_LEN],
        received_at_ms: u64,
    ) {
        let now_ms = current_unix_millis(self.state.message_nonce);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.fork.record(
                crate::direct_fork::PeerCommitWitness {
                    base_epoch: commit.base_epoch,
                    device_id: commit.device_id.clone(),
                    commit_hash: commit.commit_hash.clone(),
                    wrap_key,
                    merged_at_ms: now_ms,
                    received_at_ms,
                },
                now_ms,
            );
        }
    }

    /// Keep the commit key of a session this device just left for a Welcome
    /// from `device_id`. That device rebuilt out of the session, so a commit
    /// it signs under this key afterwards contradicts the rebuild: someone
    /// else holds its key and stayed behind. An honest race loser never holds
    /// the winner's keys, so it cannot produce one.
    pub(super) fn record_retired_session_witness(
        &mut self,
        conversation_id: &str,
        epoch: u64,
        device_id: &str,
        wrap_key: [u8; crate::lane_wrap::WRAP_KEY_LEN],
        received_at_ms: u64,
    ) {
        let now_ms = current_unix_millis(self.state.message_nonce);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.fork.record(
                crate::direct_fork::PeerCommitWitness {
                    base_epoch: epoch,
                    device_id: device_id.to_string(),
                    commit_hash: String::new(),
                    wrap_key,
                    merged_at_ms: now_ms,
                    received_at_ms,
                },
                now_ms,
            );
        }
    }

    /// Keep the race loser's rebuild this device is joining; see
    /// [`crate::direct_fork`]. Called while the rebuild it expected is still
    /// on record: that is what names the key, the loser and the race.
    pub(super) fn record_joined_rebuild_welcome(
        &mut self,
        conversation_id: &str,
        welcome_b64: &str,
        received_at_ms: u64,
    ) {
        let Ok(digest) = crate::direct_frame::welcome_sha256(welcome_b64) else {
            return;
        };
        let now_ms = current_unix_millis(self.state.message_nonce);
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            let Some(expected) = state.rebuild.expected.as_ref() else {
                return;
            };
            let witness = crate::direct_fork::RebuildWelcomeWitness {
                base_epoch: expected.base_epoch,
                device_id: expected.device_id.clone(),
                welcome_hash: crate::direct_frame::commit_hash(&digest),
                wrap_key: expected.key,
                joined_at_ms: now_ms,
                received_at_ms,
            };
            state.fork.record_rebuild_welcome(witness, now_ms);
        }
    }

    /// Act on proof that the counterparty's device key is in someone else's
    /// hands: stop sending, for good.
    ///
    /// Inbound keeps flowing -- what was delivered stays delivered, and
    /// `forked_since_ms` tells the user from when on it may not be the
    /// counterparty speaking. Whatever was still queued is dropped rather
    /// than sent into a session the adversary reads, and marked failed so the
    /// user sees it did not go. Nothing rebuilds the session: a new group
    /// would be keyed to the same device key.
    pub(super) fn mark_conversation_compromised(
        &mut self,
        conversation_id: &str,
        forked_since_ms: u64,
    ) -> CoreResult<CoreOutput> {
        let Some(state) = self.state.conversations.get_mut(conversation_id) else {
            return Ok(CoreOutput::default());
        };
        if state.conversation.state == ConversationState::Compromised {
            return Ok(CoreOutput::default());
        }
        state.conversation.state = ConversationState::Compromised;
        state.fork.forked_since_ms = Some(forked_since_ms);
        // Nothing will be sent again in this session; a snapshot should not
        // find what was kept for that.
        state.pcs.unconfirmed.clear();
        log::warn!(
            "fork detected: the peer's device key signed two commits on one base epoch in conversation {}",
            redact_id("conversation", conversation_id)
        );

        let lanes: BTreeSet<String> = state
            .lanes
            .as_ref()
            .map(|lanes| BTreeSet::from([lanes.inbound_lane.clone(), lanes.outbound_lane.clone()]))
            .unwrap_or_default();
        let (dropped, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.pending_outbox)
            .into_iter()
            .partition(|item| lanes.contains(&item.envelope.lane));
        self.state.pending_outbox = kept;
        // A queued message has no bubble of its own until its append settles;
        // the outbox row is what shows it. Give the user's own messages one,
        // marked failed, before the row goes. Commits and empty control frames
        // were never the user's to see.
        let sender_user_id = self
            .state
            .local_identity
            .as_ref()
            .map(|identity| identity.user_identity.user_id.clone());
        let sender_device_id = self.local_device_id().unwrap_or_default().to_string();
        let now_ms = current_unix_millis(self.state.message_nonce);
        let failed: Vec<crate::conversation::StoredMessage> = dropped
            .iter()
            .filter(|item| {
                item.plaintext_cache
                    .as_deref()
                    .is_some_and(|text| !text.is_empty())
                    || item.envelope.storage_ref.is_some()
            })
            .map(|item| crate::conversation::StoredMessage {
                message_id: item.envelope.mid.clone(),
                app_message_id: item.app_message_id.clone(),
                mls_ciphertext_sha256: None,
                sender_user_id: sender_user_id.clone(),
                sender_device_id: sender_device_id.clone(),
                recipient_device_id: item.envelope.recipient_device_id.clone(),
                message_type: MessageType::MlsApplication,
                created_at: now_ms,
                plaintext: item.plaintext_cache.clone(),
                storage_refs: Vec::new(),
                delivery_state: Some(crate::conversation::StoredMessageDeliveryState::Failed),
                message_request_id: None,
            })
            .collect();
        if let Some(state) = self.state.conversations.get_mut(conversation_id) {
            state.messages.extend(failed);
        }
        let mut persist_ops: Vec<PersistOp> = dropped
            .iter()
            .map(|item| PersistOp::DeleteOutgoingEnvelope {
                message_id: item.envelope.mid.clone(),
            })
            .collect();
        persist_ops.push(PersistOp::SaveConversation {
            conversation_id: conversation_id.to_string(),
        });
        let message = "Someone else holds this contact's device key. Sending is disabled for this conversation.";
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                conversations_changed: true,
                messages_changed: true,
                system_statuses_changed: vec![SystemStatus::ConversationCompromised],
                ..CoreStateUpdate::default()
            },
            effects: vec![
                CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::ConversationCompromised,
                        message: message.into(),
                    },
                },
                persist_effect(&self.state, persist_ops),
            ],
            view_model: Some(CoreViewModel {
                conversations: vec![self.conversation_summary(conversation_id)?],
                banners: vec![SystemBanner {
                    status: SystemStatus::ConversationCompromised,
                    message: message.into(),
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn direct_send_persist_ops(&self, conversation_id: &str) -> Vec<PersistOp> {
        let mut ops = vec![
            PersistOp::SaveConversation {
                conversation_id: conversation_id.to_string(),
            },
            PersistOp::SaveMlsState {
                conversation_id: conversation_id.to_string(),
            },
        ];
        ops.extend(self.state.pending_outbox.iter().filter_map(|item| {
            if self
                .conversation_id_for_lane(&item.envelope.lane)
                .as_deref()
                == Some(conversation_id)
            {
                Some(PersistOp::SaveOutgoingEnvelope {
                    message_id: item.envelope.mid.clone(),
                })
            } else {
                None
            }
        }));
        ops
    }
}

/// Whether a frame of this kind, lost to a race, is sent again. What the user
/// said is. An announcement is not: every refresh repeats it, so the next one
/// carries what was lost. The two kinds that open and close a session are not
/// either: the first is never sent while a commit is pending, and nothing
/// follows the second to send it in.
fn resent_after_a_race(kind: ProtectedPayloadKind) -> bool {
    match kind {
        ProtectedPayloadKind::Text
        | ProtectedPayloadKind::Attachment
        | ProtectedPayloadKind::GroupWelcomePickup => true,
        ProtectedPayloadKind::LaneRotation
        | ProtectedPayloadKind::ContactAccepted
        | ProtectedPayloadKind::ContactRemoved => false,
    }
}
