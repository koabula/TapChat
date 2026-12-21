use super::lanes::{InboundFrameResolution, WelcomeAdmission};
use super::*;

impl CoreEngine {
    pub(super) fn send_attachment_message(
        &mut self,
        conversation_id: String,
        attachment_descriptor: AttachmentDescriptor,
    ) -> CoreResult<CoreOutput> {
        validate_attachment_descriptor(&attachment_descriptor)?;
        let is_group = self
            .state
            .conversations
            .get(&conversation_id)
            .map(|c| c.conversation.kind == ConversationKind::Group)
            .unwrap_or(false);
        if is_group {
            self.ensure_group_ready_for_send(&conversation_id)?;
        } else {
            self.ensure_conversation_ready_for_send(&conversation_id)?;
        }
        let message_nonce = self.next_message_nonce();
        let message_id = self.next_message_id(
            &conversation_id,
            if is_group {
                "group-attachment"
            } else {
                "attachment"
            },
            message_nonce,
        );
        let created_at = current_unix_millis(message_nonce);
        let group_id = if is_group {
            Some(
                self.group_id_for_conversation(&conversation_id)?
                    .to_string(),
            )
        } else {
            None
        };
        let original = AttachmentVariantSource {
            attachment_id: attachment_descriptor.attachment_id.clone(),
            mime_type: attachment_descriptor.mime_type.clone(),
            size_bytes: attachment_descriptor.size_bytes,
        };
        let mut task_ids = Vec::new();
        for (variant, source) in std::iter::once((AttachmentVariant::Original, original)).chain(
            attachment_descriptor
                .preview
                .clone()
                .map(|preview| (AttachmentVariant::Preview, preview)),
        ) {
            let task_id = format!("blob-upload:{message_id}:{}", variant.as_str());
            task_ids.push(task_id.clone());
            self.state.pending_blob_uploads.insert(
                task_id.clone(),
                PendingBlobUpload {
                    task_id,
                    conversation_id: conversation_id.clone(),
                    group_id: group_id.clone(),
                    descriptor: attachment_descriptor.clone(),
                    source,
                    variant,
                    blob_ciphertext: None,
                    encrypted_descriptor: None,
                    message_id: message_id.clone(),
                    created_at,
                    prepared_upload: None,
                    uploaded: false,
                    retries: 0,
                    in_flight: false,
                },
            );
        }
        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is missing"))?;
        let sender_user_id = local_identity.user_identity.user_id.clone();
        let sender_device_id = local_identity.device_identity.device_id.clone();
        let recipient_device_id = if is_group {
            String::new()
        } else {
            self.recipient_device_ids(&conversation_id)?
                .into_iter()
                .next()
                .unwrap_or_default()
        };
        let conversation = self
            .state
            .conversations
            .get_mut(&conversation_id)
            .ok_or_else(|| CoreError::invalid_input("conversation not found"))?;
        conversation
            .messages
            .push(crate::conversation::StoredMessage {
                message_id: message_id.clone(),
                app_message_id: Some(message_id.clone()),
                mls_ciphertext_sha256: None,
                sender_user_id: Some(sender_user_id),
                sender_device_id,
                recipient_device_id,
                message_type: MessageType::MlsApplication,
                created_at,
                plaintext: None,
                storage_refs: Vec::new(),
                delivery_state: Some(crate::conversation::StoredMessageDeliveryState::Sending),
                message_request_id: None,
            });
        conversation.last_message_type = Some(MessageType::MlsApplication);
        self.merge_with_transport_flush(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![persist_effect(
                &self.state,
                std::iter::once(PersistOp::SaveConversation {
                    conversation_id: conversation_id.clone(),
                })
                .chain(
                    task_ids
                        .iter()
                        .cloned()
                        .map(|task_id| PersistOp::SavePendingBlobTransfer { task_id }),
                )
                .collect(),
            )],
            view_model: Some(CoreViewModel {
                messages: vec![MessageSummary {
                    conversation_id,
                    message_id,
                    message_type: MessageType::MlsApplication,
                }],
                ..CoreViewModel::default()
            }),
        })
    }

    pub(super) fn download_attachment(
        &mut self,
        conversation_id: String,
        message_id: String,
        reference: String,
        destination: String,
    ) -> CoreResult<CoreOutput> {
        let blob_descriptor =
            self.resolve_attachment_descriptor(&conversation_id, &message_id, &reference)?;
        let task_id = attachment_download_task_id(&message_id, &reference, &destination);
        self.state.pending_blob_downloads.insert(
            task_id.clone(),
            PendingBlobDownload {
                task_id: task_id.clone(),
                conversation_id,
                message_id,
                reference,
                destination_id: destination,
                blob_descriptor,
                retries: 0,
                in_flight: false,
            },
        );
        Ok(merge_outputs(
            CoreOutput {
                state_update: CoreStateUpdate {
                    messages_changed: true,
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(
                    &self.state,
                    vec![PersistOp::SavePendingBlobTransfer { task_id }],
                )],
                view_model: None,
            },
            self.flush_pending_transport()?,
        ))
    }

    pub fn resolve_attachment_descriptor(
        &self,
        conversation_id: &str,
        message_id: &str,
        reference: &str,
    ) -> CoreResult<EncryptedBlobDescriptor> {
        let payload_metadata =
            self.attachment_payload_metadata_json(conversation_id, message_id)?;
        let payload_metadata: AttachmentPayloadMetadata = serde_json::from_str(&payload_metadata)
            .map_err(|error| {
            CoreError::invalid_input(format!(
                "failed to decode attachment payload metadata: {error}"
            ))
        })?;
        if payload_metadata.version != 2 {
            return Err(CoreError::invalid_input(
                "unsupported attachment manifest version",
            ));
        }
        let mut blob_descriptor = if payload_metadata.original.object_ref == reference {
            payload_metadata.original.clone()
        } else {
            payload_metadata
                .preview
                .as_ref()
                .filter(|preview| preview.object_ref == reference)
                .cloned()
                .ok_or_else(|| {
                    CoreError::invalid_input("attachment reference is not present in manifest")
                })?
        };
        let expected_origin =
            self.expected_attachment_storage_origin(&conversation_id, &message_id)?;
        let manifest_origin = normalize_storage_origin(&blob_descriptor.storage_origin)?;
        if manifest_origin != expected_origin {
            return Err(CoreError::invalid_input(
                "attachment storage origin does not match the expected host",
            ));
        }
        blob_descriptor.storage_origin = manifest_origin;
        Ok(blob_descriptor)
    }

    pub(super) fn attachment_payload_metadata_json(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> CoreResult<String> {
        self.state
            .conversations
            .get(conversation_id)
            .and_then(|state| {
                state.messages.iter().find(|message| {
                    message.message_id == message_id
                        || message.app_message_id.as_deref() == Some(message_id)
                })
            })
            .and_then(|message| message.plaintext.as_deref())
            .or_else(|| {
                self.state
                    .pending_outbox
                    .iter()
                    .find(|item| {
                        self.conversation_id_for_lane(&item.envelope.lane)
                            .as_deref()
                            == Some(conversation_id)
                            && (item.envelope.mid == message_id
                                || item.app_message_id.as_deref() == Some(message_id))
                    })
                    .and_then(|item| item.plaintext_cache.as_deref())
            })
            .or_else(|| {
                self.state
                    .pending_group_outbox
                    .iter()
                    .find(|item| {
                        item.envelope.conversation_id == conversation_id
                            && item.envelope.message_id == message_id
                    })
                    .and_then(|item| item.plaintext_cache.as_deref())
            })
            .ok_or_else(|| CoreError::invalid_input("attachment metadata is missing"))
            .map(str::to_string)
    }

    fn local_storage_origin(&self) -> CoreResult<String> {
        let deployment = self
            .state
            .deployment_bundle
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("deployment bundle is missing"))?;
        normalize_storage_origin(
            deployment
                .storage_base_info
                .base_url
                .as_deref()
                .unwrap_or(&deployment.inbox_http_endpoint),
        )
    }

    fn local_storage_prepare_endpoint(&self) -> CoreResult<String> {
        Ok(format!(
            "{}/v1/storage/prepare-upload",
            self.local_storage_origin()?
        ))
    }

    fn direct_peer_user_id(&self, conversation_id: &str) -> CoreResult<String> {
        self.state
            .conversations
            .get(conversation_id)
            .map(|conversation| conversation.peer_user_id.clone())
            .ok_or_else(|| CoreError::invalid_state("conversation is unknown"))
    }

    /// The lane the recipient admits us on. Missing means we were never
    /// admitted, which is a hard error rather than a silent fallback: a
    /// fabricated lane would be refused by the recipient's runtime anyway, and
    /// only after the bytes had been encrypted and a request made.
    fn direct_outbound_lane(&self, conversation_id: &str) -> CoreResult<String> {
        self.state
            .conversations
            .get(conversation_id)
            .and_then(|conversation| conversation.lanes.as_ref())
            .map(|lanes| lanes.outbound_lane.clone())
            .ok_or_else(|| CoreError::invalid_state("conversation has no outbound lane"))
    }

    /// Which runtime holds this attachment, resolved only from authenticated
    /// local state. The manifest origin must agree before any request is made.
    ///
    /// Ownership follows the *recipient*, not the author. A 1:1 payload sits
    /// in the storage of whoever receives it: mine when the peer sent it, the
    /// peer's when I did. Group payloads keep the old rule and stay with their
    /// uploader, because a group message has many recipients and "the
    /// recipient's storage" names none of them.
    ///
    /// This is what keeps the sender's infrastructure out of the receiver's
    /// fetch, and what stops a payload expiring under a retention policy the
    /// receiver does not set.
    fn expected_attachment_storage_origin(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> CoreResult<String> {
        let is_direct = self
            .state
            .conversations
            .get(conversation_id)
            .map(|conversation| conversation.conversation.kind == ConversationKind::Direct)
            .unwrap_or(false);

        let local_identity = self
            .state
            .local_identity
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity is missing"))?;
        let local_user_id = &local_identity.user_identity.user_id;
        let local_device_id = &local_identity.device_identity.device_id;

        let pending_is_local = self.state.pending_outbox.iter().any(|item| {
            self.conversation_id_for_lane(&item.envelope.lane)
                .as_deref()
                == Some(conversation_id)
                && (item.envelope.mid == message_id
                    || item.app_message_id.as_deref() == Some(message_id))
        }) || self.state.pending_group_outbox.iter().any(|item| {
            item.envelope.conversation_id == conversation_id
                && item.envelope.message_id == message_id
        });

        let authored_locally = pending_is_local
            || self
                .state
                .conversations
                .get(conversation_id)
                .and_then(|conversation| {
                    conversation.messages.iter().find(|message| {
                        message.message_id == message_id
                            || message.app_message_id.as_deref() == Some(message_id)
                    })
                })
                .map(|message| {
                    message.sender_user_id.as_deref() == Some(local_user_id)
                        || message.sender_device_id == *local_device_id
                })
                .unwrap_or(false);

        if is_direct {
            // The recipient hosts. Mine to send means the peer receives it.
            if authored_locally {
                let peer_user_id = self
                    .state
                    .conversations
                    .get(conversation_id)
                    .map(|conversation| conversation.peer_user_id.clone())
                    .ok_or_else(|| CoreError::invalid_input("attachment message is missing"))?;
                return self.contact_storage_origin(&peer_user_id);
            }
            return self.local_storage_origin();
        }

        // Group: the uploader hosts, so the origin follows authorship.
        if authored_locally {
            return self.local_storage_origin();
        }
        let author_user_id = self
            .state
            .conversations
            .get(conversation_id)
            .and_then(|conversation| {
                conversation.messages.iter().find(|message| {
                    message.message_id == message_id
                        || message.app_message_id.as_deref() == Some(message_id)
                })
            })
            .and_then(|message| message.sender_user_id.clone())
            .ok_or_else(|| CoreError::invalid_state("attachment sender identity is unavailable"))?;
        self.contact_storage_origin(&author_user_id)
    }

    /// The storage origin a contact publishes in its signed bundle.
    fn contact_storage_origin(&self, user_id: &str) -> CoreResult<String> {
        let storage_origin = self
            .state
            .contacts
            .get(user_id)
            .and_then(|contact| contact.bundle.storage_profile.as_ref())
            .and_then(|profile| profile.base_url.as_deref())
            .ok_or_else(|| {
                CoreError::invalid_state("attachment peer storage profile is unavailable")
            })?;
        normalize_storage_origin(storage_origin)
    }

    pub(super) fn sync_inbox(
        &mut self,
        device_id: String,
        reason: Option<String>,
    ) -> CoreResult<CoreOutput> {
        if device_id.trim().is_empty() {
            return Err(CoreError::invalid_input("device_id must not be empty"));
        }
        if is_previous_inbox_key(&device_id) {
            return self.drain_previous_inbox();
        }

        // Check if deployment_bundle exists - if not, skip sync gracefully
        let deployment = match self.state.deployment_bundle.as_ref() {
            Some(d) => d,
            None => {
                // No deployment configured - return empty output without error
                // This happens when profile hasn't been deployed to Cloudflare yet
                return Ok(CoreOutput::default());
            }
        };

        let inbox_websocket_endpoint = deployment.inbox_websocket_endpoint.clone();
        let inbox_http_endpoint = deployment.inbox_http_endpoint.clone();
        let auth = self.device_runtime_auth_requirement()?;
        let retry_reset_ops = if Self::should_reset_pending_direct_transport(reason.as_deref()) {
            self.reset_pending_direct_transport_for_retry(&device_id)
        } else {
            Vec::new()
        };
        let sync_state = self
            .state
            .sync_states
            .entry(device_id.clone())
            .or_insert_with(|| SyncEngine::new_device_state(&device_id));
        let last_acked_seq = sync_state.checkpoint.last_acked_seq;
        for context in self.state.recovery_contexts.values_mut() {
            if context.phase == RecoveryPhase::WaitingForSync {
                context.phase = RecoveryPhase::WaitingForPendingReplay;
                context.attempt_count = context.attempt_count.saturating_add(1);
            }
        }
        self.state
            .realtime_sessions
            .entry(device_id.clone())
            .or_default();
        let request_id = self.next_request_id(&format!("get_head:{device_id}"));
        self.state.pending_requests.insert(
            request_id.clone(),
            PendingRequest::GetHead {
                device_id: device_id.clone(),
            },
        );
        let sync_output = CoreOutput {
            state_update: CoreStateUpdate {
                checkpoints_changed: true,
                system_statuses_changed: vec![SystemStatus::SyncInProgress],
                ..CoreStateUpdate::default()
            },
            effects: vec![
                CoreEffect::OpenRealtimeConnection {
                    connection: RealtimeConnectionEffect {
                        subscription: RealtimeSubscriptionRequest {
                            device_id: device_id.clone(),
                            endpoint: inbox_websocket_endpoint,
                            last_acked_seq,
                            headers: BTreeMap::new(),
                            auth: Some(auth.clone()),
                        },
                    },
                },
                CoreEffect::ExecuteHttpRequest {
                    request: HttpRequestEffect {
                        request_id,
                        method: HttpMethod::Get,
                        url: format!(
                            "{}/v1/inbox/{}/head",
                            inbox_http_endpoint.trim_end_matches('/'),
                            device_id
                        ),
                        headers: BTreeMap::new(),
                        auth: Some(auth.clone()),
                        body: None,
                    },
                },
                CoreEffect::PersistState {
                    persist: PersistStateEffect {
                        mutations: vec![],
                        ops: vec![PersistOp::SaveSyncState {
                            device_id: device_id.clone(),
                        }],
                        snapshot: Some(build_persistence_snapshot(&self.state)),
                    },
                },
            ],
            view_model: None,
        };
        // Nothing to retransmit here any more: a PCS rotation is an ordinary
        // outbox envelope with ordinary retry, not a handshake this path had
        // to re-offer. A host left behind by a move is read at each sync too.
        let sync_output = merge_outputs(sync_output, self.drain_previous_inbox()?);
        if retry_reset_ops.is_empty() {
            return Ok(sync_output);
        }
        let extra = merge_outputs(
            CoreOutput {
                state_update: CoreStateUpdate {
                    checkpoints_changed: true,
                    messages_changed: true,
                    system_statuses_changed: vec![SystemStatus::SyncInProgress],
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(&self.state, retry_reset_ops)],
                view_model: None,
            },
            self.flush_pending_transport()?,
        );
        Ok(merge_outputs(extra, sync_output))
    }

    pub(super) fn next_request_id(&mut self, prefix: &str) -> String {
        self.state.request_nonce = self.state.request_nonce.saturating_add(1);
        format!("{prefix}:{}", self.state.request_nonce)
    }

    pub(super) fn next_message_nonce(&mut self) -> u64 {
        self.state.message_nonce = self.state.message_nonce.saturating_add(1);
        self.state.message_nonce
    }

    pub(super) fn device_runtime_auth_requirement(&self) -> CoreResult<TransportAuthRequirement> {
        let deployment = self
            .state
            .deployment_bundle
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("deployment bundle is not initialized"))?;
        Ok(TransportAuthRequirement::DeviceRuntime {
            runtime_id: deployment.runtime_id.clone(),
            device_id: self.local_device_id_required()?,
        })
    }

    pub(super) fn local_device_id_required(&self) -> CoreResult<String> {
        self.state
            .local_identity
            .as_ref()
            .map(|identity| identity.device_identity.device_id.clone())
            .ok_or_else(|| CoreError::invalid_state("local identity is not initialized"))
    }

    pub(super) fn inbox_management_endpoint(&self, suffix: &str) -> CoreResult<String> {
        let deployment = self
            .state
            .deployment_bundle
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("deployment bundle is not initialized"))?;
        let device_id = self.local_device_id_required()?;
        Ok(format!(
            "{}/v1/inbox/{}/{}",
            deployment.inbox_http_endpoint.trim_end_matches('/'),
            urlencoding::encode(&device_id),
            suffix.trim_start_matches('/')
        ))
    }

    /// Where a 1:1 payload goes: the recipient's own storage, reached through
    /// the recipient's inbox.
    ///
    /// Derived from the append capability's own endpoint rather than rebuilt
    /// from parts, because that endpoint is the one the recipient signed. The
    /// upload is admitted on the same lane and charged against the same quota
    /// as the envelope that will reference it, so it belongs on the same
    /// runtime and the same Durable Object.
    pub(super) fn peer_blob_upload_endpoint(&self, peer_user_id: &str) -> CoreResult<String> {
        let bundle = self.direct_peer_contact_bundle(peer_user_id)?;
        let capability = bundle
            .devices
            .iter()
            .filter(|device| device.status == DeviceStatusKind::Active)
            .find_map(|device| device.inbox_append_capability.as_ref())
            .ok_or_else(|| {
                CoreError::invalid_state("recipient inbox append capability is unavailable")
            })?;
        let endpoint = capability
            .endpoint
            .strip_suffix("/messages")
            .ok_or_else(|| {
                CoreError::invalid_input("recipient append endpoint has an unexpected shape")
            })?;
        Ok(format!("{endpoint}/blob-upload"))
    }

    pub(super) fn local_device_status_document(&self) -> CoreResult<DeviceStatusDocument> {
        let bundle = self
            .state
            .local_bundle
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("local identity bundle is unavailable"))?;
        Ok(DeviceStatusDocument {
            version: crate::model::CURRENT_MODEL_VERSION.to_string(),
            user_id: bundle.user_id.clone(),
            updated_at: bundle.updated_at,
            devices: bundle
                .devices
                .iter()
                .map(|device| DeviceStatusRecord {
                    version: crate::model::CURRENT_MODEL_VERSION.to_string(),
                    user_id: bundle.user_id.clone(),
                    device_id: device.device_id.clone(),
                    status: device.status,
                    updated_at: bundle.updated_at,
                })
                .collect(),
        })
    }

    pub(super) fn local_shared_state_publish_effects(&self) -> CoreResult<Vec<CoreEffect>> {
        let mut effects = Vec::new();
        let Some(bundle) = self.state.local_bundle.as_ref() else {
            return Ok(effects);
        };
        let auth = self.device_runtime_auth_requirement()?;
        if let Some(reference) = bundle.identity_bundle_ref.clone() {
            effects.push(CoreEffect::PublishSharedState {
                publish: PublishSharedStateRequest {
                    operation_id: Some(format!(
                        "identity_publication:{}",
                        bundle.publication_revision
                    )),
                    reference,
                    document_kind: SharedStateDocumentKind::IdentityBundle,
                    body: serde_json::to_string(bundle).map_err(|error| {
                        CoreError::invalid_input(format!(
                            "failed to encode local identity bundle: {error}"
                        ))
                    })?,
                    headers: BTreeMap::new(),
                    auth: Some(auth.clone()),
                },
            });
        }
        if let Some(reference) = bundle.device_status_ref.clone() {
            let document = self.local_device_status_document()?;
            effects.push(CoreEffect::PublishSharedState {
                publish: PublishSharedStateRequest {
                    operation_id: Some(format!("device_status:{}", bundle.publication_revision)),
                    reference,
                    document_kind: SharedStateDocumentKind::DeviceStatus,
                    body: serde_json::to_string(&document).map_err(|error| {
                        CoreError::invalid_input(format!(
                            "failed to encode local device status document: {error}"
                        ))
                    })?,
                    headers: BTreeMap::new(),
                    auth: Some(auth),
                },
            });
        }
        Ok(effects)
    }

    pub(super) fn identity_bundle_publish_effect(
        &self,
        bundle: &IdentityBundle,
        operation_id: String,
        expected_etag: Option<&str>,
    ) -> CoreResult<CoreEffect> {
        let reference = bundle.identity_bundle_ref.clone().ok_or_else(|| {
            CoreError::invalid_state("local identity bundle reference is unavailable")
        })?;
        let mut headers = BTreeMap::new();
        if let Some(etag) = expected_etag {
            headers.insert("If-Match".into(), etag.into());
        }
        Ok(CoreEffect::PublishSharedState {
            publish: PublishSharedStateRequest {
                operation_id: Some(operation_id),
                reference,
                document_kind: SharedStateDocumentKind::IdentityBundle,
                body: serde_json::to_string(bundle).map_err(|error| {
                    CoreError::invalid_input(format!(
                        "failed to encode local identity bundle: {error}"
                    ))
                })?,
                headers,
                auth: Some(self.device_runtime_auth_requirement()?),
            },
        })
    }

    pub(super) fn list_message_requests(&mut self) -> CoreResult<CoreOutput> {
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects: vec![CoreEffect::FetchMessageRequests {
                fetch: FetchMessageRequestsRequest {
                    device_id: self.local_device_id_required()?,
                    endpoint: self.inbox_management_endpoint("message-requests")?,
                    headers: BTreeMap::new(),
                    auth: Some(self.device_runtime_auth_requirement()?),
                },
            }],
            view_model: None,
        })
    }

    pub(super) fn act_on_message_request(
        &mut self,
        request_id: String,
        action: MessageRequestAction,
    ) -> CoreResult<CoreOutput> {
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects: vec![CoreEffect::ActOnMessageRequest {
                action: MessageRequestActionRequest {
                    device_id: self.local_device_id_required()?,
                    request_id,
                    action,
                    endpoint: self.inbox_management_endpoint("message-requests")?,
                    headers: BTreeMap::new(),
                    auth: Some(self.device_runtime_auth_requirement()?),
                },
            }],
            view_model: None,
        })
    }

    pub(super) fn revoke_contact_lanes_bulk(
        &mut self,
        user_ids: Vec<String>,
    ) -> CoreResult<CoreOutput> {
        let mut output = CoreOutput::default();
        for user_id in user_ids {
            output = merge_outputs(output, self.revoke_contact_lanes(user_id)?);
        }
        Ok(output)
    }

    pub(super) fn handle_realtime_event(
        &mut self,
        device_id: String,
        event: RealtimeEvent,
    ) -> CoreResult<CoreOutput> {
        match event {
            RealtimeEvent::HeadUpdated { seq } => {
                let sync_state = self
                    .state
                    .sync_states
                    .entry(device_id.clone())
                    .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                SyncEngine::register_head(sync_state, seq);
                self.state
                    .realtime_sessions
                    .entry(device_id.clone())
                    .or_default()
                    .last_known_seq = seq;
                if let Some(decision) = SyncEngine::next_fetch(sync_state) {
                    self.issue_fetch(device_id, decision)
                } else {
                    Ok(CoreOutput::default())
                }
            }
            RealtimeEvent::InboxRecordAvailable { seq, record } => {
                if let Some(record) = record {
                    if record.seq != seq {
                        let sync_state = self
                            .state
                            .sync_states
                            .entry(device_id.clone())
                            .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                        SyncEngine::register_head(sync_state, seq.max(record.seq));
                        if let Some(decision) = SyncEngine::next_fetch(sync_state) {
                            return self.issue_fetch(device_id, decision);
                        }
                    }
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::register_head(sync_state, seq);
                    self.handle_inbox_records(device_id, vec![record], seq)
                } else {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::register_head(sync_state, seq);
                    if let Some(decision) = SyncEngine::next_fetch(sync_state) {
                        self.issue_fetch(device_id, decision)
                    } else {
                        Ok(CoreOutput::default())
                    }
                }
            }
            RealtimeEvent::MessageRequestChanged { .. } => self.list_message_requests(),
            _ => Ok(CoreOutput::default()),
        }
    }

    pub(super) fn handle_timer(&mut self, timer_id: String) -> CoreResult<CoreOutput> {
        if timer_id == "credential_maintenance" {
            return self.maintain_local_credentials(current_unix_millis(self.state.message_nonce));
        }
        if let Some(device_id) = timer_id.strip_prefix("sync:") {
            return self.sync_inbox(device_id.to_string(), None);
        }
        if let Some(group_id) = timer_id.strip_prefix("group_sync:") {
            return self.sync_group_outbox(group_id.to_string(), None);
        }
        if let Some(user_id) = timer_id.strip_prefix("refresh_identity:") {
            let has_pending_recovery = self
                .affected_conversations_for_peer(user_id)
                .into_iter()
                .any(|conversation_id| {
                    self.state
                        .recovery_contexts
                        .get(&conversation_id)
                        .map(|context| context.phase == RecoveryPhase::WaitingForIdentityRefresh)
                        .unwrap_or(false)
                });
            if !has_pending_recovery {
                return Ok(CoreOutput::default());
            }
            return self.refresh_identity_state(user_id.to_string());
        }
        if let Some(message_id) = timer_id.strip_prefix("retry_append:") {
            if let Some(item) = self
                .state
                .pending_outbox
                .iter_mut()
                .find(|item| item.envelope.mid == message_id)
            {
                item.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(message_id) = timer_id.strip_prefix("retry_group_append:") {
            if let Some(item) = self
                .state
                .pending_group_outbox
                .iter_mut()
                .find(|item| item.envelope.message_id == message_id)
            {
                item.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(transition_id) = timer_id.strip_prefix("retry_group_transition:") {
            for item in &mut self.state.pending_group_outbox {
                if item
                    .envelope
                    .membership_proof
                    .as_ref()
                    .is_some_and(|proof| {
                        format!("group-transition:{}", proof.control_message_id) == transition_id
                    })
                {
                    item.in_flight = false;
                }
            }
            return self.flush_pending_transport();
        }
        if let Some(lane) = timer_id.strip_prefix("retry_register_lane:") {
            if self.is_current_inbound_lane(lane) {
                return self.register_accepted_lane(lane.to_string());
            }
            return Ok(CoreOutput::default());
        }
        if let Some(device_id) = timer_id.strip_prefix("retry_ack:") {
            if let Some(ack) = self.state.pending_acks.get_mut(device_id) {
                ack.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(task_id) = timer_id.strip_prefix("retry_blob_upload:") {
            if let Some(task) = self.state.pending_blob_uploads.get_mut(task_id) {
                task.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(task_id) = timer_id.strip_prefix("retry_blob_download:") {
            if let Some(task) = self.state.pending_blob_downloads.get_mut(task_id) {
                task.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(task_id) = timer_id.strip_prefix("retry_blob_delete:") {
            if let Some(task) = self.state.pending_blob_deletions.get_mut(task_id) {
                task.in_flight = false;
            }
            return self.flush_pending_transport();
        }
        if let Some(key) = timer_id.strip_prefix(WELCOME_PICKUP_RETRY_TIMER_PREFIX) {
            if let Some(pending) = self.state.pending_welcome_pickups.get(key).cloned() {
                if self.state.group_states.contains_key(&pending.group_id)
                    || pending.retries >= MAX_TRANSPORT_RETRIES
                {
                    return Ok(CoreOutput::default());
                }
                return Ok(CoreOutput {
                    state_update: CoreStateUpdate {
                        system_statuses_changed: vec![SystemStatus::SyncInProgress],
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![CoreEffect::FetchWelcomePickup {
                        fetch: FetchWelcomePickupRequest {
                            descriptor: pending.descriptor,
                            headers: BTreeMap::new(),
                        },
                    }],
                    view_model: None,
                });
            }
        }
        Ok(CoreOutput::default())
    }

    pub(super) fn merge_with_transport_flush(
        &mut self,
        output: CoreOutput,
    ) -> CoreResult<CoreOutput> {
        Ok(merge_outputs(output, self.flush_pending_transport()?))
    }

    pub(super) fn flush_pending_transport(&mut self) -> CoreResult<CoreOutput> {
        let mut output = CoreOutput::default();
        output = merge_outputs(output, self.flush_outbox()?);
        output = merge_outputs(output, self.flush_group_outbox()?);
        output = merge_outputs(output, self.flush_group_seals()?);
        output = merge_outputs(output, self.flush_pending_acks()?);
        output = merge_outputs(output, self.flush_blob_uploads()?);
        output = merge_outputs(output, self.flush_blob_downloads()?);
        output = merge_outputs(output, self.flush_blob_deletions()?);
        Ok(output)
    }

    /// Appends reach a peer's inbox in the order they were queued, one lane at
    /// a time: only the oldest queued item of each lane is ever sent. The
    /// inbox stores records in arrival order and the peer can open a frame
    /// only after the commit before it, so an append that overtook an earlier
    /// one still waiting for a retry would land ahead of the key it needs.
    /// The peer could only quarantine it, and a bounded quarantine loses it.
    pub(super) fn flush_outbox(&mut self) -> CoreResult<CoreOutput> {
        // An envelope whose lane no conversation uses any more was in flight
        // when its peer announced a new one: it goes to the peer's lane now.
        for index in 0..self.state.pending_outbox.len() {
            let item = &self.state.pending_outbox[index];
            if item.in_flight || self.conversation_id_for_lane(&item.envelope.lane).is_some() {
                continue;
            }
            if let Some(lane) = self.outbound_lane_for_peer(&item.peer_user_id) {
                self.state.pending_outbox[index].envelope.lane = lane;
            }
        }
        let mut effects = Vec::new();
        let mut lanes_ahead = BTreeSet::new();
        for index in 0..self.state.pending_outbox.len() {
            if !lanes_ahead.insert(self.state.pending_outbox[index].envelope.lane.clone()) {
                continue;
            }
            if self.state.pending_outbox[index].in_flight
                || self.state.pending_outbox[index].retries >= MAX_TRANSPORT_RETRIES
            {
                continue;
            }
            let item = self.state.pending_outbox[index].clone();
            if self
                .conversation_id_for_lane(&item.envelope.lane)
                .is_some_and(|conversation_id| self.conversation_is_compromised(&conversation_id))
                || self.outbox_item_is_held(&item)
            {
                continue;
            }
            let request = self.build_append_request(&item)?;
            self.state.pending_outbox[index].in_flight = true;
            effects.push(CoreEffect::ExecuteHttpRequest { request });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: !effects.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn flush_group_outbox(&mut self) -> CoreResult<CoreOutput> {
        if self.require_group_authorization_v2().is_err() {
            return Ok(CoreOutput::default());
        }
        let mut effects = Vec::new();
        let mut bundled_message_ids = BTreeSet::new();

        let proofs: Vec<GroupMembershipProof> = self
            .state
            .pending_group_outbox
            .iter()
            .filter(|item| !item.in_flight && item.retries < MAX_TRANSPORT_RETRIES)
            .filter_map(|item| item.envelope.membership_proof.clone())
            .fold(
                BTreeMap::<String, GroupMembershipProof>::new(),
                |mut proofs, proof| {
                    proofs
                        .entry(proof.control_message_id.clone())
                        .or_insert(proof);
                    proofs
                },
            )
            .into_values()
            .collect();

        for proof in proofs {
            let mut indexes = Vec::new();
            for (index, item) in self.state.pending_group_outbox.iter().enumerate() {
                if item.in_flight || item.retries >= MAX_TRANSPORT_RETRIES {
                    continue;
                }
                if item.envelope.membership_proof.as_ref() == Some(&proof)
                    && (item.envelope.message_id == proof.commit_message_id
                        || item.envelope.message_id == proof.control_message_id
                        || proof.state_event_message_id.as_ref() == Some(&item.envelope.message_id))
                {
                    indexes.push(index);
                }
            }
            let has_control = indexes.iter().any(|index| {
                self.state.pending_group_outbox[*index].envelope.message_id
                    == proof.control_message_id
            });
            let commit_is_new =
                proof.previous_commit_message_id.as_ref() != Some(&proof.commit_message_id);
            let has_commit = indexes.iter().any(|index| {
                self.state.pending_group_outbox[*index].envelope.message_id
                    == proof.commit_message_id
            });
            if !has_control || (commit_is_new && !has_commit) {
                continue;
            }
            let group_id = self.state.pending_group_outbox[indexes[0]]
                .envelope
                .group_id
                .clone();
            let transition_id = format!("group-transition:{}", proof.control_message_id);
            let group_state = self
                .state
                .group_states
                .get(&group_id)
                .ok_or_else(|| CoreError::invalid_input("group does not exist"))?
                .clone();
            if group_state.consistency_state == GroupConsistencyState::BlockedNeedsRebuild {
                continue;
            }
            let Some(pending_transition) = group_state
                .pending_group_transition
                .as_ref()
                .filter(|pending| pending.transition_id == transition_id)
            else {
                // Membership envelopes without a persisted semantic intent are
                // legacy partial transitions.  They must be reconciled, never
                // replayed one record at a time.
                if let Some(state) = self.state.group_states.get_mut(&group_id) {
                    state.consistency_state = GroupConsistencyState::Reconciling;
                }
                continue;
            };
            let Some(operation) = pending_transition.intent.operation().cloned() else {
                if let Some(state) = self.state.group_states.get_mut(&group_id) {
                    state.consistency_state = GroupConsistencyState::Reconciling;
                }
                continue;
            };
            if matches!(
                pending_transition.stage,
                PendingGroupTransitionStage::AwaitingAuthorizationBootstrap
                    | PendingGroupTransitionStage::ReconcilingAfterConflict
            ) {
                continue;
            }
            let request_binding = pending_transition.intent.request_binding().cloned();
            let role = group_state.local_role.unwrap_or(GroupRole::Member);
            let mut envelopes = Vec::new();
            for index in &indexes {
                let item = &mut self.state.pending_group_outbox[*index];
                item.in_flight = true;
                let mut envelope = item.envelope.clone();
                envelope.transition_id = Some(transition_id.clone());
                bundled_message_ids.insert(envelope.message_id.clone());
                envelopes.push(envelope);
            }
            if let Some(state) = self.state.group_states.get_mut(&group_id) {
                if let Some(pending) = state.pending_group_transition.as_mut() {
                    if pending.transition_id == transition_id {
                        pending.stage = PendingGroupTransitionStage::Submitting;
                    }
                }
            }
            envelopes.sort_by_key(|envelope| {
                if envelope.message_id == proof.commit_message_id {
                    0
                } else {
                    1
                }
            });
            effects.push(CoreEffect::AppendGroupTransition {
                append: AppendGroupTransitionRequest {
                    version: crate::model::CURRENT_MODEL_VERSION.to_string(),
                    group_id: group_id.clone(),
                    transition_id,
                    operation,
                    request_binding,
                    expected_previous_roster_version: proof.previous_roster_version,
                    expected_previous_commit_message_id: proof.previous_commit_message_id.clone(),
                    envelopes,
                    authorization_update: self.group_authorization_update(&group_id)?,
                    capability: self.group_capability(&group_id, role)?,
                },
            });
        }

        for index in 0..self.state.pending_group_outbox.len() {
            if self.state.pending_group_outbox[index].in_flight
                || self.state.pending_group_outbox[index].retries >= MAX_TRANSPORT_RETRIES
                || bundled_message_ids
                    .contains(&self.state.pending_group_outbox[index].envelope.message_id)
            {
                continue;
            }
            let item = self.state.pending_group_outbox[index].clone();
            if item.envelope.membership_proof.is_some() {
                continue;
            }
            // The server derives the effective role from its authorization manifest.
            // Keep the queued role only as a signing hint for operations such as a
            // self-leave, where local state is intentionally deactivated before the
            // request is dispatched; the queued signature itself is never reused.
            let role = self.local_group_role(&item.envelope.group_id)?;
            let fresh_capability = self.group_capability(&item.envelope.group_id, role)?;
            let authorization_update = item
                .envelope
                .membership_proof
                .as_ref()
                .map(|_| self.group_authorization_update(&item.envelope.group_id))
                .transpose()?;
            self.state.pending_group_outbox[index].in_flight = true;
            let carries_membership_transition = item
                .envelope
                .membership_proof
                .as_ref()
                .is_some_and(|proof| {
                    proof.commit_message_id == item.envelope.message_id
                        || (proof.control_message_id == item.envelope.message_id
                            && proof.previous_commit_message_id.as_ref()
                                == Some(&proof.commit_message_id))
                });
            let expected_previous_roster_version = carries_membership_transition
                .then(|| {
                    item.envelope
                        .membership_proof
                        .as_ref()
                        .map(|proof| proof.previous_roster_version)
                })
                .flatten();
            let expected_previous_commit_message_id = carries_membership_transition
                .then(|| {
                    item.envelope
                        .membership_proof
                        .as_ref()
                        .and_then(|proof| proof.previous_commit_message_id.clone())
                })
                .flatten();
            effects.push(CoreEffect::AppendGroupEnvelope {
                append: AppendGroupEnvelopeRequest {
                    version: crate::model::CURRENT_MODEL_VERSION.to_string(),
                    group_id: item.envelope.group_id.clone(),
                    envelope: item.envelope,
                    capability: fresh_capability,
                    authorization_update,
                    expected_previous_roster_version,
                    expected_previous_commit_message_id,
                },
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: !effects.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn flush_group_seals(&mut self) -> CoreResult<CoreOutput> {
        let group_ids: Vec<String> = self.state.pending_group_seal.keys().cloned().collect();
        let mut effects = Vec::new();
        for group_id in group_ids {
            if self
                .state
                .pending_group_outbox
                .iter()
                .any(|item| item.envelope.group_id == group_id)
            {
                continue;
            }
            if let Some(request) = self.state.pending_group_seal.remove(&group_id) {
                effects.push(CoreEffect::SealGroupOutbox { seal: request });
            }
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects,
            view_model: None,
        })
    }

    pub(super) fn reset_pending_group_outbox_for_retry(&mut self, group_id: &str) -> Vec<String> {
        let mut reset_message_ids = Vec::new();
        for item in &mut self.state.pending_group_outbox {
            if item.envelope.group_id == group_id {
                item.in_flight = false;
                item.retries = 0;
                reset_message_ids.push(item.envelope.message_id.clone());
            }
        }
        reset_message_ids
    }

    pub(super) fn reset_pending_direct_transport_for_retry(
        &mut self,
        device_id: &str,
    ) -> Vec<PersistOp> {
        let mut persist_ops = Vec::new();
        for item in &mut self.state.pending_outbox {
            if !item.in_flight && item.retries >= MAX_TRANSPORT_RETRIES {
                item.retries = 0;
                item.identity_refresh_attempted = false;
                persist_ops.push(PersistOp::SaveOutgoingEnvelope {
                    message_id: item.envelope.mid.clone(),
                });
            }
        }
        if let Some(ack) = self.state.pending_acks.get_mut(device_id) {
            if !ack.in_flight && ack.retries >= MAX_TRANSPORT_RETRIES {
                ack.retries = 0;
                persist_ops.push(PersistOp::SavePendingAck {
                    device_id: device_id.to_string(),
                });
            }
        }
        for task in self.state.pending_blob_uploads.values_mut() {
            if !task.in_flight && task.retries >= MAX_TRANSPORT_RETRIES {
                task.retries = 0;
                persist_ops.push(PersistOp::SavePendingBlobTransfer {
                    task_id: task.task_id.clone(),
                });
            }
        }
        for task in self.state.pending_blob_downloads.values_mut() {
            if !task.in_flight && task.retries >= MAX_TRANSPORT_RETRIES {
                task.retries = 0;
                persist_ops.push(PersistOp::SavePendingBlobTransfer {
                    task_id: task.task_id.clone(),
                });
            }
        }
        persist_ops
    }

    pub(super) fn should_reset_pending_direct_transport(reason: Option<&str>) -> bool {
        reason.is_some_and(|reason| {
            matches!(
                reason,
                "startup"
                    | "manual"
                    | "manual_retry"
                    | "network_recovered"
                    | "runtime_upgraded"
                    | "retry_pending"
            )
        })
    }

    pub(super) fn flush_pending_acks(&mut self) -> CoreResult<CoreOutput> {
        let keys: Vec<String> = self.state.pending_acks.keys().cloned().collect();
        let mut effects = Vec::new();
        for device_id in keys {
            let Some(pending) = self.state.pending_acks.get(&device_id).cloned() else {
                continue;
            };
            if pending.in_flight || pending.retries >= MAX_TRANSPORT_RETRIES {
                continue;
            }
            let request = self.build_ack_request(&pending.ack)?;
            if let Some(entry) = self.state.pending_acks.get_mut(&device_id) {
                entry.in_flight = true;
            }
            effects.push(CoreEffect::ExecuteHttpRequest { request });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                checkpoints_changed: !effects.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn flush_blob_uploads(&mut self) -> CoreResult<CoreOutput> {
        let auth = self.device_runtime_auth_requirement()?;
        let keys: Vec<String> = self.state.pending_blob_uploads.keys().cloned().collect();
        let mut effects = Vec::new();
        for task_id in keys {
            let Some(task) = self.state.pending_blob_uploads.get(&task_id).cloned() else {
                continue;
            };
            if task.uploaded || task.in_flight || task.retries >= MAX_TRANSPORT_RETRIES {
                continue;
            }
            if task.blob_ciphertext.is_none() {
                log::info!(
                    target: "tapchat_attachment",
                    "attachment_transfer phase=dispatch action=read variant={}",
                    task.variant.as_str()
                );
                effects.push(CoreEffect::ReadAttachmentBytes {
                    read: ReadAttachmentBytesEffect {
                        task_id: task.task_id.clone(),
                        conversation_id: task.conversation_id.clone(),
                        attachment_id: task.source.attachment_id.clone(),
                    },
                });
            } else if let Some(prepared) = &task.prepared_upload {
                log::info!(
                    target: "tapchat_attachment",
                    "attachment_transfer phase=dispatch action=upload variant={}",
                    task.variant.as_str()
                );
                effects.push(CoreEffect::UploadBlob {
                    upload: BlobUploadRequest {
                        task_id: task.task_id.clone(),
                        conversation_id: task.conversation_id.clone(),
                        blob_ciphertext: task.blob_ciphertext.clone().unwrap_or_default(),
                        upload_target: prepared.upload_target.clone(),
                        upload_headers: prepared.upload_headers.clone(),
                        blob_ref: prepared.blob_ref.clone(),
                    },
                });
            } else {
                log::info!(
                    target: "tapchat_attachment",
                    "attachment_transfer phase=dispatch action=prepare variant={}",
                    task.variant.as_str()
                );
                let size_bytes = task
                    .blob_ciphertext
                    .as_ref()
                    .map(|bytes| bytes.len() as u64)
                    .unwrap_or(task.descriptor.size_bytes);
                // Group payloads stay on the sender's own runtime, authorized
                // as its owner. A 1:1 payload goes to the recipient's, on the
                // lane the recipient admits — the same credential the envelope
                // referencing it will use, so revoking the contact stops both.
                let upload = if task.group_id.is_some() {
                    PrepareBlobUploadRequest {
                        lane: None,
                        size_bytes,
                        endpoint: self.local_storage_prepare_endpoint()?,
                        headers: BTreeMap::new(),
                        auth: Some(auth.clone()),
                    }
                } else {
                    let peer_user_id = self.direct_peer_user_id(&task.conversation_id)?;
                    PrepareBlobUploadRequest {
                        lane: Some(self.direct_outbound_lane(&task.conversation_id)?),
                        size_bytes,
                        endpoint: self.peer_blob_upload_endpoint(&peer_user_id)?,
                        headers: BTreeMap::new(),
                        auth: None,
                    }
                };
                effects.push(CoreEffect::PrepareBlobUpload {
                    task_id: task.task_id.clone(),
                    upload,
                });
            }
            if let Some(entry) = self.state.pending_blob_uploads.get_mut(&task_id) {
                entry.in_flight = true;
            }
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: !effects.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn flush_blob_downloads(&mut self) -> CoreResult<CoreOutput> {
        let keys: Vec<String> = self.state.pending_blob_downloads.keys().cloned().collect();
        let mut effects = Vec::new();
        for task_id in keys {
            let Some(task) = self.state.pending_blob_downloads.get(&task_id).cloned() else {
                continue;
            };
            if task.in_flight || task.retries >= MAX_TRANSPORT_RETRIES {
                continue;
            }
            let base_url = normalize_storage_origin(&task.blob_descriptor.storage_origin)?;
            let capability = task.blob_descriptor.read_capability.clone();
            effects.push(CoreEffect::DownloadBlob {
                download: BlobDownloadRequest {
                    task_id: task.task_id.clone(),
                    conversation_id: task.conversation_id.clone(),
                    blob_ref: task.reference.clone(),
                    download_target: format!(
                        "{base_url}/v1/storage/blob/{}",
                        urlencoding::encode(&task.reference)
                    ),
                    download_headers: BTreeMap::from([(
                        "Authorization".into(),
                        format!("TapChat-Blob {capability}"),
                    )]),
                    auth: Some(TransportAuthRequirement::BlobCapability {
                        blob_ref: task.reference.clone(),
                        capability,
                    }),
                },
            });
            if let Some(entry) = self.state.pending_blob_downloads.get_mut(&task_id) {
                entry.in_flight = true;
            }
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: !effects.is_empty(),
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn flush_blob_deletions(&mut self) -> CoreResult<CoreOutput> {
        let keys = self
            .state
            .pending_blob_deletions
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let mut effects = Vec::new();
        for task_id in keys {
            let Some(task) = self.state.pending_blob_deletions.get(&task_id).cloned() else {
                continue;
            };
            if task.in_flight || task.retries >= MAX_TRANSPORT_RETRIES {
                continue;
            }
            effects.push(CoreEffect::DeleteBlob {
                delete: DeleteBlobRequest {
                    task_id: task.task_id.clone(),
                    blob_ref: task.blob_ref,
                    delete_target: task.delete_target,
                    delete_capability: task.delete_capability,
                },
            });
            if let Some(entry) = self.state.pending_blob_deletions.get_mut(&task_id) {
                entry.in_flight = true;
            }
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects,
            view_model: None,
        })
    }

    pub(super) fn handle_blob_deleted(&mut self, task_id: String) -> CoreResult<CoreOutput> {
        self.state.pending_blob_deletions.remove(&task_id);
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects: vec![persist_effect(
                &self.state,
                vec![PersistOp::DeletePendingBlobTransfer { task_id }],
            )],
            view_model: None,
        })
    }

    pub(super) fn handle_blob_delete_failed(
        &mut self,
        task_id: String,
        retryable: bool,
    ) -> CoreResult<CoreOutput> {
        let Some(task) = self.state.pending_blob_deletions.get_mut(&task_id) else {
            return Ok(CoreOutput::default());
        };
        task.in_flight = false;
        task.retries = task.retries.saturating_add(1);
        if !retryable {
            task.retries = MAX_TRANSPORT_RETRIES;
        }
        let retries = task.retries;
        let _ = task;
        let mut effects = vec![persist_effect(
            &self.state,
            vec![PersistOp::SavePendingBlobTransfer {
                task_id: task_id.clone(),
            }],
        )];
        if retries < MAX_TRANSPORT_RETRIES {
            let timer_id = format!("retry_blob_delete:{task_id}");
            effects.push(CoreEffect::ScheduleTimer {
                timer: TimerEffect {
                    delay_ms: retry_delay_ms(&timer_id, u32::from(retries)),
                    timer_id,
                },
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects,
            view_model: None,
        })
    }

    pub(super) fn build_append_request(
        &mut self,
        item: &PendingOutboxItem,
    ) -> CoreResult<HttpRequestEffect> {
        let device_profile = self
            .direct_peer_contact_bundle(&item.peer_user_id)?
            .devices
            .iter()
            .find(|device| device.device_id == item.envelope.recipient_device_id)
            .ok_or_else(|| CoreError::invalid_input("recipient device profile is missing"))?
            .clone();
        let request_id = self.next_request_id(&format!("append:{}", item.envelope.mid));
        self.state.pending_requests.insert(
            request_id.clone(),
            PendingRequest::AppendEnvelope {
                message_id: item.envelope.mid.clone(),
                peer_user_id: item.peer_user_id.clone(),
            },
        );
        let body = AppendEnvelopeRequest {
            version: crate::model::CURRENT_MODEL_VERSION.to_string(),
            recipient_device_id: item.envelope.recipient_device_id.clone(),
            envelope: item.envelope.clone(),
        };
        let mut headers = BTreeMap::new();
        let capability = device_profile
            .inbox_append_capability
            .as_ref()
            .filter(|capability| {
                capability.expires_at > current_unix_millis(self.state.message_nonce)
            })
            .ok_or_else(|| {
                CoreError::new(
                    "capability_expired",
                    "recipient inbox append capability is missing or expired",
                )
            })?;
        headers.insert(
            "Authorization".into(),
            format!("Bearer {}", capability.signature),
        );
        headers.insert(
            "X-Tapchat-Capability".into(),
            serde_json::to_string(capability).map_err(|error| {
                CoreError::invalid_input(format!("failed to encode append capability: {error}"))
            })?,
        );
        headers.insert("Content-Type".into(), "application/json".into());
        Ok(HttpRequestEffect {
            request_id,
            method: HttpMethod::Post,
            url: capability.endpoint.clone(),
            headers,
            auth: None,
            body: Some(serde_json::to_string(&body).map_err(|error| {
                CoreError::invalid_input(format!("failed to encode append request: {error}"))
            })?),
        })
    }

    pub(super) fn build_ack_request(&mut self, ack: &Ack) -> CoreResult<HttpRequestEffect> {
        let deployment = self
            .state
            .deployment_bundle
            .as_ref()
            .ok_or_else(|| CoreError::invalid_state("deployment bundle is not initialized"))?;
        let inbox_http_endpoint = deployment.inbox_http_endpoint.clone();
        let request_id = self.next_request_id(&format!("ack:{}", ack.device_id));
        self.state.pending_requests.insert(
            request_id.clone(),
            PendingRequest::Ack {
                device_id: ack.device_id.clone(),
                ack_seq: ack.ack_seq,
            },
        );
        let auth = self.device_runtime_auth_requirement()?;
        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".into(), "application/json".into());
        let request = AckRequest { ack: ack.clone() };
        Ok(HttpRequestEffect {
            request_id,
            method: HttpMethod::Post,
            url: format!(
                "{}/v1/inbox/{}/ack",
                inbox_http_endpoint.trim_end_matches('/'),
                ack.device_id
            ),
            headers,
            auth: Some(auth),
            body: Some(serde_json::to_string(&request).map_err(|error| {
                CoreError::invalid_input(format!("failed to encode ack request: {error}"))
            })?),
        })
    }

    pub(super) fn issue_fetch(
        &mut self,
        device_id: String,
        decision: SyncDecision,
    ) -> CoreResult<CoreOutput> {
        let route = self.inbox_route(&device_id)?;
        let limit = decision
            .to_seq
            .saturating_sub(decision.from_seq)
            .saturating_add(1)
            .max(1);
        let request_id = self.next_request_id(&format!("fetch:{device_id}"));
        self.state.pending_requests.insert(
            request_id.clone(),
            PendingRequest::FetchMessages {
                device_id: device_id.clone(),
                from_seq: decision.from_seq,
                limit,
            },
        );
        let fetch = FetchMessagesRequest {
            device_id: route.device_id.clone(),
            from_seq: decision.from_seq,
            limit,
        };
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                checkpoints_changed: true,
                system_statuses_changed: vec![SystemStatus::SyncInProgress],
                ..CoreStateUpdate::default()
            },
            effects: vec![CoreEffect::ExecuteHttpRequest {
                request: HttpRequestEffect {
                    request_id,
                    method: HttpMethod::Get,
                    url: format!(
                        "{}/v1/inbox/{}/messages?fromSeq={}&limit={}",
                        route.http_endpoint, fetch.device_id, fetch.from_seq, fetch.limit
                    ),
                    headers: BTreeMap::new(),
                    auth: Some(route.auth),
                    body: None,
                },
            }],
            view_model: None,
        })
    }

    pub(super) fn handle_http_response(
        &mut self,
        request_id: String,
        status: u16,
        body: Option<String>,
    ) -> CoreResult<CoreOutput> {
        let request = self
            .state
            .pending_requests
            .remove(&request_id)
            .ok_or_else(|| CoreError::invalid_input("unknown request_id"))?;
        if !(200..300).contains(&status) {
            return self.handle_unsuccessful_request(request, status, body);
        }
        match request {
            PendingRequest::GetHead { device_id } => {
                let head: GetHeadResult = serde_json::from_str(
                    body.as_deref().unwrap_or("{\"head_seq\":0}"),
                )
                .map_err(|error| {
                    CoreError::invalid_input(format!("failed to decode head response: {error}"))
                })?;
                let sync_state = self
                    .state
                    .sync_states
                    .entry(device_id.clone())
                    .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                SyncEngine::register_head(sync_state, head.head_seq);
                if let Some(decision) = SyncEngine::next_fetch(sync_state) {
                    self.issue_fetch(device_id, decision)
                } else if is_previous_inbox_key(&device_id) {
                    Ok(self.finish_previous_inbox_read(&device_id))
                } else {
                    Ok(CoreOutput::default())
                }
            }
            PendingRequest::FetchMessages { device_id, .. } => {
                let response: FetchMessagesResult = serde_json::from_str(
                    body.as_deref().unwrap_or("{\"to_seq\":0,\"records\":[]}"),
                )
                .map_err(|error| {
                    CoreError::invalid_input(format!("failed to decode fetch response: {error}"))
                })?;
                if is_previous_inbox_key(&device_id) {
                    self.skip_previous_inbox_floor(&device_id, response.history_floor_seq);
                    let read = self.handle_inbox_records(
                        device_id.clone(),
                        response.records,
                        response.to_seq,
                    )?;
                    return Ok(merge_outputs(read, self.finish_previous_inbox_read(&device_id)));
                }
                let floor =
                    self.handle_inbox_history_floor(device_id.clone(), response.history_floor_seq)?;
                Ok(merge_outputs(
                    floor,
                    self.handle_inbox_records(device_id, response.records, response.to_seq)?,
                ))
            }
            PendingRequest::AppendEnvelope {
                message_id,
                peer_user_id,
            } => {
                // A missing body is an HTTP-level failure and is reported as
                // one. The previous fallback fabricated a "not accepted"
                // response instead, which read as a disposition the inbox
                // never reports.
                let result: AppendEnvelopeResult =
                    match serde_json::from_str(body.as_deref().unwrap_or_default()) {
                        Ok(result) => result,
                        Err(error) => {
                            // The request is spent, so the envelope goes back
                            // in the queue: left in flight with nothing behind
                            // it, it would hold its lane for good. The inbox
                            // dedupes the resend on its mid.
                            if let Some(item) = self
                                .state
                                .pending_outbox
                                .iter_mut()
                                .find(|item| item.envelope.mid == message_id)
                            {
                                item.in_flight = false;
                            }
                            return Err(CoreError::invalid_input(format!(
                                "failed to decode append response: {error}"
                            )));
                        }
                    };
                let append_delivery = self.handle_append_delivery_result(&message_id, &result);
                let recover_conversation_id = self
                    .state
                    .pending_outbox
                    .iter()
                    .find(|item| item.envelope.mid == message_id)
                    .and_then(|item| self.conversation_id_for_lane(&item.envelope.lane));
                self.state
                    .pending_outbox
                    .retain(|item| item.envelope.mid != message_id);
                let mut persist_ops = vec![PersistOp::DeleteOutgoingEnvelope {
                    message_id: message_id.clone(),
                }];
                if let Some(conversation_id) = recover_conversation_id {
                    if self.try_complete_direct_recover(&conversation_id) {
                        persist_ops.push(PersistOp::SaveConversation {
                            conversation_id: conversation_id.clone(),
                        });
                        persist_ops.push(PersistOp::SaveMlsState { conversation_id });
                    }
                }
                if let Some(conversation_id) = append_delivery.saved_conversation_id {
                    persist_ops.push(PersistOp::SaveConversation { conversation_id });
                }
                if self.state.contacts.contains_key(&peer_user_id) {
                    persist_ops.push(PersistOp::SaveContact {
                        user_id: peer_user_id,
                    });
                }
                Ok(merge_outputs(
                    merge_outputs(
                        append_delivery.output,
                        CoreOutput {
                            state_update: CoreStateUpdate::default(),
                            effects: vec![persist_effect(&self.state, persist_ops)],
                            view_model: None,
                        },
                    ),
                    self.flush_pending_transport()?,
                ))
            }
            PendingRequest::ClaimKeyPackage {
                creation_id,
                user_id,
                device_id,
            } => self.handle_key_package_claimed(creation_id, user_id, device_id, body),
            PendingRequest::ReplenishKeyPackagePool => Ok(CoreOutput::default()),
            PendingRequest::KeyPackagePoolCount => self.handle_key_package_pool_count(body),
            PendingRequest::Ack { device_id, .. } => {
                let result: AckResult = serde_json::from_str(
                    body.as_deref()
                        .unwrap_or("{\"accepted\":false,\"ack_seq\":0}"),
                )
                .map_err(|error| {
                    CoreError::invalid_input(format!("failed to decode ack response: {error}"))
                })?;
                if !result.accepted {
                    return Err(CoreError::temporary_failure(
                        "ack response was not accepted",
                    ));
                }
                self.state.pending_acks.remove(&device_id);
                Ok(merge_outputs(
                    CoreOutput {
                        state_update: CoreStateUpdate {
                            checkpoints_changed: true,
                            ..CoreStateUpdate::default()
                        },
                        effects: vec![persist_effect(
                            &self.state,
                            vec![
                                PersistOp::DeletePendingAck {
                                    device_id: device_id.clone(),
                                },
                                PersistOp::SaveSyncState {
                                    device_id: device_id.clone(),
                                },
                            ],
                        )],
                        view_model: None,
                    },
                    self.flush_pending_transport()?,
                ))
            }
            PendingRequest::AppendGroupEnvelope {
                group_id,
                message_id,
            } => {
                let body_str = body.as_deref().unwrap_or("");
                // Detect server-side optimistic-concurrency rejection. When
                // the server returns HTTP 409 roster_version_conflict another
                // writer already advanced the membership chain. The local
                // manifest has been updated by the concurrent commit, so the
                // stale envelope (with its old membership proof) is removed
                // and the caller must re-invoke the high-level command to
                // rebuild the proof from the current manifest state.
                if let Ok(error_obj) = serde_json::from_str::<serde_json::Value>(body_str) {
                    if error_obj
                        .get("error")
                        .and_then(|v| v.as_str())
                        .is_some_and(|code| code == "roster_version_conflict")
                    {
                        self.state
                            .pending_group_outbox
                            .retain(|item| item.envelope.message_id != message_id);
                        return Ok(merge_outputs(
                            CoreOutput {
                                state_update: CoreStateUpdate {
                                    system_statuses_changed: vec![
                                        SystemStatus::TemporaryNetworkFailure,
                                    ],
                                    ..CoreStateUpdate::default()
                                },
                                effects: vec![CoreEffect::EmitUserNotification {
                                    notification: UserNotificationEffect {
                                        status: SystemStatus::TemporaryNetworkFailure,
                                        message: format!(
                                            "group membership operation for {} conflicted; sync and retry",
                                            group_id
                                        ),
                                    },
                                }],
                                view_model: None,
                            },
                            self.sync_group_outbox(group_id.clone(), None)?,
                        ));
                    }
                }
                let result: AppendGroupEnvelopeResult =
                    serde_json::from_str(body_str).map_err(|error| {
                        CoreError::invalid_input(format!(
                            "failed to decode group append response: {error}"
                        ))
                    })?;
                if !result.accepted {
                    return Err(CoreError::temporary_failure(
                        "group append response was not accepted",
                    ));
                }
                self.handle_group_envelope_appended(group_id, message_id, result.seq)
            }
            PendingRequest::FetchGroupOutbox { group_id, .. } => {
                let response: FetchGroupOutboxResult = serde_json::from_str(
                    body.as_deref().unwrap_or("{\"to_seq\":0,\"records\":[]}"),
                )
                .map_err(|error| {
                    CoreError::invalid_input(format!(
                        "failed to decode group fetch response: {error}"
                    ))
                })?;
                let floor =
                    self.handle_group_history_floor(&group_id, response.history_floor_seq)?;
                Ok(merge_outputs(
                    floor,
                    self.handle_group_outbox_records(group_id, response.records, response.to_seq)?,
                ))
            }
            PendingRequest::PutWelcomePickup { .. } => {
                let result: PutWelcomePickupResult =
                    serde_json::from_str(body.as_deref().unwrap_or("{\"accepted\":false}"))
                        .map_err(|error| {
                            CoreError::invalid_input(format!(
                                "failed to decode welcome pickup put response: {error}"
                            ))
                        })?;
                if !result.accepted {
                    return Err(CoreError::temporary_failure(
                        "welcome pickup put response was not accepted",
                    ));
                }
                Ok(CoreOutput::default())
            }
            PendingRequest::FetchWelcomePickup {
                group_id: _,
                device_id: _,
            } => {
                let result: FetchWelcomePickupResult =
                    serde_json::from_str(body.as_deref().unwrap_or("{\"welcome_b64\":\"\"}"))
                        .map_err(|error| {
                            CoreError::invalid_input(format!(
                                "failed to decode welcome pickup response: {error}"
                            ))
                        })?;
                Err(CoreError::invalid_state(format!(
                    "welcome pickup HTTP response cannot be applied without descriptor: {}",
                    result.welcome_b64.len()
                )))
            }
            PendingRequest::CreateGroupInvite {
                group_id,
                invite_id,
            } => Err(CoreError::invalid_state(format!(
                "group invite HTTP response cannot be applied without typed transport event: {group_id}/{invite_id}"
            ))),
            PendingRequest::SubmitGroupJoinRequest {
                group_id,
                request_id,
                ..
            } => Err(CoreError::invalid_state(format!(
                "group join HTTP response cannot be applied without typed transport event: {group_id}/{request_id}"
            ))),
            PendingRequest::DecideGroupJoinRequest {
                group_id,
                request_id,
            } => Err(CoreError::invalid_state(format!(
                "group join decision HTTP response cannot be applied without typed transport event: {group_id}/{request_id}"
            ))),
        }
    }

    pub(super) fn sync_retry_timer(&mut self, device_id: &str) -> TimerEffect {
        let sync_state = self
            .state
            .sync_states
            .entry(device_id.to_string())
            .or_insert_with(|| SyncEngine::new_device_state(device_id));
        let attempt = SyncEngine::note_sync_failure(sync_state);
        let timer_id = format!("sync:{device_id}");
        TimerEffect {
            delay_ms: retry_delay_ms(&timer_id, attempt),
            timer_id,
        }
    }

    pub(super) fn handle_http_failure(
        &mut self,
        request_id: String,
        failure: crate::error::AppErrorV1,
    ) -> CoreResult<CoreOutput> {
        let request = self
            .state
            .pending_requests
            .remove(&request_id)
            .ok_or_else(|| CoreError::invalid_input("unknown request_id"))?;
        let retryable = failure.retryable;
        // User notifications must not include raw transport or server details.
        let detail: Option<String> = None;
        match request {
            PendingRequest::ClaimKeyPackage {
                creation_id,
                user_id,
                device_id,
            } => self.abort_key_package_claim_batch(
                &creation_id,
                format!("key package claim failed for {user_id}/{device_id}"),
            ),
            PendingRequest::ReplenishKeyPackagePool | PendingRequest::KeyPackagePoolCount => {
                Ok(CoreOutput::default())
            }
            PendingRequest::AppendEnvelope {
                message_id,
                peer_user_id,
            } => self.handle_append_request_failure(message_id, peer_user_id, failure),
            PendingRequest::Ack { device_id, .. } => {
                if let Some(ack) = self.state.pending_acks.get_mut(&device_id) {
                    ack.in_flight = false;
                    ack.retries = ack.retries.saturating_add(1);
                    if retryable && ack.retries < MAX_TRANSPORT_RETRIES {
                        let timer_id = format!("retry_ack:{device_id}");
                        return Ok(CoreOutput {
                            state_update: CoreStateUpdate {
                                system_statuses_changed: vec![
                                    SystemStatus::TemporaryNetworkFailure,
                                ],
                                ..CoreStateUpdate::default()
                            },
                            effects: vec![CoreEffect::ScheduleTimer {
                                timer: TimerEffect {
                                    delay_ms: retry_delay_ms(&timer_id, u32::from(ack.retries)),
                                    timer_id,
                                },
                            }],
                            view_model: None,
                        });
                    }
                }
                Ok(CoreOutput {
                    state_update: CoreStateUpdate {
                        system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::TemporaryNetworkFailure,
                            message: detail
                                .unwrap_or_else(|| format!("ack request failed for {device_id}")),
                        },
                    }],
                    view_model: None,
                })
            }
            PendingRequest::GetHead { device_id }
            | PendingRequest::FetchMessages { device_id, .. } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: if retryable {
                    vec![CoreEffect::ScheduleTimer {
                        timer: self.sync_retry_timer(&device_id),
                    }]
                } else {
                    vec![CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::TemporaryNetworkFailure,
                            message: detail
                                .unwrap_or_else(|| format!("sync request failed for {device_id}")),
                        },
                    }]
                },
                view_model: None,
            }),
            PendingRequest::AppendGroupEnvelope {
                group_id,
                message_id,
            } => {
                self.handle_group_append_failed(group_id, message_id, retryable, None, None, detail)
            }
            PendingRequest::FetchGroupOutbox { group_id, .. } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: detail
                            .unwrap_or_else(|| format!("group outbox fetch failed for {group_id}")),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::PutWelcomePickup {
                group_id,
                device_id,
            }
            | PendingRequest::FetchWelcomePickup {
                group_id,
                device_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: detail.unwrap_or_else(|| {
                            format!("welcome pickup request failed for {group_id}/{device_id}")
                        }),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::CreateGroupInvite {
                group_id,
                invite_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: detail.unwrap_or_else(|| {
                            format!("group invite create failed for {group_id}/{invite_id}")
                        }),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::SubmitGroupJoinRequest {
                group_id,
                request_id,
                ..
            }
            | PendingRequest::DecideGroupJoinRequest {
                group_id,
                request_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: detail.unwrap_or_else(|| {
                            format!("group join request failed for {group_id}/{request_id}")
                        }),
                    },
                }],
                view_model: None,
            }),
        }
    }

    fn handle_append_request_failure(
        &mut self,
        message_id: String,
        peer_user_id: String,
        failure: crate::error::AppErrorV1,
    ) -> CoreResult<CoreOutput> {
        let refreshable_capability = matches!(
            failure.code.as_str(),
            "capability_expired" | "identity_refresh_required"
        );
        let Some(index) = self
            .state
            .pending_outbox
            .iter()
            .position(|item| item.envelope.mid == message_id)
        else {
            return Ok(CoreOutput::default());
        };

        if refreshable_capability && !self.state.pending_outbox[index].identity_refresh_attempted {
            self.state.pending_outbox[index].in_flight = false;
            self.state.pending_outbox[index].identity_refresh_attempted = true;
            let persist = CoreOutput {
                state_update: CoreStateUpdate {
                    messages_changed: true,
                    system_statuses_changed: vec![SystemStatus::IdentityRefreshNeeded],
                    ..CoreStateUpdate::default()
                },
                effects: vec![
                    persist_effect(
                        &self.state,
                        vec![PersistOp::SaveOutgoingEnvelope {
                            message_id: message_id.clone(),
                        }],
                    ),
                    CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::IdentityRefreshNeeded,
                            message:
                                "TapChat is refreshing this contact before retrying your message."
                                    .into(),
                        },
                    },
                ],
                view_model: None,
            };
            return Ok(merge_outputs(
                persist,
                self.refresh_identity_state(peer_user_id)?,
            ));
        }

        let item = &mut self.state.pending_outbox[index];
        item.in_flight = false;
        item.retries = item.retries.saturating_add(1);
        if !failure.retryable || refreshable_capability {
            item.retries = MAX_TRANSPORT_RETRIES;
        }
        let should_retry = item.retries < MAX_TRANSPORT_RETRIES;
        let attempt = item.retries;
        let mut effects = vec![persist_effect(
            &self.state,
            vec![PersistOp::SaveOutgoingEnvelope {
                message_id: message_id.clone(),
            }],
        )];
        if should_retry {
            let timer_id = format!("retry_append:{message_id}");
            effects.push(CoreEffect::ScheduleTimer {
                timer: TimerEffect {
                    delay_ms: retry_delay_ms(&timer_id, u32::from(attempt)),
                    timer_id,
                },
            });
        } else {
            effects.push(CoreEffect::EmitUserNotification {
                notification: UserNotificationEffect {
                    status: SystemStatus::TemporaryNetworkFailure,
                    message: "TapChat could not deliver this message. Try again.".into(),
                },
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: true,
                system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                ..CoreStateUpdate::default()
            },
            effects,
            view_model: None,
        })
    }

    pub(super) fn handle_blob_upload_prepared(
        &mut self,
        task_id: String,
        result: PrepareBlobUploadResult,
    ) -> CoreResult<CoreOutput> {
        let storage_origin =
            storage_origin_from_download_target(&result.download_target, &result.blob_ref)?;
        // The runtime that answered must be the one that will hold the object:
        // the recipient's for a 1:1 payload, our own for a group one. Checking
        // it here means a redirected prepare is refused before any ciphertext
        // leaves, and it is the same rule the receiver applies to the manifest.
        let pending = self
            .state
            .pending_blob_uploads
            .get(&task_id)
            .ok_or_else(|| CoreError::invalid_input("unknown blob upload task"))?;
        let expected_origin = if pending.group_id.is_some() {
            self.local_storage_origin()?
        } else {
            let peer_user_id = self.direct_peer_user_id(&pending.conversation_id)?;
            self.contact_storage_origin(&peer_user_id)?
        };
        if storage_origin != expected_origin {
            return Err(CoreError::invalid_input(
                "prepared blob download target does not match the expected storage runtime",
            ));
        }
        let task = self
            .state
            .pending_blob_uploads
            .get_mut(&task_id)
            .ok_or_else(|| CoreError::invalid_input("unknown blob upload task"))?;
        let descriptor = task.encrypted_descriptor.as_mut().ok_or_else(|| {
            CoreError::invalid_state("blob upload prepared before encryption completed")
        })?;
        log::info!(
            target: "tapchat_attachment",
            "attachment_transfer phase=prepared variant={}",
            task.variant.as_str()
        );
        descriptor.object_ref = result.blob_ref.clone();
        descriptor.storage_origin = storage_origin;
        descriptor.read_capability = result.read_capability.clone();
        task.prepared_upload = Some(result);
        task.in_flight = false;
        Ok(merge_outputs(
            CoreOutput {
                state_update: CoreStateUpdate::default(),
                effects: vec![persist_effect(
                    &self.state,
                    vec![PersistOp::SavePendingBlobTransfer {
                        task_id: task_id.clone(),
                    }],
                )],
                view_model: None,
            },
            self.flush_pending_transport()?,
        ))
    }

    pub(super) fn handle_blob_uploaded(&mut self, task_id: String) -> CoreResult<CoreOutput> {
        let (message_id, completed_variant) = {
            let task = self
                .state
                .pending_blob_uploads
                .get_mut(&task_id)
                .ok_or_else(|| CoreError::invalid_input("unknown blob upload task"))?;
            if task.prepared_upload.is_none() || task.encrypted_descriptor.is_none() {
                return Err(CoreError::invalid_state(
                    "blob upload completed before preparation finished",
                ));
            }
            task.uploaded = true;
            task.in_flight = false;
            (task.message_id.clone(), task.variant)
        };
        log::info!(
            target: "tapchat_attachment",
            "attachment_transfer phase=uploaded variant={}",
            completed_variant.as_str()
        );
        let attachment_tasks = self
            .state
            .pending_blob_uploads
            .values()
            .filter(|task| task.message_id == message_id)
            .cloned()
            .collect::<Vec<_>>();
        if attachment_tasks.iter().any(|task| !task.uploaded) {
            return Ok(merge_outputs(
                CoreOutput {
                    state_update: CoreStateUpdate::default(),
                    effects: vec![persist_effect(
                        &self.state,
                        vec![PersistOp::SavePendingBlobTransfer { task_id }],
                    )],
                    view_model: None,
                },
                self.flush_pending_transport()?,
            ));
        }

        log::info!(
            target: "tapchat_attachment",
            "attachment_transfer phase=publishing variants={}",
            attachment_tasks.len()
        );

        let task = attachment_tasks
            .iter()
            .find(|task| task.variant == AttachmentVariant::Original)
            .cloned()
            .ok_or_else(|| CoreError::invalid_state("attachment original task is missing"))?;
        let original = task
            .encrypted_descriptor
            .clone()
            .ok_or_else(|| CoreError::invalid_state("attachment original descriptor is missing"))?;
        let preview = attachment_tasks
            .iter()
            .find(|task| task.variant == AttachmentVariant::Preview)
            .and_then(|task| task.encrypted_descriptor.clone());
        let kind = if task.descriptor.mime_type.starts_with("image/") {
            AttachmentKind::Image
        } else if task.descriptor.mime_type.starts_with("video/") {
            AttachmentKind::Video
        } else if task.descriptor.mime_type.starts_with("audio/") {
            AttachmentKind::Audio
        } else {
            AttachmentKind::File
        };
        let manifest = AttachmentManifestV2 {
            version: 2,
            attachment_id: message_id.clone(),
            kind,
            file_name: task.descriptor.file_name.clone(),
            width: task.descriptor.width,
            height: task.descriptor.height,
            blur_hash: task.descriptor.blur_hash.clone(),
            original,
            preview,
        };
        let manifest_json = serde_json::to_string(&manifest).map_err(|error| {
            CoreError::invalid_input(format!("failed to encode attachment manifest: {error}"))
        })?;
        let storage_refs = attachment_tasks
            .iter()
            .map(|task| {
                let descriptor = task.encrypted_descriptor.as_ref().ok_or_else(|| {
                    CoreError::invalid_state("uploaded attachment descriptor is missing")
                })?;
                Ok(StorageRef {
                    kind: format!("attachment_{}", task.variant.as_str()),
                    object_ref: descriptor.object_ref.clone(),
                    size_bytes: descriptor.ciphertext_size,
                    mime_type: "application/octet-stream".into(),
                    file_name: None,
                    expires_at: task
                        .prepared_upload
                        .as_ref()
                        .and_then(|prepared| prepared.blob_expires_at),
                })
            })
            .collect::<CoreResult<Vec<_>>>()?;
        let completed_task_ids = attachment_tasks
            .iter()
            .map(|task| task.task_id.clone())
            .collect::<Vec<_>>();
        let local_cache_effects = attachment_tasks
            .iter()
            .map(|task| {
                let descriptor = task.encrypted_descriptor.as_ref().ok_or_else(|| {
                    CoreError::invalid_state("uploaded attachment descriptor is missing")
                })?;
                let ciphertext = task.blob_ciphertext.as_deref().ok_or_else(|| {
                    CoreError::invalid_state("uploaded attachment ciphertext is missing")
                })?;
                let plaintext =
                    if descriptor.encryption.algorithm == CHUNKED_ATTACHMENT_CIPHER_ALGORITHM {
                        decrypt_chunked_blob(
                            ciphertext,
                            &descriptor.encryption,
                            &message_id,
                            descriptor.variant,
                            descriptor.plaintext_size,
                        )?
                    } else {
                        decrypt_blob(ciphertext, &descriptor.encryption)?
                    };
                Ok(CoreEffect::CacheUploadedAttachment {
                    cache: CacheUploadedAttachmentEffect {
                        task_id: format!("cache-uploaded:{}", task.task_id),
                        source_attachment_id: task.source.attachment_id.clone(),
                        object_ref: descriptor.object_ref.clone(),
                        storage_origin: descriptor.storage_origin.clone(),
                        mime_type: descriptor.mime_type.clone(),
                        size_bytes: descriptor.plaintext_size,
                        plaintext,
                    },
                })
            })
            .collect::<CoreResult<Vec<_>>>()?;
        for completed_task_id in &completed_task_ids {
            self.state.pending_blob_uploads.remove(completed_task_id);
        }
        let mut persist_ops = completed_task_ids
            .iter()
            .cloned()
            .map(|task_id| PersistOp::DeletePendingBlobTransfer { task_id })
            .collect::<Vec<_>>();
        if let Some(group_id) = task.group_id {
            let conversation_id = task.conversation_id.clone();
            self.ensure_group_ready_for_send(&conversation_id)?;
            let capability = self.group_capability(&group_id, self.local_group_role(&group_id)?)?;
            // Encrypted here and not before the branch: the 1:1 path wraps the
            // manifest in a protected frame and does its own encryption, so
            // encrypting up front would burn an application key the sender
            // never sends, leaving a hole in its generation sequence.
            let metadata_ciphertext = self
                .state
                .mls_adapter
                .as_mut()
                .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?
                .encrypt_application(&conversation_id, manifest_json.as_bytes())?
                .payload_b64;
            let mut envelope = self.build_group_envelope(
                &group_id,
                &conversation_id,
                GroupMessageType::MlsApplication,
                GroupEnvelopeVisibility::Visible,
                metadata_ciphertext,
            )?;
            // The upload placeholder and the published group envelope are one
            // logical message, so retain the identifier allocated at enqueue.
            envelope.message_id = message_id.clone();
            envelope.created_at = task.created_at;
            envelope.storage_refs = storage_refs;
            self.enqueue_group_envelope(&mut envelope, capability, Some(manifest_json))?;
            persist_ops.push(PersistOp::SaveOutgoingGroupEnvelope {
                message_id: envelope.message_id,
            });
            persist_ops.push(PersistOp::SaveGroupState {
                group_id: group_id.clone(),
            });
            persist_ops.push(PersistOp::SaveMlsState {
                conversation_id: conversation_id.clone(),
            });
            self.note_group_application_message(&group_id);
            let published = CoreOutput {
                state_update: CoreStateUpdate::default(),
                effects: std::iter::once(persist_effect(&self.state, persist_ops))
                    .chain(local_cache_effects)
                    .collect(),
                view_model: None,
            };
            Ok(merge_outputs(
                merge_outputs(published, self.flush_pending_transport()?),
                self.maybe_advance_group_pcs(&group_id)?,
            ))
        } else {
            let peer_user_id = self.peer_user_for_conversation(&task.conversation_id)?;
            // A 1:1 application frame carries a protected app message and
            // nothing else; the receiver's protocol gate refuses anything it
            // cannot parse as one. The manifest is this frame's body.
            let (envelopes, app_message_id) = self.build_protected_app_envelopes(
                &task.conversation_id,
                ProtectedPayloadKind::Attachment,
                manifest_json.clone(),
                storage_refs.clone(),
            )?;
            // The upload placeholder and the published frame are one logical
            // message. Delivery reconciliation can only recognise the
            // placeholder through `app_message_id` — the envelope mid is freshly
            // minted — so the placeholder has to take the id the protocol frame
            // was built with, or the send grows a second bubble.
            if let Some(stored) = self
                .state
                .conversations
                .get_mut(&task.conversation_id)
                .and_then(|conversation| {
                    conversation
                        .messages
                        .iter_mut()
                        .find(|message| message.message_id == message_id)
                })
            {
                stored.app_message_id = Some(app_message_id.clone());
            }
            self.enqueue_envelopes_with_plaintext(
                peer_user_id.clone(),
                envelopes,
                manifest_json,
                Some(app_message_id),
            );
            self.observe_direct_application(&task.conversation_id);
            self.maybe_rotate_direct_pcs(&task.conversation_id)?;
            persist_ops.extend(self.direct_send_persist_ops(&task.conversation_id));
            Ok(merge_outputs(
                CoreOutput {
                    state_update: CoreStateUpdate {
                        conversations_changed: true,
                        messages_changed: true,
                        ..CoreStateUpdate::default()
                    },
                    effects: std::iter::once(persist_effect(&self.state, persist_ops))
                        .chain(local_cache_effects)
                        .collect(),
                    view_model: None,
                },
                self.flush_pending_transport()?,
            ))
        }
    }

    pub(super) fn handle_attachment_bytes_loaded(
        &mut self,
        task_id: String,
        plaintext: Vec<u8>,
    ) -> CoreResult<CoreOutput> {
        let (message_id, variant, mime_type, size_bytes) = {
            let task = self
                .state
                .pending_blob_uploads
                .get(&task_id)
                .ok_or_else(|| CoreError::invalid_input("pending blob upload task not found"))?;
            (
                task.message_id.clone(),
                task.variant,
                task.source.mime_type.clone(),
                task.source.size_bytes,
            )
        };
        if plaintext.len() as u64 != size_bytes {
            return Err(CoreError::invalid_input(
                "attachment plaintext size did not match descriptor size",
            ));
        }
        let encrypted = if variant == AttachmentVariant::Original && mime_type.starts_with("video/")
        {
            encrypt_chunked_blob(&plaintext, &message_id, variant)?
        } else {
            encrypt_blob(&plaintext)?
        };
        let descriptor = EncryptedBlobDescriptor {
            variant,
            object_ref: String::new(),
            storage_origin: String::new(),
            read_capability: String::new(),
            mime_type,
            plaintext_size: size_bytes,
            ciphertext_size: encrypted.ciphertext.len() as u64,
            digest_sha256: crate::attachment_crypto::sha256_hex(&plaintext),
            encryption: encrypted.metadata,
        };
        let task = self
            .state
            .pending_blob_uploads
            .get_mut(&task_id)
            .ok_or_else(|| CoreError::invalid_input("pending blob upload task not found"))?;
        task.blob_ciphertext = Some(encrypted.ciphertext);
        task.encrypted_descriptor = Some(descriptor);
        task.in_flight = false;
        Ok(merge_outputs(
            CoreOutput {
                state_update: CoreStateUpdate::default(),
                effects: vec![persist_effect(
                    &self.state,
                    vec![PersistOp::SavePendingBlobTransfer {
                        task_id: task_id.clone(),
                    }],
                )],
                view_model: None,
            },
            self.flush_pending_transport()?,
        ))
    }

    pub(super) fn handle_blob_downloaded(
        &mut self,
        task_id: String,
        blob_ciphertext: Option<Vec<u8>>,
    ) -> CoreResult<CoreOutput> {
        let mut effects = Vec::new();
        if let Some(task) = self.state.pending_blob_downloads.remove(&task_id) {
            if let Some(blob_ciphertext) = blob_ciphertext {
                let crypto_message_id = self
                    .attachment_payload_metadata_json(&task.conversation_id, &task.message_id)
                    .ok()
                    .and_then(|json| serde_json::from_str::<AttachmentPayloadMetadata>(&json).ok())
                    .map(|manifest| manifest.attachment_id)
                    .unwrap_or_else(|| task.message_id.clone());
                let plaintext = if task.blob_descriptor.encryption.algorithm
                    == CHUNKED_ATTACHMENT_CIPHER_ALGORITHM
                {
                    decrypt_chunked_blob(
                        &blob_ciphertext,
                        &task.blob_descriptor.encryption,
                        &crypto_message_id,
                        task.blob_descriptor.variant,
                        task.blob_descriptor.plaintext_size,
                    )?
                } else {
                    decrypt_blob(&blob_ciphertext, &task.blob_descriptor.encryption)?
                };
                if plaintext.len() as u64 != task.blob_descriptor.plaintext_size
                    || crate::attachment_crypto::sha256_hex(&plaintext)
                        != task.blob_descriptor.digest_sha256
                {
                    return Err(CoreError::invalid_input(
                        "downloaded attachment failed integrity verification",
                    ));
                }
                effects.push(CoreEffect::WriteDownloadedAttachment {
                    write: WriteDownloadedAttachmentEffect {
                        task_id: task.task_id.clone(),
                        destination_id: task.destination_id.clone(),
                        plaintext,
                    },
                });
            }
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                messages_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: {
                let mut effects = effects;
                effects.push(persist_effect(
                    &self.state,
                    vec![PersistOp::DeletePendingBlobTransfer { task_id }],
                ));
                effects
            },
            view_model: None,
        })
    }

    pub(super) fn handle_blob_transfer_failed(
        &mut self,
        task_id: String,
        retryable: bool,
        detail: Option<String>,
    ) -> CoreResult<CoreOutput> {
        if let Some(task) = self.state.pending_blob_uploads.get_mut(&task_id) {
            task.in_flight = false;
            task.retries = task.retries.saturating_add(1);
            log::warn!(
                target: "tapchat_attachment",
                "attachment_transfer phase=failed variant={} retryable={} attempt={}",
                task.variant.as_str(),
                retryable,
                task.retries
            );
            if detail.as_deref() == Some("blob_upload:capability_expired") {
                // The R2 upload URL is short-lived. Re-enter prepare on the
                // next attempt while retaining the encrypted staging bytes.
                task.prepared_upload = None;
            }
            if retryable && task.retries < MAX_TRANSPORT_RETRIES {
                let timer_id = format!("retry_blob_upload:{task_id}");
                return Ok(CoreOutput {
                    state_update: CoreStateUpdate {
                        system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![CoreEffect::ScheduleTimer {
                        timer: TimerEffect {
                            delay_ms: retry_delay_ms(&timer_id, u32::from(task.retries)),
                            timer_id,
                        },
                    }],
                    view_model: None,
                });
            }
            let message_id = task.message_id.clone();
            let conversation_id = task.conversation_id.clone();
            let failed_tasks = self
                .state
                .pending_blob_uploads
                .values()
                .filter(|pending| pending.message_id == message_id)
                .cloned()
                .collect::<Vec<_>>();
            let staged_attachment_ids = failed_tasks
                .iter()
                .map(|failed| failed.source.attachment_id.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let mut persist_ops = Vec::new();
            for failed in &failed_tasks {
                self.state.pending_blob_uploads.remove(&failed.task_id);
                persist_ops.push(PersistOp::DeletePendingBlobTransfer {
                    task_id: failed.task_id.clone(),
                });
                let Some(prepared) = failed.prepared_upload.as_ref() else {
                    continue;
                };
                let (Some(delete_target), Some(delete_capability)) = (
                    prepared.delete_target.clone(),
                    prepared.delete_capability.clone(),
                ) else {
                    continue;
                };
                let deletion_task_id = format!("blob-delete:{}", failed.task_id);
                self.state.pending_blob_deletions.insert(
                    deletion_task_id.clone(),
                    PendingBlobDeletion {
                        task_id: deletion_task_id.clone(),
                        blob_ref: prepared.blob_ref.clone(),
                        delete_target,
                        delete_capability,
                        retries: 0,
                        in_flight: false,
                    },
                );
                persist_ops.push(PersistOp::SavePendingBlobTransfer {
                    task_id: deletion_task_id,
                });
            }
            if let Some(conversation) = self.state.conversations.get_mut(&conversation_id) {
                if let Some(message) = conversation.messages.iter_mut().find(|message| {
                    message.message_id == message_id
                        || message.app_message_id.as_deref() == Some(message_id.as_str())
                }) {
                    message.delivery_state =
                        Some(crate::conversation::StoredMessageDeliveryState::Failed);
                }
                persist_ops.push(PersistOp::SaveConversation {
                    conversation_id: conversation_id.clone(),
                });
            }
            let output = CoreOutput {
                state_update: CoreStateUpdate {
                    messages_changed: true,
                    system_statuses_changed: vec![SystemStatus::AttachmentUploadFailed],
                    ..CoreStateUpdate::default()
                },
                effects: vec![
                    CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::AttachmentUploadFailed,
                            message: detail.unwrap_or_else(|| "attachment upload failed".into()),
                        },
                    },
                    persist_effect(&self.state, persist_ops),
                    CoreEffect::ReleaseStagedAttachment {
                        release: ReleaseStagedAttachmentEffect {
                            attachment_ids: staged_attachment_ids,
                        },
                    },
                ],
                view_model: None,
            };
            return Ok(merge_outputs(output, self.flush_blob_deletions()?));
        }
        if let Some(task) = self.state.pending_blob_downloads.get_mut(&task_id) {
            task.in_flight = false;
            task.retries = task.retries.saturating_add(1);
            if retryable && task.retries < MAX_TRANSPORT_RETRIES {
                let timer_id = format!("retry_blob_download:{task_id}");
                return Ok(CoreOutput {
                    state_update: CoreStateUpdate {
                        system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![CoreEffect::ScheduleTimer {
                        timer: TimerEffect {
                            delay_ms: retry_delay_ms(&timer_id, u32::from(task.retries)),
                            timer_id,
                        },
                    }],
                    view_model: None,
                });
            }
            log::warn!("attachment download failed");
            self.state.pending_blob_downloads.remove(&task_id);
            let failure_detail = detail.unwrap_or_else(|| "blob_download:unknown_failure".into());
            return Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::AttachmentDownloadFailed],
                    ..CoreStateUpdate::default()
                },
                effects: vec![
                    CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::AttachmentDownloadFailed,
                            message: failure_detail,
                        },
                    },
                    persist_effect(
                        &self.state,
                        vec![PersistOp::DeletePendingBlobTransfer {
                            task_id: task_id.clone(),
                        }],
                    ),
                ],
                view_model: None,
            });
        }
        Ok(CoreOutput {
            state_update: CoreStateUpdate {
                system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                ..CoreStateUpdate::default()
            },
            effects: vec![],
            view_model: None,
        })
    }

    pub(super) fn handle_inbox_history_floor(
        &mut self,
        device_id: String,
        history_floor_seq: u64,
    ) -> CoreResult<CoreOutput> {
        if history_floor_seq == 0 {
            return Ok(CoreOutput::default());
        }
        let current = self
            .state
            .sync_states
            .get(&device_id)
            .map(|state| state.checkpoint.last_fetched_seq)
            .unwrap_or(0);
        if history_floor_seq <= current {
            return Ok(CoreOutput::default());
        }

        let ack = {
            let sync_state = self
                .state
                .sync_states
                .entry(device_id.clone())
                .or_insert_with(|| SyncEngine::new_device_state(&device_id));
            sync_state.checkpoint.last_fetched_seq = history_floor_seq;
            sync_state.last_head_seq = sync_state.last_head_seq.max(history_floor_seq);
            sync_state
                .quarantine
                .retain(|seq, _| *seq > history_floor_seq);
            SyncEngine::ack_up_to(sync_state, history_floor_seq)
        };
        self.state.pending_acks.insert(
            device_id.clone(),
            PendingAckState {
                ack,
                retries: 0,
                in_flight: false,
            },
        );

        let affected: Vec<String> = self
            .state
            .conversations
            .iter()
            .filter(|(_, state)| state.conversation.kind == ConversationKind::Direct)
            .map(|(conversation_id, _)| conversation_id.clone())
            .collect();
        for conversation_id in &affected {
            self.mark_recovery_needed(conversation_id, RecoveryReason::MissingCommit);
            if let Some(summary) = self.state.mls_summaries.get_mut(conversation_id) {
                summary.status = MlsStateStatus::NeedsRecovery;
            }
        }

        let mut persist_ops = vec![
            PersistOp::SaveSyncState {
                device_id: device_id.clone(),
            },
            PersistOp::SavePendingAck {
                device_id: device_id.clone(),
            },
        ];
        for conversation_id in affected {
            persist_ops.extend([
                PersistOp::SaveConversation {
                    conversation_id: conversation_id.clone(),
                },
                PersistOp::SaveMlsState {
                    conversation_id: conversation_id.clone(),
                },
                PersistOp::SaveRecoveryContext { conversation_id },
            ]);
        }
        Ok(merge_outputs(
            CoreOutput {
                state_update: CoreStateUpdate {
                    conversations_changed: true,
                    checkpoints_changed: true,
                    system_statuses_changed: vec![SystemStatus::SyncInProgress],
                    ..CoreStateUpdate::default()
                },
                effects: vec![persist_effect(&self.state, persist_ops)],
                view_model: None,
            },
            self.flush_pending_acks()?,
        ))
    }

    /// The single authentication gate for inbound inbox records.
    ///
    /// Positioned as the first statement of the record loop so that nothing
    /// downstream is reachable with an unauthenticated record — not
    /// conversation creation, not `record_incoming_envelope`, not MLS ingest,
    /// and none of the control handlers. Before this existed, a forged
    /// `ControlConversationNeedsRebuild` tore a conversation down and a forged
    /// `ControlIdentityStateUpdated` triggered an outbound identity fetch,
    /// both with no signature check anywhere on the path.
    ///
    /// Everything checked here is authored inside one envelope, so a failure
    /// implicates only that record: ack it, drop it, carry on. The reason is a
    /// static string, so no attacker-controlled data reaches the log line, and
    /// the three distinct signature failures collapse into one reason so the
    /// log does not distinguish "unknown signer" from "bad signature".
    pub(crate) fn authenticate_inbox_record(
        &self,
        _local_user_id: &str,
        device_id: &str,
        record: &InboxRecord,
    ) -> Result<(), &'static str> {
        record.validate().map_err(|_| "malformed record")?;
        if record.recipient_device_id != device_id
            || record.envelope.recipient_device_id != device_id
        {
            return Err("record is addressed to a different device");
        }
        Ok(())
    }

    /// Hand an authenticated inbound MLS frame to the adapter.
    ///
    /// A Welcome is the one frame that admits a new leaf into our view of a
    /// conversation, so it alone names the device it must come from — and
    /// that name is resolved from our own contact state, never read off the
    /// envelope. Every other frame is authenticated by MLS against a leaf
    /// admitted earlier.
    pub(super) fn ingest_inbound_mls(
        &mut self,
        conversation_id: &str,
        message_type: MessageType,
        payload_b64: &str,
        welcome_author: Option<WelcomeAuthor>,
    ) -> CoreResult<IngestResult> {
        let adapter = self
            .state
            .mls_adapter
            .as_mut()
            .ok_or_else(|| CoreError::invalid_state("mls adapter is not initialized"))?;
        match (message_type, welcome_author) {
            (MessageType::MlsWelcome, Some(author)) => {
                adapter.ingest_direct_welcome(conversation_id, &author, payload_b64)
            }
            (MessageType::MlsWelcome, None) => Ok(IngestResult::Rejected(RejectReason::Malformed)),
            _ => adapter.ingest_direct_message(conversation_id, message_type, payload_b64),
        }
    }

    /// Disposition for every inbound MLS verdict that did not apply.
    ///
    /// `handle_inbox_records_internal` used to carry two near-identical 300
    /// line matches over `IngestResult` — one for the `MlsApplication` fast
    /// path, one for the general path. The duplication is what let
    /// `IgnoredReplay` drift into acking on one path and withholding the ack
    /// on the other; that asymmetry is the exact bug class R2 is about, so the
    /// non-applied arms live here once.
    ///
    /// Returns whether a local copy was retained, plus any output to merge.
    fn dispose_unapplied_mls_ingest(
        &mut self,
        record: &InboxRecord,
        conversation_id: &str,
        device_id: &str,
        verdict: &IngestResult,
        touched_recovery_context_ids: &mut BTreeSet<String>,
        pending_recovery_conversations: &mut BTreeSet<String>,
    ) -> CoreResult<(RecordRetention, CoreOutput)> {
        match verdict {
            // A pre-existing local defect, not a reaction to this frame: we
            // were evicted from the group, or our own update-path key is gone.
            // The condition holds for every frame, so surfacing it hands the
            // adversary nothing. This is the ONLY reject reason permitted to
            // move local state.
            IngestResult::Rejected(RejectReason::LocalGroupUnusable) => {
                log::warn!(
                    "handle_inbox_records: local MLS group is unusable for conversation {}",
                    redact_id("conversation", conversation_id)
                );
                let output = self.escalate_conversation_to_rebuild(
                    conversation_id,
                    RecoveryEscalationReason::MlsMarkedUnrecoverable,
                    "local MLS group can no longer process messages",
                )?;
                touched_recovery_context_ids.insert(conversation_id.to_string());
                Ok((RecordRetention::Discarded, output))
            }
            // Terminal. Ack, discard, change nothing. The reason is telemetry
            // only: if it moved local state, an adversary who can choose which
            // reason we hit could choose our reaction.
            IngestResult::Rejected(reason) => {
                log::warn!(
                    "handle_inbox_records: discarding {reason:?} record message={} conversation={}",
                    redact_id("msg", &record.message_id),
                    redact_id("conversation", conversation_id)
                );
                Ok((RecordRetention::Discarded, CoreOutput::default()))
            }
            // Cannot be authenticated *yet*. Keep a bounded local copy and
            // stay completely silent — no recovery context, no status change,
            // no view-model entry, and therefore no send block. A future-epoch
            // forgery is bit-identical to a real out-of-order frame, so any
            // observable reaction here is a distinguisher the ideal
            // functionality does not permit, and a remote off-switch for the
            // conversation.
            IngestResult::Deferred(DeferReason::OutOfOrder) => {
                {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.to_string())
                        .or_insert_with(|| SyncEngine::new_device_state(device_id));
                    SyncEngine::quarantine_record(sync_state, record);
                }
                // Queued for re-ingest once this conversation's epoch moves,
                // but deliberately without marking the conversation unhealthy.
                pending_recovery_conversations.insert(conversation_id.to_string());
                Ok((RecordRetention::Quarantined, CoreOutput::default()))
            }
            // We hold no MLS group for this conversation at all. Unlike
            // `OutOfOrder`, this is a real local deficit that only a Welcome
            // can repair, so the recovery path stays wired up.
            IngestResult::Deferred(DeferReason::NoLocalGroup) => {
                log::warn!(
                    "handle_inbox_records: no local MLS group for conversation {}",
                    redact_id("conversation", conversation_id)
                );
                let reason = self.recovery_reason_for_record(conversation_id);
                {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.to_string())
                        .or_insert_with(|| SyncEngine::new_device_state(device_id));
                    SyncEngine::quarantine_record(sync_state, record);
                }
                self.mark_recovery_needed(conversation_id, reason);
                self.transition_recovery_phase(
                    conversation_id,
                    RecoveryPhase::WaitingForPendingReplay,
                );
                touched_recovery_context_ids.insert(conversation_id.to_string());
                pending_recovery_conversations.insert(conversation_id.to_string());
                Ok((RecordRetention::Quarantined, CoreOutput::default()))
            }
            other => Err(CoreError::invalid_state(format!(
                "dispose_unapplied_mls_ingest called with an applied verdict: {other:?}"
            ))),
        }
    }

    pub(super) fn handle_inbox_records(
        &mut self,
        device_id: String,
        records: Vec<InboxRecord>,
        to_seq: u64,
    ) -> CoreResult<CoreOutput> {
        self.handle_inbox_records_internal(
            device_id,
            records,
            to_seq,
            true,
            InboxRecordSource::Fetch,
        )
    }

    pub(super) fn handle_inbox_records_internal(
        &mut self,
        device_id: String,
        records: Vec<InboxRecord>,
        to_seq: u64,
        allow_pending_replay: bool,
        source: InboxRecordSource,
    ) -> CoreResult<CoreOutput> {
        // While a batch is open, rotation waits for its settled end; see
        // `rotate_direct_pcs_before_encrypting`.
        self.state.inbound_batch_depth += 1;
        let result = self.handle_inbox_records_batch(
            device_id,
            records,
            to_seq,
            allow_pending_replay,
            source,
        );
        self.state.inbound_batch_depth -= 1;
        result
    }

    fn handle_inbox_records_batch(
        &mut self,
        device_id: String,
        records: Vec<InboxRecord>,
        to_seq: u64,
        allow_pending_replay: bool,
        source: InboxRecordSource,
    ) -> CoreResult<CoreOutput> {
        // Validate the shape of the transport *frame* before touching
        // conversation, MLS, seen-message, or checkpoint state. A malformed
        // frame must be safely retryable and must never consume a delivery.
        //
        // Only frame-level properties belong here — the seq numbering and the
        // batch-wide message_id uniqueness. Those values are ones the inbox
        // *assigns*, not ones a sender authors, and if the numbering is
        // incoherent we cannot compute a safe ack watermark for any record in
        // the frame, so refusing the whole thing is the only sound answer. A
        // hostile inbox loses nothing by it either: returning an empty
        // response denies service just as well, and availability against a
        // malicious inbox is not in this threat model.
        //
        // Properties of a single *envelope* must NOT be checked here. One
        // poisoned field inside one record used to abort the entire batch,
        // which emitted no PersistOp, acked nothing, and re-failed identically
        // on every later fetch — an indefinite, restart-surviving suppression
        // of unrelated valid records, disguised as a transient decode error.
        // Those checks are per-record dispositions inside the loop below.
        let mut previous_seq = None;
        let mut batch_message_ids = BTreeSet::new();
        for record in &records {
            if previous_seq.is_some_and(|seq| record.seq <= seq) {
                return Err(CoreError::invalid_input(
                    "fetched inbox records must have strictly increasing seq values",
                ));
            }
            if !batch_message_ids.insert(record.message_id.clone()) {
                return Err(CoreError::invalid_input(
                    "fetched inbox records must not repeat message_id",
                ));
            }
            previous_seq = Some(record.seq);
        }
        if previous_seq.is_some_and(|seq| seq > to_seq) {
            return Err(CoreError::invalid_input(
                "fetched inbox to_seq must cover every returned record",
            ));
        }

        let mut pending_recovery_conversations = BTreeSet::new();
        let mut touched_conversation_ids = BTreeSet::new();
        let mut touched_mls_conversation_ids = BTreeSet::new();
        let mut touched_recovery_context_ids = BTreeSet::new();
        let touched_sync_device_ids = BTreeSet::from([device_id.clone()]);
        let mut touched_pending_ack_device_ids = BTreeSet::new();
        // A record whose message id this device has already seen is a second
        // copy of a message it has disposed of. Mostly the same record again:
        // a realtime push hands over the newest record ahead of a gap, and the
        // fetch that fills the gap returns it too. Rarely a new seq: the host
        // forgets an id when its record expires, so a sender's late retry is
        // appended again. The copy is dropped unread but acked like any other
        // record (see `RecordRetention`). Left unacked it pins
        // `last_acked_seq` below itself, `next_fetch` downloads everything
        // after it on every sync, and the history floor never moves it, since
        // the floor only covers what was never fetched.
        let seen_copies: Vec<InboxRecord> = match source {
            InboxRecordSource::Fetch => self
                .state
                .sync_states
                .get(&device_id)
                .map(|sync_state| {
                    records
                        .iter()
                        .filter(|record| SyncEngine::has_seen(sync_state, record))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            InboxRecordSource::PendingReplay => Vec::new(),
        };
        let mut fresh_records = match source {
            InboxRecordSource::Fetch => self
                .state
                .sync_states
                .get(&device_id)
                .map(|sync_state| SyncEngine::select_fresh(sync_state, &records))
                .unwrap_or(records),
            InboxRecordSource::PendingReplay => records,
        };
        fresh_records.sort_by_key(|record| record.seq);
        let mut processed_records = Vec::new();
        let mut output = CoreOutput {
            state_update: CoreStateUpdate {
                checkpoints_changed: true,
                ..CoreStateUpdate::default()
            },
            effects: vec![],
            view_model: Some(CoreViewModel::default()),
        };
        let local_user_id = self
            .state
            .local_identity
            .as_ref()
            .map(|identity| identity.user_identity.user_id.clone())
            .unwrap_or_else(|| "user:local".into());
        let mut contiguous_ack = self
            .state
            .sync_states
            .get(&device_id)
            .map(|state| state.checkpoint.last_acked_seq)
            .unwrap_or(0);
        let mut deferred_ackable_seqs = BTreeSet::new();
        for record in seen_copies {
            advance_contiguous_ack(&mut contiguous_ack, &mut deferred_ackable_seqs, record.seq);
            processed_records.push(record);
        }
        // The device the records are addressed to; `device_id` keys the inbox
        // they come from, which may be the host a move left behind.
        let recipient = inbox_device_id(&device_id).to_string();
        for record in fresh_records {
            // Per-record admission. Anything wrong with this one envelope is
            // this one envelope's problem: ack it, drop it, leave no trace,
            // and carry on with the rest of the batch.
            if let Err(reason) = self.authenticate_inbox_record(&local_user_id, &recipient, &record)
            {
                log::warn!(
                    "handle_inbox_records: discarding unauthenticated record seq={} reason={}",
                    record.seq,
                    reason
                );
                {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::release_quarantined(sync_state, record.seq);
                }
                advance_contiguous_ack(&mut contiguous_ack, &mut deferred_ackable_seqs, record.seq);
                processed_records.push(record);
                continue;
            }
            let resolved = match self.resolve_inbound_frame(&record)? {
                InboundFrameResolution::Ready(resolved) => resolved,
                InboundFrameResolution::Deferred => {
                    {
                        let sync_state = self
                            .state
                            .sync_states
                            .entry(device_id.clone())
                            .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                        SyncEngine::quarantine_record(sync_state, &record);
                    }
                    advance_contiguous_ack(
                        &mut contiguous_ack,
                        &mut deferred_ackable_seqs,
                        record.seq,
                    );
                    processed_records.push(record);
                    continue;
                }
                InboundFrameResolution::Rejected => {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::release_quarantined(sync_state, record.seq);
                    advance_contiguous_ack(
                        &mut contiguous_ack,
                        &mut deferred_ackable_seqs,
                        record.seq,
                    );
                    processed_records.push(record);
                    continue;
                }
                // Authenticated evidence, not a rejection: acting on it is not
                // the trace `rem:integrity` (a) forbids.
                InboundFrameResolution::Forked {
                    conversation_id,
                    forked_since_ms,
                } => {
                    output = merge_outputs(
                        output,
                        self.mark_conversation_compromised(&conversation_id, forked_since_ms)?,
                    );
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::release_quarantined(sync_state, record.seq);
                    advance_contiguous_ack(
                        &mut contiguous_ack,
                        &mut deferred_ackable_seqs,
                        record.seq,
                    );
                    processed_records.push(record);
                    continue;
                }
            };
            let conversation_id = resolved.conversation_id.clone();
            let inbound_message_type = resolved.message_type;
            let inbound_payload_b64 = resolved.payload_b64.clone();
            let inbound_peer_user_id = resolved.peer_user_id.clone();
            let welcome_author = resolved.welcome_author.clone();
            let welcome_admission = resolved.welcome_admission;
            let authenticated_commit = resolved.authenticated_commit.clone();
            if self.should_ignore_closed_relationship_record(&local_user_id, &record) {
                log::info!(
                    "handle_inbox_records: acking and ignoring {:?} for closed relationship conversation_id={} sender_user_id={} message_id={}",
                    inbound_message_type,
                    conversation_id,
                    inbound_peer_user_id,
                    record.message_id
                );
                {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::release_quarantined(sync_state, record.seq);
                }
                advance_contiguous_ack(&mut contiguous_ack, &mut deferred_ackable_seqs, record.seq);
                processed_records.push(record);
                continue;
            }
            if inbound_message_type == MessageType::MlsApplication {
                let inline_ciphertext = inbound_payload_b64.as_str();
                let ciphertext_sha256 =
                    format!("{:x}", Sha256::digest(inline_ciphertext.as_bytes()));
                let duplicate_delivery = self
                    .state
                    .conversations
                    .get(&conversation_id)
                    .is_some_and(|state| {
                        state
                            .messages
                            .iter()
                            .any(|message| message.message_id == record.message_id)
                    });
                let mut retention = RecordRetention::Discarded;
                if !duplicate_delivery {
                    match self.ingest_inbound_mls(
                        &conversation_id,
                        inbound_message_type,
                        inline_ciphertext,
                        welcome_author.clone(),
                    )? {
                        IngestResult::AppliedApplication(application) => {
                            touched_conversation_ids.insert(conversation_id.clone());
                            // The peer wrote from this epoch, so it followed
                            // every commit of ours that created it or an
                            // earlier one.
                            if let Ok(epoch) = MlsAdapter::protocol_message_epoch(inline_ciphertext)
                            {
                                self.peer_seen_in_session(&conversation_id, epoch);
                            }
                            log::info!(
                                "handle_inbox_records: AppliedApplication for message {}, plaintext len={}",
                                redact_id("msg", &record.message_id),
                                application.plaintext.len()
                            );
                            match self.evaluate_direct_application_plaintext(
                                &record,
                                &local_user_id,
                                &recipient,
                                application,
                            ) {
                                ApplicationPlaintextDecision::Accepted {
                                    plaintext,
                                    app_message_id,
                                } => {
                                    if self.store_accepted_application_message(
                                        &record,
                                        plaintext.clone(),
                                        app_message_id,
                                        ciphertext_sha256.clone(),
                                    )? {
                                        output.state_update.messages_changed = true;
                                        output.state_update.conversations_changed = true;
                                        output
                                            .view_model
                                            .get_or_insert_with(CoreViewModel::default)
                                            .messages
                                            .push(MessageSummary {
                                                conversation_id: conversation_id.clone(),
                                                message_id: record.message_id.clone(),
                                                message_type: inbound_message_type,
                                            });
                                    }
                                    if self.direct_relationship_open_for_record(
                                        &inbound_peer_user_id,
                                        &conversation_id,
                                    ) {
                                        output = merge_outputs(
                                            output,
                                            self.promote_pending_outbound_contact(
                                                &inbound_peer_user_id,
                                                "verified_inbound_mls_application",
                                            )?,
                                        );
                                    }
                                    self.observe_direct_application(&conversation_id);
                                }
                                ApplicationPlaintextDecision::LaneRotation {
                                    bundle,
                                    inbound_lane,
                                    app_message_id,
                                } => {
                                    self.remember_app_message_id(
                                        &record,
                                        app_message_id,
                                        ciphertext_sha256.clone(),
                                    )?;
                                    self.observe_direct_application(&conversation_id);
                                    output = merge_outputs(
                                        output,
                                        self.apply_announced_peer_bundle(
                                            &conversation_id,
                                            &inbound_peer_user_id,
                                            bundle,
                                            inbound_lane,
                                        )?,
                                    );
                                }
                                ApplicationPlaintextDecision::ContactAccepted {
                                    app_message_id,
                                    ..
                                } => {
                                    self.remember_app_message_id(
                                        &record,
                                        app_message_id,
                                        ciphertext_sha256.clone(),
                                    )?;
                                    self.observe_direct_application(&conversation_id);
                                    output = merge_outputs(
                                        output,
                                        self.promote_pending_outbound_contact(
                                            &inbound_peer_user_id,
                                            "contact_accepted_app",
                                        )?,
                                    );
                                }
                                ApplicationPlaintextDecision::ContactRemoved { app_message_id } => {
                                    self.remember_app_message_id(
                                        &record,
                                        app_message_id,
                                        ciphertext_sha256.clone(),
                                    )?;
                                    output = merge_outputs(
                                        output,
                                        self.apply_peer_contact_removed(
                                            &inbound_peer_user_id,
                                            &conversation_id,
                                        )?,
                                    );
                                }
                                ApplicationPlaintextDecision::GroupWelcomePickup {
                                    group_id,
                                    title,
                                    descriptor,
                                    app_message_id,
                                } => {
                                    self.remember_app_message_id(
                                        &record,
                                        app_message_id,
                                        ciphertext_sha256.clone(),
                                    )?;
                                    self.observe_direct_application(&conversation_id);
                                    if let Some(state) =
                                        self.state.conversations.get_mut(&conversation_id)
                                    {
                                        if let Some(message) =
                                            state.messages.iter_mut().rev().find(|message| {
                                                message.message_id == record.message_id
                                            })
                                        {
                                            message.plaintext =
                                                Some(format!("Group invite: {title}"));
                                            message.message_type =
                                                MessageType::ControlGroupWelcomePickup;
                                        }
                                    }
                                    if !self.state.group_states.contains_key(&group_id) {
                                        output = merge_outputs(
                                            output,
                                            self.stage_welcome_pickup(
                                                group_id,
                                                descriptor,
                                                Some(title),
                                                Some(inbound_peer_user_id.clone()),
                                                true,
                                            )?,
                                        );
                                    }
                                }
                                ApplicationPlaintextDecision::DuplicateAppMessage {
                                    app_message_id,
                                } => {
                                    log::info!(
                                        "handle_inbox_records: acking duplicate protected app message {} for delivery {}",
                                        redact_id("app", &app_message_id),
                                        redact_id("msg", &record.message_id)
                                    );
                                }
                                ApplicationPlaintextDecision::RejectedProtocol { reason } => {
                                    log::warn!(
                                        "handle_inbox_records: rejecting MLS application delivery {} after open: {}",
                                        redact_id("msg", &record.message_id),
                                        reason
                                    );
                                }
                            }
                            if let Ok(summary) = self
                                .state
                                .mls_adapter
                                .as_ref()
                                .ok_or_else(|| {
                                    CoreError::invalid_state("mls adapter is not initialized")
                                })?
                                .export_group_summary(&conversation_id)
                            {
                                self.state
                                    .mls_summaries
                                    .insert(conversation_id.clone(), summary);
                            }
                            self.finish_mls_apply_pending(
                                &device_id,
                                &conversation_id,
                                &mut pending_recovery_conversations,
                            );
                            touched_mls_conversation_ids.insert(conversation_id.clone());
                            touched_recovery_context_ids.insert(conversation_id.clone());
                        }
                        IngestResult::AppliedCommit { epoch } => {
                            log::info!(
                                "handle_inbox_records: unexpected AppliedCommit for application message {} in conversation {}, epoch={}",
                                record.message_id,
                                conversation_id,
                                epoch
                            );
                            if let Ok(summary) = self
                                .state
                                .mls_adapter
                                .as_ref()
                                .ok_or_else(|| {
                                    CoreError::invalid_state("mls adapter is not initialized")
                                })?
                                .export_group_summary(&conversation_id)
                            {
                                self.state
                                    .mls_summaries
                                    .insert(conversation_id.clone(), summary);
                            }
                            self.finish_mls_apply_pending(
                                &device_id,
                                &conversation_id,
                                &mut pending_recovery_conversations,
                            );
                            touched_mls_conversation_ids.insert(conversation_id.clone());
                            touched_recovery_context_ids.insert(conversation_id.clone());
                        }
                        IngestResult::AppliedProposal => {}
                        IngestResult::AppliedWelcome { epoch } => {
                            // Unexpected on this path, so assume the worst of
                            // the leaf it admitted.
                            self.initialize_direct_pcs_after_join(&conversation_id, true)?;
                            log::info!(
                                "handle_inbox_records: unexpected AppliedWelcome for application message {} in conversation {}, epoch={}",
                                record.message_id,
                                conversation_id,
                                epoch
                            );
                            if let Ok(summary) = self
                                .state
                                .mls_adapter
                                .as_ref()
                                .ok_or_else(|| {
                                    CoreError::invalid_state("mls adapter is not initialized")
                                })?
                                .export_group_summary(&conversation_id)
                            {
                                self.state
                                    .mls_summaries
                                    .insert(conversation_id.clone(), summary);
                            }
                            self.drop_superseded_commits(&device_id, &conversation_id, epoch);
                            self.finish_mls_apply_pending(
                                &device_id,
                                &conversation_id,
                                &mut pending_recovery_conversations,
                            );
                            touched_mls_conversation_ids.insert(conversation_id.clone());
                            touched_recovery_context_ids.insert(conversation_id.clone());
                            output.effects.extend(
                                self.rotate_local_key_package_after_welcome(inline_ciphertext)?,
                            );
                            output.state_update.contacts_changed = true;
                        }
                        unapplied @ (IngestResult::Rejected(_) | IngestResult::Deferred(_)) => {
                            let (record_retention, extra) = self.dispose_unapplied_mls_ingest(
                                &record,
                                &conversation_id,
                                &device_id,
                                &unapplied,
                                &mut touched_recovery_context_ids,
                                &mut pending_recovery_conversations,
                            )?;
                            output = merge_outputs(output, extra);
                            retention = record_retention;
                        }
                    }
                }
                if retention == RecordRetention::Discarded {
                    let sync_state = self
                        .state
                        .sync_states
                        .entry(device_id.clone())
                        .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                    SyncEngine::release_quarantined(sync_state, record.seq);
                }
                // Ack-always: see `RecordRetention`.
                advance_contiguous_ack(&mut contiguous_ack, &mut deferred_ackable_seqs, record.seq);
                processed_records.push(record);
                continue;
            }
            let is_mls_protocol = matches!(
                inbound_message_type,
                MessageType::MlsApplication
                    | MessageType::MlsCommit
                    | MessageType::MlsProposal
                    | MessageType::MlsWelcome
            );
            let apply_effect = if is_mls_protocol {
                crate::conversation::AppliedEnvelopeEffect::default()
            } else {
                let effect = self.record_authenticated_inbound(
                    &conversation_id,
                    &inbound_peer_user_id,
                    inbound_message_type,
                    &record,
                    &mut output,
                )?;
                touched_conversation_ids.insert(conversation_id.clone());
                effect
            };

            let mut retention = RecordRetention::Discarded;
            if !apply_effect.duplicate_message
                || matches!(
                    inbound_message_type,
                    MessageType::MlsCommit | MessageType::MlsWelcome
                )
            {
                match inbound_message_type {
                    MessageType::MlsApplication
                    | MessageType::MlsCommit
                    | MessageType::MlsProposal
                    | MessageType::MlsWelcome => {
                        // A commit racing our own for the same base epoch is
                        // settled here, before ingest: the winner discards it
                        // with no state change, the loser repairs itself.
                        let mut arbitrated = false;
                        if inbound_message_type == MessageType::MlsCommit {
                            let commit = authenticated_commit.as_ref().ok_or_else(|| {
                                CoreError::invalid_state(
                                    "resolved direct commit is missing authentication proof",
                                )
                            })?;
                            if let Some(extra) = self.direct_pcs_arbitration(
                                &conversation_id,
                                commit,
                                record.received_at,
                            )? {
                                output = merge_outputs(output, extra);
                                self.finish_mls_apply_pending(
                                    &device_id,
                                    &conversation_id,
                                    &mut pending_recovery_conversations,
                                );
                                touched_mls_conversation_ids.insert(conversation_id.clone());
                                touched_recovery_context_ids.insert(conversation_id.clone());
                                arbitrated = true;
                            }
                        }
                        if arbitrated {
                            // Terminal for this record.
                        } else {
                            let previous_wrap = if matches!(
                                inbound_message_type,
                                MessageType::MlsCommit | MessageType::MlsWelcome
                            ) {
                                self.capture_previous_inbound_wrap(&conversation_id)?
                            } else {
                                None
                            };
                            // A Welcome that replaces a session retires its keys;
                            // the previous epoch's too, for a peer one commit behind.
                            let retiring_prev = if inbound_message_type == MessageType::MlsWelcome {
                                self.state
                                    .conversations
                                    .get(&conversation_id)
                                    .and_then(|state| state.lanes.as_ref())
                                    .and_then(|lanes| lanes.wrap_prev.clone())
                            } else {
                                None
                            };
                            match self.ingest_inbound_mls(
                                &conversation_id,
                                inbound_message_type,
                                &inbound_payload_b64,
                                welcome_author.clone(),
                            )? {
                                IngestResult::AppliedApplication(application) => {
                                    touched_conversation_ids.insert(conversation_id.clone());
                                    self.record_authenticated_inbound(
                                        &conversation_id,
                                        &inbound_peer_user_id,
                                        inbound_message_type,
                                        &record,
                                        &mut output,
                                    )?;
                                    log::info!(
                                        "handle_inbox_records: AppliedApplication for message {}, plaintext len={}",
                                        redact_id("msg", &record.message_id),
                                        application.plaintext.len()
                                    );
                                    if let Some(state) =
                                        self.state.conversations.get_mut(&conversation_id)
                                    {
                                        if let Some(message) = state
                                            .messages
                                            .iter_mut()
                                            .find(|message| message.message_id == record.message_id)
                                        {
                                            message.plaintext =
                                                String::from_utf8(application.plaintext).ok();
                                            log::info!(
                                                "handle_inbox_records: stored plaintext for message {}",
                                                redact_id("msg", &record.message_id)
                                            );
                                        } else {
                                            log::warn!(
                                                "handle_inbox_records: Could not find message {} in conversation {} to set plaintext",
                                                redact_id("msg", &record.message_id),
                                                redact_id("conversation", &conversation_id)
                                            );
                                        }
                                    } else {
                                        log::warn!(
                                            "handle_inbox_records: Conversation {} not found for message {}",
                                            redact_id("conversation", &conversation_id),
                                            redact_id("msg", &record.message_id)
                                        );
                                    }
                                    if let Ok(summary) = self
                                        .state
                                        .mls_adapter
                                        .as_ref()
                                        .ok_or_else(|| {
                                            CoreError::invalid_state(
                                                "mls adapter is not initialized",
                                            )
                                        })?
                                        .export_group_summary(&conversation_id)
                                    {
                                        self.state
                                            .mls_summaries
                                            .insert(conversation_id.clone(), summary);
                                    }
                                    self.finish_mls_apply_pending(
                                        &device_id,
                                        &conversation_id,
                                        &mut pending_recovery_conversations,
                                    );
                                    touched_mls_conversation_ids.insert(conversation_id.clone());
                                    touched_recovery_context_ids.insert(conversation_id.clone());
                                    if self.direct_relationship_open_for_record(
                                        &inbound_peer_user_id,
                                        &conversation_id,
                                    ) {
                                        output = merge_outputs(
                                            output,
                                            self.promote_pending_outbound_contact(
                                                &inbound_peer_user_id,
                                                "verified_inbound_mls_application",
                                            )?,
                                        );
                                    }
                                }
                                IngestResult::AppliedCommit { epoch } => {
                                    touched_conversation_ids.insert(conversation_id.clone());
                                    let base_epoch_key =
                                        previous_wrap.as_ref().and_then(|wrap| wrap.commit_key);
                                    self.install_previous_inbound_wrap(
                                        &conversation_id,
                                        previous_wrap,
                                    );
                                    if let (Some(commit), Some(wrap_key)) =
                                        (authenticated_commit.as_ref(), base_epoch_key)
                                    {
                                        self.record_peer_commit_witness(
                                            &conversation_id,
                                            commit,
                                            wrap_key,
                                            record.received_at,
                                        );
                                    }
                                    self.record_authenticated_inbound(
                                        &conversation_id,
                                        &inbound_peer_user_id,
                                        inbound_message_type,
                                        &record,
                                        &mut output,
                                    )?;
                                    log::info!(
                                        "handle_inbox_records: AppliedCommit for message {} in conversation {}, epoch={}",
                                        record.message_id,
                                        conversation_id,
                                        epoch
                                    );
                                    // To merge, this commit had to match our live
                                    // epoch, which every commit of ours created or
                                    // passed — the peer followed them all and can
                                    // no longer race us there. Closes the
                                    // arbitration window, and deliberately leaves
                                    // our rotation debt alone: a peer commit does
                                    // not replace our leaf key, so it heals nothing
                                    // of ours.
                                    self.peer_seen_in_session(
                                        &conversation_id,
                                        authenticated_commit
                                            .as_ref()
                                            .map_or(u64::MAX, |commit| commit.base_epoch),
                                    );
                                    if let Ok(summary) = self
                                        .state
                                        .mls_adapter
                                        .as_ref()
                                        .ok_or_else(|| {
                                            CoreError::invalid_state(
                                                "mls adapter is not initialized",
                                            )
                                        })?
                                        .export_group_summary(&conversation_id)
                                    {
                                        self.state
                                            .mls_summaries
                                            .insert(conversation_id.clone(), summary);
                                    }
                                    self.finish_mls_apply_pending(
                                        &device_id,
                                        &conversation_id,
                                        &mut pending_recovery_conversations,
                                    );
                                    touched_mls_conversation_ids.insert(conversation_id.clone());
                                    touched_recovery_context_ids.insert(conversation_id.clone());
                                    if self.direct_relationship_open_for_record(
                                        &inbound_peer_user_id,
                                        &conversation_id,
                                    ) {
                                        output = merge_outputs(
                                            output,
                                            self.promote_pending_outbound_contact(
                                                &inbound_peer_user_id,
                                                "verified_inbound_mls_commit",
                                            )?,
                                        );
                                    }
                                }
                                IngestResult::AppliedProposal => {
                                    touched_conversation_ids.insert(conversation_id.clone());
                                    self.record_authenticated_inbound(
                                        &conversation_id,
                                        &inbound_peer_user_id,
                                        inbound_message_type,
                                        &record,
                                        &mut output,
                                    )?;
                                }
                                IngestResult::AppliedWelcome { epoch } => {
                                    touched_conversation_ids.insert(conversation_id.clone());
                                    let replaces_session =
                                        self.state.conversations.contains_key(&conversation_id);
                                    if !replaces_session {
                                        let author_device_id = welcome_author
                                            .as_ref()
                                            .map(|author| author.device_id.clone())
                                            .ok_or_else(|| {
                                                CoreError::invalid_state(
                                                    "authenticated Welcome is missing its author",
                                                )
                                            })?;
                                        let mut local = ConversationManager::create_direct_conversation_with_id(
                                            conversation_id.clone(),
                                            &local_user_id,
                                            &recipient,
                                            &inbound_peer_user_id,
                                            &[author_device_id],
                                        )?;
                                        local.conversation.updated_at = record.received_at;
                                        self.state
                                            .conversations
                                            .insert(conversation_id.clone(), local);
                                    }
                                    self.adopt_welcome_lanes(
                                        &conversation_id,
                                        &record.envelope.lane,
                                    );
                                    // Establishment: the Welcome has passed
                                    // its check, so this inbox may now admit
                                    // records under the token it came with.
                                    // Not before: the host released only this
                                    // record, and nothing else under the token
                                    // gets in until this device says so.
                                    let first_contact = welcome_admission
                                        .map_or(!replaces_session, |admission| {
                                            admission == WelcomeAdmission::FirstContact
                                        });
                                    if first_contact {
                                        output = merge_outputs(
                                            output,
                                            self.register_accepted_lane(
                                                record.envelope.lane.clone(),
                                            )?,
                                        );
                                    }
                                    if let Some(author) = welcome_author.as_ref() {
                                        for retired in
                                            [previous_wrap.as_ref(), retiring_prev.as_ref()]
                                                .into_iter()
                                                .flatten()
                                        {
                                            if let Some(key) = retired.commit_key {
                                                self.record_retired_session_witness(
                                                    &conversation_id,
                                                    retired.epoch,
                                                    &author.device_id,
                                                    key,
                                                    record.received_at,
                                                );
                                            }
                                        }
                                    }
                                    if matches!(
                                        welcome_admission,
                                        Some(WelcomeAdmission::RaceReentry { .. })
                                    ) {
                                        self.record_joined_rebuild_welcome(
                                            &conversation_id,
                                            &inbound_payload_b64,
                                            record.received_at,
                                        );
                                    }
                                    if let Some(state) =
                                        self.state.conversations.get_mut(&conversation_id)
                                    {
                                        state.rebuild.settled();
                                        // A side that waited out a lost group
                                        // has one again, from its peer.
                                        if state.conversation.state
                                            == ConversationState::NeedsRebuild
                                        {
                                            state.conversation.state = ConversationState::Active;
                                            state.recovery_status = RecoveryStatus::Healthy;
                                        }
                                    }
                                    self.initialize_direct_pcs_after_join(
                                        &conversation_id,
                                        welcome_admission.map_or(replaces_session, |admission| {
                                            admission.rotate_now()
                                        }),
                                    )?;
                                    // Before the peer is recorded as seen here,
                                    // which would let the kept frames go unsent.
                                    self.resend_unconfirmed_frames(&conversation_id)?;
                                    // A replacement Welcome is an accepted
                                    // successor for an existing conversation.
                                    // The gate still refuses while any old
                                    // outbox or provider copy remains.
                                    if replaces_session {
                                        if let Some(state) =
                                            self.state.conversations.get_mut(&conversation_id)
                                        {
                                            state.pcs.pcs_successor_accepted_epoch = Some(epoch);
                                        }
                                        self.try_complete_direct_recover(&conversation_id);
                                    }
                                    self.record_authenticated_inbound(
                                        &conversation_id,
                                        &inbound_peer_user_id,
                                        inbound_message_type,
                                        &record,
                                        &mut output,
                                    )?;
                                    log::info!(
                                        "handle_inbox_records: AppliedWelcome for message {} in conversation {}, epoch={}",
                                        record.message_id,
                                        conversation_id,
                                        epoch
                                    );
                                    if let Ok(summary) = self
                                        .state
                                        .mls_adapter
                                        .as_ref()
                                        .ok_or_else(|| {
                                            CoreError::invalid_state(
                                                "mls adapter is not initialized",
                                            )
                                        })?
                                        .export_group_summary(&conversation_id)
                                    {
                                        self.state
                                            .mls_summaries
                                            .insert(conversation_id.clone(), summary);
                                    }
                                    self.drop_superseded_commits(
                                        &device_id,
                                        &conversation_id,
                                        epoch,
                                    );
                                    self.finish_mls_apply_pending(
                                        &device_id,
                                        &conversation_id,
                                        &mut pending_recovery_conversations,
                                    );
                                    touched_mls_conversation_ids.insert(conversation_id.clone());
                                    touched_recovery_context_ids.insert(conversation_id.clone());
                                    output.effects.extend(
                                        self.rotate_local_key_package_after_welcome(
                                            &inbound_payload_b64,
                                        )?,
                                    );
                                    output.state_update.contacts_changed = true;
                                    if self.direct_relationship_open_for_record(
                                        &inbound_peer_user_id,
                                        &conversation_id,
                                    ) {
                                        output = merge_outputs(
                                            output,
                                            self.promote_pending_outbound_contact(
                                                &inbound_peer_user_id,
                                                "verified_inbound_mls_welcome",
                                            )?,
                                        );
                                        // Joining the session is what the
                                        // inviter is waiting to learn, and this
                                        // is the only moment at which we can
                                        // tell them without asking anyone:
                                        // the peer is MLS-authenticated, the
                                        // group is applied, and the outbound
                                        // lane was just adopted from the
                                        // Welcome. Nothing here comes from a
                                        // host, which is the point — an inbox
                                        // cannot name a conversation, so it can
                                        // never be the one to say who joined.
                                        // Harmless on a rebuild: a peer that is
                                        // not pending promotes to nothing.
                                        self.enqueue_protected_app(
                                            &conversation_id,
                                            ProtectedPayloadKind::ContactAccepted,
                                            "{}".to_string(),
                                        )?;
                                        if !first_contact {
                                            self.announce_lane_after_rebuild(&conversation_id);
                                        }
                                    }
                                }
                                unapplied @ (IngestResult::Rejected(_)
                                | IngestResult::Deferred(_)) => {
                                    let (record_retention, extra) = self
                                        .dispose_unapplied_mls_ingest(
                                            &record,
                                            &conversation_id,
                                            &device_id,
                                            &unapplied,
                                            &mut touched_recovery_context_ids,
                                            &mut pending_recovery_conversations,
                                        )?;
                                    output = merge_outputs(output, extra);
                                    retention = record_retention;
                                }
                            }
                        }
                    }
                    _ => {
                        if apply_effect.identity_refresh_needed {
                            let peer_user_id = self.peer_user_for_conversation(&conversation_id)?;
                            output =
                                merge_outputs(output, self.refresh_identity_state(peer_user_id)?);
                        }
                        if apply_effect.membership_refresh_needed {
                            touched_recovery_context_ids.insert(conversation_id.clone());
                            output = merge_outputs(
                                output,
                                self.reconcile_conversation_membership(conversation_id.clone())?,
                            );
                        }
                        if apply_effect.needs_rebuild {
                            output = merge_outputs(
                                output,
                                self.escalate_conversation_to_rebuild(
                                    &conversation_id,
                                    RecoveryEscalationReason::ExplicitNeedsRebuildControl,
                                    "conversation received explicit rebuild control message",
                                )?,
                            );
                            touched_recovery_context_ids.insert(conversation_id.clone());
                        }
                    }
                }
            }

            if retention == RecordRetention::Discarded {
                let sync_state = self
                    .state
                    .sync_states
                    .entry(device_id.clone())
                    .or_insert_with(|| SyncEngine::new_device_state(&device_id));
                SyncEngine::release_quarantined(sync_state, record.seq);
            }
            // Ack-always: see `RecordRetention`.
            advance_contiguous_ack(&mut contiguous_ack, &mut deferred_ackable_seqs, record.seq);
            processed_records.push(record);
        }

        // PCS rotation is decided here, on settled state, never part-way
        // through the loop above. A device returning from a long absence
        // drains a backlog whose tail may hold the peer's own commit; deciding
        // per record would cross the threshold and fire before reading it,
        // manufacturing a collision that never existed.
        let mut rotated_conversation_ids = Vec::new();
        for conversation_id in touched_conversation_ids.iter().cloned().collect::<Vec<_>>() {
            if self.maybe_rotate_direct_pcs(&conversation_id)? {
                touched_mls_conversation_ids.insert(conversation_id.clone());
                // The new epoch may have made quarantined records applicable.
                pending_recovery_conversations.insert(conversation_id.clone());
                rotated_conversation_ids.push(conversation_id);
            }
        }

        {
            let sync_state = self
                .state
                .sync_states
                .entry(device_id.clone())
                .or_insert_with(|| SyncEngine::new_device_state(&device_id));
            for record in &processed_records {
                SyncEngine::commit_fetched_record(sync_state, record);
            }
            SyncEngine::clear_sync_failures(sync_state);
        }
        let ack = {
            let sync_state = self
                .state
                .sync_states
                .entry(device_id.clone())
                .or_insert_with(|| SyncEngine::new_device_state(&device_id));
            SyncEngine::ack_up_to(sync_state, contiguous_ack)
        };
        // The host a move left behind is read, never acknowledged: the device
        // keeps no state there, and its records expire on their own.
        if ack.ack_seq > 0 && !is_previous_inbox_key(&device_id) {
            self.state.pending_acks.insert(
                ack.device_id.clone(),
                PendingAckState {
                    ack,
                    retries: 0,
                    in_flight: false,
                },
            );
            touched_pending_ack_device_ids.insert(device_id.clone());
        }
        // A peer whose frame arrived at the current host has followed a move,
        // so the host left behind need not be read for it any more.
        if !is_previous_inbox_key(&device_id) {
            self.note_peers_followed(&touched_conversation_ids);
        }
        let pending_recovery_conversations_for_persist = pending_recovery_conversations.clone();
        output = merge_outputs(
            output,
            self.process_pending_recovery_batch(
                &device_id,
                pending_recovery_conversations,
                allow_pending_replay,
            )?,
        );
        for conversation_id in pending_recovery_conversations_for_persist {
            if !self.awaits_welcome_for_conversation(&device_id, &conversation_id) {
                self.clear_recovery_context_as_healthy(&conversation_id);
            }
            touched_conversation_ids.insert(conversation_id.clone());
            touched_recovery_context_ids.insert(conversation_id);
        }
        let mut persist_ops = Vec::new();
        // A rotation merged the new leaf key into the MLS state; its commit
        // envelope has to reach disk in the same batch. If only the merge
        // survived a crash the peer would be stranded forever, because the
        // commit bytes are gone once the pending commit is consumed.
        for conversation_id in &rotated_conversation_ids {
            persist_ops.extend(self.direct_send_persist_ops(conversation_id));
        }
        persist_ops.extend(
            touched_conversation_ids
                .into_iter()
                .map(|conversation_id| PersistOp::SaveConversation { conversation_id }),
        );
        persist_ops.extend(
            touched_mls_conversation_ids
                .into_iter()
                .map(|conversation_id| PersistOp::SaveMlsState { conversation_id }),
        );
        persist_ops.extend(
            touched_sync_device_ids
                .into_iter()
                .map(|device_id| PersistOp::SaveSyncState { device_id }),
        );
        persist_ops.extend(
            touched_pending_ack_device_ids
                .into_iter()
                .map(|device_id| PersistOp::SavePendingAck { device_id }),
        );
        persist_ops.extend(
            touched_recovery_context_ids
                .into_iter()
                .map(|conversation_id| {
                    if self.state.recovery_contexts.contains_key(&conversation_id) {
                        PersistOp::SaveRecoveryContext { conversation_id }
                    } else {
                        PersistOp::DeleteRecoveryContext { conversation_id }
                    }
                }),
        );
        if !persist_ops.is_empty() {
            output = merge_outputs(
                CoreOutput {
                    state_update: CoreStateUpdate::default(),
                    effects: vec![persist_effect(&self.state, persist_ops)],
                    view_model: None,
                },
                output,
            );
        }
        refresh_persist_effect_snapshots(&mut output, &self.state);
        self.merge_with_transport_flush(output)
    }

    fn record_authenticated_inbound(
        &mut self,
        conversation_id: &str,
        peer_user_id: &str,
        message_type: MessageType,
        record: &InboxRecord,
        output: &mut CoreOutput,
    ) -> CoreResult<crate::conversation::AppliedEnvelopeEffect> {
        let effect = {
            let conversation = self
                .state
                .conversations
                .get_mut(conversation_id)
                .ok_or_else(|| CoreError::invalid_input("conversation does not exist"))?;
            ConversationManager::apply_incoming_envelope(
                conversation,
                &record.envelope,
                peer_user_id,
                "",
                message_type,
                record.received_at,
                Vec::new(),
            )?
        };
        if !effect.duplicate_message {
            output.state_update.messages_changed = true;
            output.state_update.conversations_changed = true;
            output
                .view_model
                .get_or_insert_with(CoreViewModel::default)
                .messages
                .push(MessageSummary {
                    conversation_id: conversation_id.to_string(),
                    message_id: record.message_id.clone(),
                    message_type,
                });
        }
        Ok(effect)
    }

    pub(super) fn handle_unsuccessful_request(
        &mut self,
        request: PendingRequest,
        status: u16,
        body: Option<String>,
    ) -> CoreResult<CoreOutput> {
        match request {
            PendingRequest::ClaimKeyPackage {
                creation_id,
                user_id,
                device_id,
            } => {
                let code = body.as_deref().and_then(|value| {
                    serde_json::from_str::<serde_json::Value>(value)
                        .ok()
                        .and_then(|json| json.get("code")?.as_str().map(str::to_owned))
                });
                if status == 404 && code.as_deref() == Some("pool_empty") {
                    return self.handle_key_package_claim_pool_empty(creation_id, user_id, device_id);
                }
                self.abort_key_package_claim_batch(
                    &creation_id,
                    format!("key package claim returned status {status} for {user_id}/{device_id}"),
                )
            }
            PendingRequest::ReplenishKeyPackagePool | PendingRequest::KeyPackagePoolCount => {
                Ok(CoreOutput::default())
            }
            PendingRequest::AppendEnvelope {
                message_id,
                peer_user_id,
            } => self.handle_append_request_failure(
                message_id,
                peer_user_id,
                crate::error::AppErrorV1::from_http_response(
                    status,
                    body.as_deref().unwrap_or_default(),
                ),
            ),
            PendingRequest::Ack { device_id, .. } => {
                if status >= 500 {
                    if let Some(ack) = self.state.pending_acks.get_mut(&device_id) {
                        ack.in_flight = false;
                        ack.retries = ack.retries.saturating_add(1);
                        if ack.retries < MAX_TRANSPORT_RETRIES {
                            let timer_id = format!("retry_ack:{device_id}");
                            return Ok(CoreOutput {
                                state_update: CoreStateUpdate {
                                    system_statuses_changed: vec![
                                        SystemStatus::TemporaryNetworkFailure,
                                    ],
                                    ..CoreStateUpdate::default()
                                },
                                effects: vec![CoreEffect::ScheduleTimer {
                                    timer: TimerEffect {
                                        delay_ms: retry_delay_ms(
                                            &timer_id,
                                            u32::from(ack.retries),
                                        ),
                                        timer_id,
                                    },
                                }],
                                view_model: None,
                            });
                        }
                    }
                } else {
                    self.state.pending_acks.remove(&device_id);
                }
                Ok(CoreOutput {
                    state_update: CoreStateUpdate {
                        system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![CoreEffect::EmitUserNotification {
                        notification: UserNotificationEffect {
                            status: SystemStatus::TemporaryNetworkFailure,
                            message: body
                                .unwrap_or_else(|| format!("ack request returned status {status}")),
                        },
                    }],
                    view_model: None,
                })
            }
            PendingRequest::GetHead { device_id } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::ScheduleTimer {
                    timer: self.sync_retry_timer(&device_id),
                }],
                view_model: None,
            }),
            PendingRequest::FetchMessages { device_id, .. } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::ScheduleTimer {
                    timer: self.sync_retry_timer(&device_id),
                }],
                view_model: None,
            }),
            PendingRequest::AppendGroupEnvelope {
                group_id,
                message_id,
            } => {
                let code = body.as_deref().and_then(|value| {
                    serde_json::from_str::<serde_json::Value>(value)
                        .ok()
                        .and_then(|json| json.get("error")?.as_str().map(str::to_owned))
                });
                self.handle_group_append_failed(
                    group_id,
                    message_id,
                    status >= 500,
                    Some(status),
                    code,
                    body.or_else(|| Some(format!("group append returned status {status}"))),
                )
            }
            PendingRequest::FetchGroupOutbox { group_id, .. } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: body
                            .map(|body| format!("group outbox fetch failed: {body}"))
                            .unwrap_or_else(|| {
                                format!("group fetch returned status {status} for {group_id}")
                            }),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::PutWelcomePickup {
                group_id,
                device_id,
            }
            | PendingRequest::FetchWelcomePickup {
                group_id,
                device_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: body
                            .map(|body| {
                                format!("welcome pickup transfer failed: {body}")
                            })
                            .unwrap_or_else(|| {
                                format!(
                                    "welcome pickup returned status {status} for {group_id}/{device_id}"
                                )
                            }),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::CreateGroupInvite {
                group_id,
                invite_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: body.unwrap_or_else(|| {
                            format!(
                                "group invite returned status {status} for {group_id}/{invite_id}"
                            )
                        }),
                    },
                }],
                view_model: None,
            }),
            PendingRequest::SubmitGroupJoinRequest {
                group_id,
                request_id,
                ..
            }
            | PendingRequest::DecideGroupJoinRequest {
                group_id,
                request_id,
            } => Ok(CoreOutput {
                state_update: CoreStateUpdate {
                    system_statuses_changed: vec![SystemStatus::TemporaryNetworkFailure],
                    ..CoreStateUpdate::default()
                },
                effects: vec![CoreEffect::EmitUserNotification {
                    notification: UserNotificationEffect {
                        status: SystemStatus::TemporaryNetworkFailure,
                        message: body.unwrap_or_else(|| {
                            format!(
                                "group join returned status {status} for {group_id}/{request_id}"
                            )
                        }),
                    },
                }],
                view_model: None,
            }),
        }
    }

    pub(super) fn handle_append_delivery_result(
        &mut self,
        message_id: &str,
        result: &AppendEnvelopeResult,
    ) -> AppendDeliveryOutput {
        // Find the pending outbox item to get plaintext and conversation info
        let pending_item = self
            .state
            .pending_outbox
            .iter()
            .find(|item| item.envelope.mid == message_id);

        let peer_user_id = pending_item
            .map(|item| item.peer_user_id.clone())
            .unwrap_or_else(|| "peer".into());

        let plaintext_cache = pending_item.and_then(|item| item.plaintext_cache.clone());
        let app_message_id = pending_item.and_then(|item| item.app_message_id.clone());

        let envelope = pending_item.map(|item| item.envelope.clone());

        let AppendEnvelopeResult {} = result;
        let append_result = AppendResultSummary::default();
        let protocol_only_contact_control = false;
        let current_relationship_removed = self
            .state
            .contacts
            .get(&peer_user_id)
            .is_some_and(|contact| Self::relationship_is_removed(&contact.relationship_status));
        let contact_changed = if protocol_only_contact_control || current_relationship_removed {
            false
        } else {
            false
        };
        let contacts = if contact_changed {
            self.contact_summaries()
        } else {
            Vec::new()
        };

        if protocol_only_contact_control {
            return AppendDeliveryOutput {
                output: CoreOutput {
                    state_update: CoreStateUpdate {
                        contacts_changed: contact_changed,
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![],
                    view_model: Some(CoreViewModel {
                        append_result: Some(append_result),
                        contacts,
                        ..CoreViewModel::default()
                    }),
                },
                saved_conversation_id: None,
            };
        }

        let mut saved_conversation_id = None;
        let desired_delivery_state = crate::conversation::StoredMessageDeliveryState::Sent;
        // A successful append result consumes its outbox row. Persist the local
        // bubble for every terminal disposition so refresh/restart cannot make
        // the sender's message disappear.
        let messages_changed = envelope.as_ref().is_some_and(|env| {
            let Some(conversation_id) = self.conversation_id_for_lane(&env.lane) else {
                return false;
            };
            let Some(conv) = self.state.conversations.get_mut(&conversation_id) else {
                return false;
            };
            let existing = conv.messages.iter_mut().find(|stored| {
                stored.message_id == message_id
                    || app_message_id
                        .as_deref()
                        .is_some_and(|app_id| stored.app_message_id.as_deref() == Some(app_id))
            });
            let changed = if let Some(stored) = existing {
                let current = stored.delivery_state;
                let merged = match (current, desired_delivery_state) {
                    (Some(crate::conversation::StoredMessageDeliveryState::Sent), _) => current,
                    (_, crate::conversation::StoredMessageDeliveryState::Sent) => {
                        Some(crate::conversation::StoredMessageDeliveryState::Sent)
                    }
                    (
                        Some(crate::conversation::StoredMessageDeliveryState::PendingApproval),
                        crate::conversation::StoredMessageDeliveryState::Failed,
                    ) => current,
                    _ => Some(desired_delivery_state),
                };
                let request_id = stored.message_request_id.clone();
                let storage_refs = env
                    .storage_ref
                    .as_ref()
                    .map(|reference| {
                        vec![StorageRef {
                            kind: "attachment".into(),
                            object_ref: reference.object_ref.clone(),
                            size_bytes: reference.size,
                            mime_type: "application/octet-stream".into(),
                            file_name: None,
                            expires_at: None,
                        }]
                    })
                    .unwrap_or_default();
                let changed = stored.delivery_state != merged
                    || stored.plaintext != plaintext_cache
                    || stored.storage_refs != storage_refs;
                stored.delivery_state = merged;
                stored.message_request_id = request_id;
                stored.plaintext = plaintext_cache.clone();
                stored.recipient_device_id = env.recipient_device_id.clone();
                if !storage_refs.is_empty() {
                    stored.storage_refs = storage_refs;
                }
                changed
            } else {
                let storage_refs = env
                    .storage_ref
                    .as_ref()
                    .map(|reference| {
                        vec![StorageRef {
                            kind: "attachment".into(),
                            object_ref: reference.object_ref.clone(),
                            size_bytes: reference.size,
                            mime_type: "application/octet-stream".into(),
                            file_name: None,
                            expires_at: None,
                        }]
                    })
                    .unwrap_or_default();
                conv.messages.push(crate::conversation::StoredMessage {
                    message_id: message_id.to_string(),
                    app_message_id: app_message_id.clone(),
                    mls_ciphertext_sha256: None,
                    sender_user_id: self
                        .state
                        .local_identity
                        .as_ref()
                        .map(|identity| identity.user_identity.user_id.clone()),
                    sender_device_id: self
                        .state
                        .local_identity
                        .as_ref()
                        .map(|identity| identity.device_identity.device_id.clone())
                        .unwrap_or_default(),
                    recipient_device_id: env.recipient_device_id.clone(),
                    message_type: MessageType::MlsApplication,
                    created_at: current_unix_millis(0),
                    plaintext: plaintext_cache.clone(),
                    storage_refs,
                    delivery_state: Some(desired_delivery_state),
                    message_request_id: None,
                });
                conv.last_message_type = Some(MessageType::MlsApplication);
                true
            };
            if changed {
                saved_conversation_id = Some(conversation_id);
            }
            changed
        });

        // Every well-formed reply is a delivery. The inbox reports a sequence
        // number and nothing else, so there is no "not accepted" branch to
        // take; a failure to reach it at all is an HTTP failure and is handled
        // as one by the caller.
        AppendDeliveryOutput {
            output: CoreOutput {
                state_update: CoreStateUpdate {
                    messages_changed,
                    conversations_changed: messages_changed,
                    contacts_changed: contact_changed,
                    ..CoreStateUpdate::default()
                },
                effects: vec![],
                view_model: Some(CoreViewModel {
                    append_result: Some(append_result),
                    contacts,
                    ..CoreViewModel::default()
                }),
            },
            saved_conversation_id,
        }
    }

    pub(super) fn message_requests_output(&self, requests: Vec<MessageRequestItem>) -> CoreOutput {
        CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects: vec![],
            view_model: Some(CoreViewModel {
                message_requests: requests,
                ..CoreViewModel::default()
            }),
        }
    }

    pub(super) fn message_request_action_output(
        &mut self,
        result: MessageRequestActionResult,
    ) -> CoreResult<CoreOutput> {
        let message = match result.action {
            MessageRequestAction::Accept => {
                format!("accepted message request {}", result.request_id)
            }
            MessageRequestAction::Reject => {
                format!("rejected message request {}", result.request_id)
            }
        };
        // Always empty. The core has no local request -> peer mapping at this
        // point, and the host must not supply one: naming a conversation is
        // exactly what an inbox is not allowed to do. Every caller resolves the
        // sender from the Welcome it previewed before accepting.
        let sender_user_id = String::new();
        let status_output = CoreOutput {
            state_update: CoreStateUpdate::default(),
            effects: vec![CoreEffect::EmitUserNotification {
                notification: UserNotificationEffect {
                    status: SystemStatus::SyncInProgress,
                    message: message.clone(),
                },
            }],
            view_model: Some(CoreViewModel {
                message_request_action: Some(MessageRequestActionSummary {
                    accepted: result.accepted,
                    request_id: result.request_id.clone(),
                    sender_user_id,
                    promoted_count: result.promoted_count,
                    action: result.action,
                }),
                banners: vec![SystemBanner {
                    status: SystemStatus::SyncInProgress,
                    message,
                }],
                ..CoreViewModel::default()
            }),
        };
        if result.accepted && result.action == MessageRequestAction::Accept {
            // Fetch what the accept just released into the record stream. The
            // Welcome is in there, and applying it is what tells the sender we
            // joined -- see the AppliedWelcome arm of `handle_inbox_records`.
            let device_id = self.local_device_id_required()?;
            let output = self.sync_inbox(device_id, None)?;
            return Ok(merge_outputs(output, status_output));
        }
        Ok(status_output)
    }
}

fn normalize_storage_origin(value: &str) -> CoreResult<String> {
    let mut url = url::Url::parse(value)
        .map_err(|_| CoreError::invalid_input("attachment storage origin is not a valid URL"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(CoreError::invalid_input(
            "attachment storage origin contains unsupported URL components",
        ));
    }
    match url.scheme() {
        "https" => {}
        "http" if matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1")) => {}
        _ => {
            return Err(CoreError::invalid_input(
                "attachment storage origin must use HTTPS",
            ));
        }
    }
    let normalized_path = url.path().trim_end_matches('/').to_string();
    url.set_path(if normalized_path.is_empty() {
        "/"
    } else {
        &normalized_path
    });
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn storage_origin_from_download_target(
    download_target: &str,
    blob_ref: &str,
) -> CoreResult<String> {
    let suffix = format!("/v1/storage/blob/{}", urlencoding::encode(blob_ref));
    let origin = download_target.strip_suffix(&suffix).ok_or_else(|| {
        CoreError::invalid_input("prepared blob download target has an unexpected path")
    })?;
    normalize_storage_origin(origin)
}
