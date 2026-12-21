use std::collections::BTreeSet;

use crate::direct_fork::ForkGuard;
use crate::direct_pcs::DirectPcsState;
use crate::direct_rebuild::RebuildAuthority;
use crate::error::{CoreError, CoreResult};
use crate::model::{
    random_opaque_id, Conversation, ConversationKind, ConversationMember, ConversationState,
    DeviceStatusKind, Envelope, MessageType, StorageRef,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConversationModule;

impl ConversationModule {
    pub fn name(&self) -> &'static str {
        "conversation"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_message_id: Option<String>,
    /// SHA-256 of the inbound MLS ciphertext that produced this message.
    /// A replay is only terminal when this proof was durably stored with the
    /// corresponding application message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mls_ciphertext_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_user_id: Option<String>,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub message_type: MessageType,
    pub created_at: u64,
    pub plaintext: Option<String>,
    pub storage_refs: Vec<StorageRef>,
    /// Local delivery state for an outgoing application message. Incoming and
    /// protocol messages leave this unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_state: Option<StoredMessageDeliveryState>,
    /// Inbox message-request identifier returned by the recipient runtime.
    /// It binds a later signed contact-accepted control to the queued message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredMessageDeliveryState {
    Sending,
    Sent,
    PendingApproval,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryStatus {
    Healthy,
    NeedsRecovery,
    NeedsRebuild,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationArchiveMetadata {
    pub peer_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_display_name: Option<String>,
    pub archive_reason: String,
    pub archived_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConversationState {
    pub conversation: Conversation,
    pub messages: Vec<StoredMessage>,
    pub last_message_type: Option<MessageType>,
    pub peer_user_id: String,
    pub last_known_peer_active_devices: BTreeSet<String>,
    pub recovery_status: RecoveryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_metadata: Option<ConversationArchiveMetadata>,
    #[serde(default)]
    pub pcs: DirectPcsState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<ConversationLanes>,
    #[serde(default, skip_serializing_if = "ForkGuard::is_empty")]
    pub fork: ForkGuard,
    #[serde(default, skip_serializing_if = "RebuildAuthority::is_empty")]
    pub rebuild: RebuildAuthority,
    /// This device created the session and sent the Welcome, and the peer
    /// has not been heard from in it yet.
    ///
    /// Until the peer accepts, its host admits nothing under the session's
    /// token and releases only the Welcome from the first-contact queue, so
    /// anything else appended now would be dropped, and the sender, whose
    /// append succeeded, would never know. So nothing but the Welcome leaves:
    /// the rest waits in the persisted outbox, and no rotation is made, which
    /// keeps what waits readable in the epoch the peer joins at and keeps the
    /// peer's first frame readable here. The first frame of the peer's that
    /// authenticates in the session clears it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_peer: bool,
}

/// Per-direction admission tokens and the wrap key for the previous epoch.
///
/// `outbound_dir` is `0` when this side writes C₁ and `1` when it writes C₂.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationLanes {
    pub inbound_lane: String,
    pub outbound_lane: String,
    pub outbound_dir: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_prev: Option<LaneWrapCache>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneWrapCache {
    pub epoch: u64,
    pub key: [u8; 32],
    /// `K_c` of the same epoch. Absent in caches written before commits had
    /// a key of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_key: Option<[u8; 32]>,
}

impl ConversationLanes {
    pub fn inbound_dir(&self) -> u8 {
        if self.outbound_dir == crate::lane_wrap::WRAP_DIR_C1 {
            crate::lane_wrap::WRAP_DIR_C2
        } else {
            crate::lane_wrap::WRAP_DIR_C1
        }
    }

    /// Retire the previous inbound wrap after the concrete PCS recovery gate
    /// has established that no pending race can still use it.
    pub fn clear_previous_inbound_wrap(&mut self) {
        self.wrap_prev = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileMembershipInput<'a> {
    pub local_user_id: &'a str,
    pub local_device_id: &'a str,
    pub peer_user_id: &'a str,
    pub peer_active_device_ids: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileMembershipResult {
    pub changed: bool,
    pub added_devices: Vec<String>,
    pub revoked_devices: Vec<String>,
    pub member_devices: Vec<ConversationMember>,
    pub should_mark_recovery: bool,
    pub should_mark_rebuild: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ConversationManager;

impl ConversationManager {
    pub fn create_direct_conversation(
        local_user_id: &str,
        local_device_id: &str,
        peer_user_id: &str,
        peer_device_ids: &[String],
    ) -> CoreResult<LocalConversationState> {
        Self::create_direct_conversation_with_id(
            direct_conversation_id(local_user_id, peer_user_id),
            local_user_id,
            local_device_id,
            peer_user_id,
            peer_device_ids,
        )
    }

    pub fn create_direct_conversation_with_id(
        conversation_id: String,
        local_user_id: &str,
        local_device_id: &str,
        peer_user_id: &str,
        peer_device_ids: &[String],
    ) -> CoreResult<LocalConversationState> {
        if local_user_id.trim().is_empty() || local_device_id.trim().is_empty() {
            return Err(CoreError::invalid_input(
                "local identity must be available before creating a conversation",
            ));
        }
        if conversation_id.trim().is_empty() {
            return Err(CoreError::invalid_input(
                "conversation_id must not be empty",
            ));
        }
        if peer_user_id.trim().is_empty() {
            return Err(CoreError::invalid_input("peer_user_id must not be empty"));
        }
        if peer_device_ids.is_empty() {
            return Err(CoreError::invalid_input(
                "peer conversation must contain at least one active device",
            ));
        }

        let reconcile = Self::reconcile_direct_membership(
            None,
            ReconcileMembershipInput {
                local_user_id,
                local_device_id,
                peer_user_id,
                peer_active_device_ids: peer_device_ids,
            },
        )?;
        let mut member_users = vec![local_user_id.to_string(), peer_user_id.to_string()];
        member_users.sort();
        member_users.dedup();

        Ok(LocalConversationState {
            conversation: Conversation {
                conversation_id,
                kind: ConversationKind::Direct,
                member_users,
                member_devices: reconcile.member_devices,
                state: ConversationState::Active,
                updated_at: 0,
            },
            messages: Vec::new(),
            last_message_type: None,
            peer_user_id: peer_user_id.to_string(),
            last_known_peer_active_devices: peer_device_ids.iter().cloned().collect(),
            recovery_status: RecoveryStatus::Healthy,
            archive_metadata: None,
            pcs: DirectPcsState::default(),
            lanes: None,
            fork: Default::default(),
            rebuild: Default::default(),
            awaiting_peer: false,
        })
    }

    pub fn reconcile_direct_membership(
        state: Option<&LocalConversationState>,
        input: ReconcileMembershipInput<'_>,
    ) -> CoreResult<ReconcileMembershipResult> {
        if input.local_user_id.trim().is_empty() || input.local_device_id.trim().is_empty() {
            return Err(CoreError::invalid_input(
                "local identity must be available before reconciling a conversation",
            ));
        }
        if input.peer_user_id.trim().is_empty() {
            return Err(CoreError::invalid_input("peer_user_id must not be empty"));
        }
        if input.peer_active_device_ids.is_empty() {
            return Err(CoreError::invalid_input(
                "peer conversation must contain at least one active device",
            ));
        }

        let desired_active: BTreeSet<String> =
            input.peer_active_device_ids.iter().cloned().collect();
        let previous_active = state
            .map(|value| value.last_known_peer_active_devices.clone())
            .unwrap_or_default();

        let added_devices: Vec<String> = desired_active
            .difference(&previous_active)
            .cloned()
            .collect();
        let revoked_devices: Vec<String> = previous_active
            .difference(&desired_active)
            .cloned()
            .collect();

        let mut member_devices = vec![ConversationMember {
            user_id: input.local_user_id.to_string(),
            device_id: input.local_device_id.to_string(),
            status: DeviceStatusKind::Active,
        }];

        let mut peer_devices: BTreeSet<String> = desired_active.clone();
        peer_devices.extend(revoked_devices.iter().cloned());
        for device_id in peer_devices {
            member_devices.push(ConversationMember {
                user_id: input.peer_user_id.to_string(),
                device_id: device_id.clone(),
                status: if desired_active.contains(&device_id) {
                    DeviceStatusKind::Active
                } else {
                    DeviceStatusKind::Revoked
                },
            });
        }

        let changed = !added_devices.is_empty() || !revoked_devices.is_empty();
        Ok(ReconcileMembershipResult {
            changed,
            added_devices,
            revoked_devices,
            member_devices,
            should_mark_recovery: changed,
            should_mark_rebuild: false,
        })
    }

    pub fn apply_reconciled_membership(
        state: &mut LocalConversationState,
        reconcile: &ReconcileMembershipResult,
        peer_active_device_ids: &[String],
        updated_at: u64,
    ) {
        state.conversation.member_devices = reconcile.member_devices.clone();
        state.last_known_peer_active_devices = peer_active_device_ids.iter().cloned().collect();
        state.conversation.updated_at = updated_at;
        if reconcile.should_mark_rebuild {
            state.conversation.state = ConversationState::NeedsRebuild;
            state.recovery_status = RecoveryStatus::NeedsRebuild;
        } else if reconcile.should_mark_recovery {
            state.recovery_status = RecoveryStatus::NeedsRecovery;
        } else if state.conversation.state != ConversationState::NeedsRebuild {
            state.recovery_status = RecoveryStatus::Healthy;
        }
    }

    pub fn apply_incoming_envelope(
        state: &mut LocalConversationState,
        envelope: &Envelope,
        sender_user_id: &str,
        sender_device_id: &str,
        message_type: MessageType,
        created_at: u64,
        storage_refs: Vec<StorageRef>,
    ) -> CoreResult<AppliedEnvelopeEffect> {
        if state
            .lanes
            .as_ref()
            .is_some_and(|lanes| lanes.inbound_lane != envelope.lane)
        {
            return Err(CoreError::invalid_input(
                "incoming envelope lane does not match local conversation",
            ));
        }
        if state
            .messages
            .iter()
            .any(|message| message.message_id == envelope.mid)
        {
            return Ok(AppliedEnvelopeEffect {
                duplicate_message: true,
                ..AppliedEnvelopeEffect::default()
            });
        }

        state.messages.push(StoredMessage {
            message_id: envelope.mid.clone(),
            app_message_id: None,
            mls_ciphertext_sha256: None,
            sender_user_id: Some(sender_user_id.to_string()),
            sender_device_id: sender_device_id.to_string(),
            recipient_device_id: envelope.recipient_device_id.clone(),
            message_type,
            created_at,
            plaintext: None,
            storage_refs,
            delivery_state: None,
            message_request_id: None,
        });
        state.last_message_type = Some(message_type);
        state.conversation.updated_at = created_at;

        let mut effect = AppliedEnvelopeEffect::default();
        match message_type {
            MessageType::ControlConversationNeedsRebuild => {
                state.conversation.state = ConversationState::NeedsRebuild;
                state.recovery_status = RecoveryStatus::NeedsRebuild;
                effect.needs_rebuild = true;
            }
            MessageType::ControlIdentityStateUpdated => {
                state.recovery_status = RecoveryStatus::NeedsRecovery;
                effect.identity_refresh_needed = true;
            }
            MessageType::MlsApplication => {
                state
                    .last_known_peer_active_devices
                    .insert(sender_device_id.to_string());
            }
            _ => {}
        }

        Ok(effect)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AppliedEnvelopeEffect {
    pub identity_refresh_needed: bool,
    pub membership_refresh_needed: bool,
    pub needs_rebuild: bool,
    pub duplicate_message: bool,
}

pub fn direct_conversation_id(_a: &str, _b: &str) -> String {
    random_opaque_id()
}

#[cfg(test)]
mod tests {
    use super::{
        ConversationManager, ConversationModule, LocalConversationState, ReconcileMembershipInput,
        RecoveryStatus,
    };
    use crate::model::{ConversationState, Envelope, MessageType};

    #[test]
    fn module_name_is_stable() {
        assert_eq!(ConversationModule.name(), "conversation");
    }

    #[test]
    fn direct_conversation_includes_local_and_peer_devices() {
        let state = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into(), "device:bob:laptop".into()],
        )
        .expect("conversation should be created");

        assert_eq!(
            state.conversation.kind,
            crate::model::ConversationKind::Direct
        );
        assert_eq!(state.conversation.member_devices.len(), 3);
    }

    #[test]
    fn reconcile_marks_revoked_devices_without_dropping_them() {
        let state = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into(), "device:bob:laptop".into()],
        )
        .expect("conversation should be created");

        let reconcile = ConversationManager::reconcile_direct_membership(
            Some(&state),
            ReconcileMembershipInput {
                local_user_id: "user:alice",
                local_device_id: "device:alice:phone",
                peer_user_id: "user:bob",
                peer_active_device_ids: &["device:bob:phone".into()],
            },
        )
        .expect("reconcile");

        assert_eq!(reconcile.revoked_devices, vec!["device:bob:laptop"]);
        assert!(reconcile.should_mark_recovery);
        assert!(reconcile
            .member_devices
            .iter()
            .any(|member| member.device_id == "device:bob:laptop"
                && member.status == crate::model::DeviceStatusKind::Revoked));
    }

    #[test]
    fn apply_reconcile_updates_snapshot_and_recovery_state() {
        let mut state = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into()],
        )
        .expect("conversation should be created");
        let active_devices = vec!["device:bob:phone".into(), "device:bob:laptop".into()];
        let reconcile = ConversationManager::reconcile_direct_membership(
            Some(&state),
            ReconcileMembershipInput {
                local_user_id: "user:alice",
                local_device_id: "device:alice:phone",
                peer_user_id: "user:bob",
                peer_active_device_ids: &active_devices,
            },
        )
        .expect("reconcile");

        ConversationManager::apply_reconciled_membership(
            &mut state,
            &reconcile,
            &active_devices,
            7,
        );

        assert_eq!(state.last_known_peer_active_devices.len(), 2);
        assert_eq!(state.recovery_status, RecoveryStatus::NeedsRecovery);
    }

    #[test]
    fn control_needs_rebuild_updates_conversation_state() {
        let mut state = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into()],
        )
        .expect("conversation should be created");
        let effect = ConversationManager::apply_incoming_envelope(
            &mut state,
            &Envelope::with_bytes(
                "device:alice:phone",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "cipher",
            ),
            "user:bob",
            "device:bob:phone",
            MessageType::ControlConversationNeedsRebuild,
            1,
            Vec::new(),
        )
        .expect("apply should succeed");

        assert!(effect.needs_rebuild);
        assert_eq!(state.conversation.state, ConversationState::NeedsRebuild);
        assert_eq!(state.recovery_status, RecoveryStatus::NeedsRebuild);
    }

    #[test]
    fn inbound_membership_control_does_not_request_refresh() {
        let mut state: LocalConversationState = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into()],
        )
        .expect("conversation should be created");
        let effect = ConversationManager::apply_incoming_envelope(
            &mut state,
            &Envelope::with_bytes(
                "device:alice:phone",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "cccccccccccccccccccccccccccccccc",
                "cipher",
            ),
            "user:bob",
            "device:bob:phone",
            MessageType::ControlDeviceMembershipChanged,
            2,
            Vec::new(),
        )
        .expect("apply should succeed");

        assert!(!effect.identity_refresh_needed);
        assert!(!effect.membership_refresh_needed);
        assert_eq!(state.recovery_status, RecoveryStatus::Healthy);
    }

    #[test]
    fn duplicate_message_is_ignored_without_duplication() {
        let mut state = ConversationManager::create_direct_conversation(
            "user:alice",
            "device:alice:phone",
            "user:bob",
            &["device:bob:phone".into()],
        )
        .expect("conversation should be created");
        let envelope = Envelope::with_bytes(
            "device:alice:phone",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dddddddddddddddddddddddddddddddd",
            "cipher",
        );

        let first = ConversationManager::apply_incoming_envelope(
            &mut state,
            &envelope,
            "user:bob",
            "device:bob:phone",
            MessageType::MlsApplication,
            2,
            Vec::new(),
        )
        .expect("first apply");
        let second = ConversationManager::apply_incoming_envelope(
            &mut state,
            &envelope,
            "user:bob",
            "device:bob:phone",
            MessageType::MlsApplication,
            2,
            Vec::new(),
        )
        .expect("second apply");

        assert!(!first.duplicate_message);
        assert!(second.duplicate_message);
        assert_eq!(state.messages.len(), 1);
    }
}
