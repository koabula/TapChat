use tapchat_core::conversation::RecoveryStatus;
use tapchat_core::ffi_api::{CoreViewModel, MessageRequestActionSummary, WelcomePreview};
use tapchat_core::model::{ConversationKind, ConversationState};
use tapchat_core::persistence::ContactRelationshipStatus;
use tapchat_core::transport_contract::MessageRequestAction;
use tapchat_core::{CoreCommand, CoreOutput, CoreStateUpdate};
use tauri::{AppHandle, State};

use crate::lifecycle::{
    drive_core_then_defer_event_effects, drive_core_with_handle, emit_core_update, CoreInput,
};
use crate::platform::log_sanitize::redact_id;
use crate::runtime_auth::ensure_fresh_device_runtime_auth_for_state;
use crate::state::AppState;

/// View model for message request action returned to frontend.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MessageRequestActionOutput {
    pub accepted: bool,
    pub request_id: String,
    pub sender_user_id: String,
    pub action: String,
    pub contact_available: bool,
    pub conversation_available: bool,
    pub auto_created_conversation: bool,
    pub conversation_id: Option<String>,
}

#[tauri::command]
pub async fn list_message_requests(
    app: AppHandle,
    state: State<'_, AppState>,
) -> crate::errors::DesktopResult<CoreOutput> {
    ensure_fresh_device_runtime_auth_for_state(state.inner())
        .await
        .map_err(|error| error.to_string())?;
    Ok(
        drive_core_with_handle(&app, CoreInput::Command(CoreCommand::ListMessageRequests))
            .await
            .map_err(crate::errors::DesktopError::from)?,
    )
}

#[tauri::command]
pub async fn preview_welcome(
    app: AppHandle,
    welcome_bytes: String,
) -> crate::errors::DesktopResult<WelcomePreview> {
    let output = drive_core_with_handle(
        &app,
        CoreInput::Command(CoreCommand::PreviewWelcome { welcome_bytes }),
    )
    .await
    .map_err(crate::errors::DesktopError::from)?;
    output
        .view_model
        .and_then(|view| view.welcome_preview)
        .ok_or_else(|| {
            "welcome preview was not returned by core"
                .to_string()
                .into()
        })
}

#[tauri::command]
pub async fn act_on_message_request(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
    action: String,
    expected_author_user_id: Option<String>,
) -> crate::errors::DesktopResult<MessageRequestActionOutput> {
    // Tauri's generated dispatcher already carries a sizeable stack frame on
    // Windows. Keep this command's multi-step async state machine on the heap.
    Ok(Box::pin(act_on_message_request_impl(
        app,
        state,
        request_id,
        action,
        expected_author_user_id,
    ))
    .await?)
}

// The inbox assigns the request ID. Only the author in the verified preview
// identifies the contact the user agreed to add.
fn ensure_reviewed_author(expected: Option<&str>, author: &str) -> Result<(), String> {
    if expected != Some(author) || author.is_empty() {
        return Err("Please review the sender again before accepting this request.".into());
    }
    Ok(())
}

async fn act_on_message_request_impl(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
    action: String,
    expected_author_user_id: Option<String>,
) -> Result<MessageRequestActionOutput, String> {
    let action_enum = match action.as_str() {
        "accept" => MessageRequestAction::Accept,
        "reject" => MessageRequestAction::Reject,
        _ => return Err("Invalid action: must be 'accept' or 'reject'".into()),
    };

    match action_enum {
        MessageRequestAction::Accept => {
            ensure_fresh_device_runtime_auth_for_state(state.inner())
                .await
                .map_err(|error| error.to_string())?;
            let listed =
                drive_core_with_handle(&app, CoreInput::Command(CoreCommand::ListMessageRequests))
                    .await
                    .map_err(|e| e.to_string())?;
            let request = listed
                .view_model
                .and_then(|vm| {
                    vm.message_requests
                        .into_iter()
                        .find(|request| request.request_id == request_id)
                })
                .ok_or_else(|| "message request not found".to_string())?;
            let welcome_bytes = request.welcome_bytes.clone().ok_or_else(|| {
                "message request is missing the Welcome that names the sender".to_string()
            })?;
            let preview = drive_core_with_handle(
                &app,
                CoreInput::Command(CoreCommand::PreviewWelcome { welcome_bytes }),
            )
            .await
            .map_err(|e| e.to_string())?
            .view_model
            .and_then(|vm| vm.welcome_preview)
            .ok_or_else(|| "welcome preview was not returned by core".to_string())?;
            ensure_reviewed_author(expected_author_user_id.as_deref(), &preview.author_user_id)?;
            let sender_bundle_share_url = preview
                .identity_bundle_ref
                .clone()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    "the Welcome did not include an importable identity bundle".to_string()
                })?;

            let sender_bundle = tapchat_core::contact_workflows::fetch_identity_bundle_from_url(
                &sender_bundle_share_url,
            )
            .await
            .map_err(|error| error.to_string())?;
            tapchat_core::contact_workflows::ensure_welcome_signed_by_bundle(
                &preview,
                &sender_bundle,
            )
            .map_err(|error| error.to_string())?;
            let imported_sender_user_id = sender_bundle.user_id.clone();

            drive_core_with_handle(
                &app,
                CoreInput::Command(CoreCommand::ImportIdentityBundleWithRelationshipStatus {
                    bundle: sender_bundle,
                    relationship_status: ContactRelationshipStatus::Available,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;

            let output = drive_core_then_defer_event_effects(
                &app,
                CoreInput::Command(CoreCommand::ActOnMessageRequest {
                    request_id: request_id.clone(),
                    action: MessageRequestAction::Accept,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;

            let action_summary = output
                .view_model
                .as_ref()
                .and_then(|vm| vm.message_request_action.clone())
                .ok_or("Message request action result not returned")?;
            let sender_user_id = if action_summary.sender_user_id.is_empty() {
                imported_sender_user_id
            } else {
                action_summary.sender_user_id.clone()
            };

            let (contact_available, conversation_id) = {
                let inner = state.inner.read().await;
                let snapshot = inner.engine.refresh_snapshot();
                let contact_available = snapshot.contacts.iter().any(|contact| {
                    contact.user_id == sender_user_id
                        && contact.relationship_status == ContactRelationshipStatus::Available
                });
                let conversation_id = snapshot
                    .conversations
                    .iter()
                    .filter(|conversation| {
                        conversation.state.peer_user_id == sender_user_id
                            && conversation.state.conversation.kind == ConversationKind::Direct
                            && conversation.state.recovery_status == RecoveryStatus::Healthy
                            && matches!(
                                conversation.state.conversation.state,
                                ConversationState::Active
                            )
                            && snapshot
                                .mls_states
                                .iter()
                                .any(|state| state.conversation_id == conversation.conversation_id)
                    })
                    .max_by_key(|conversation| {
                        (
                            conversation.state.recovery_status == RecoveryStatus::Healthy,
                            conversation.state.conversation.updated_at,
                        )
                    })
                    .map(|conversation| conversation.conversation_id.clone());
                (contact_available, conversation_id)
            };

            if action_summary.accepted && !contact_available {
                return Err(format!(
                    "accepted request but sender contact was not available for {sender_user_id}"
                ));
            }

            if action_summary.accepted && conversation_id.is_none() {
                log::warn!(
                    "[act_on_message_request] accepted request {} from {} but no conversation is available yet",
                    redact_id("request", &request_id),
                    redact_id("user", &sender_user_id)
                );
            }

            emit_core_update(
                &app,
                &CoreOutput {
                    state_update: CoreStateUpdate {
                        contacts_changed: true,
                        conversations_changed: conversation_id.is_some(),
                        messages_changed: true,
                        ..CoreStateUpdate::default()
                    },
                    effects: vec![],
                    view_model: Some(CoreViewModel {
                        message_request_action: Some(MessageRequestActionSummary {
                            accepted: action_summary.accepted,
                            request_id: action_summary.request_id.clone(),
                            sender_user_id: sender_user_id.clone(),
                            promoted_count: action_summary.promoted_count,
                            action: MessageRequestAction::Accept,
                        }),
                        ..CoreViewModel::default()
                    }),
                },
            );

            Ok(MessageRequestActionOutput {
                accepted: action_summary.accepted,
                request_id: action_summary.request_id,
                sender_user_id,
                action: "accept".to_string(),
                contact_available,
                conversation_available: conversation_id.is_some(),
                auto_created_conversation: false,
                conversation_id,
            })
        }
        MessageRequestAction::Reject => {
            ensure_fresh_device_runtime_auth_for_state(state.inner())
                .await
                .map_err(|error| error.to_string())?;
            // For reject, use the normal CoreCommand flow
            let output = drive_core_with_handle(
                &app,
                CoreInput::Command(CoreCommand::ActOnMessageRequest {
                    request_id,
                    action: MessageRequestAction::Reject,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;

            // Extract result from output
            let action_summary = output
                .view_model
                .and_then(|vm| vm.message_request_action)
                .ok_or("Message request action result not returned")?;

            Ok(MessageRequestActionOutput {
                accepted: action_summary.accepted,
                request_id: action_summary.request_id,
                sender_user_id: action_summary.sender_user_id,
                action: "reject".to_string(),
                contact_available: false,
                conversation_available: false,
                auto_created_conversation: false,
                conversation_id: None,
            })
        }
    }
}

#[tauri::command]
pub async fn revoke_contact(
    app: AppHandle,
    state: State<'_, AppState>,
    user_id: String,
) -> crate::errors::DesktopResult<CoreOutput> {
    ensure_fresh_device_runtime_auth_for_state(state.inner())
        .await
        .map_err(|error| error.to_string())?;
    Ok(drive_core_with_handle(
        &app,
        CoreInput::Command(CoreCommand::RevokeContact { user_id }),
    )
    .await
    .map_err(crate::errors::DesktopError::from)?)
}

#[cfg(test)]
mod tests {
    use super::ensure_reviewed_author;

    #[test]
    fn acceptance_requires_the_author_shown_to_the_user() {
        assert!(ensure_reviewed_author(Some("user:alice"), "user:alice").is_ok());
        assert!(ensure_reviewed_author(Some("user:alice"), "user:bob").is_err());
        assert!(ensure_reviewed_author(None, "user:alice").is_err());
        assert!(ensure_reviewed_author(Some(""), "").is_err());
    }
}
