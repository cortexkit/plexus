//! Confirmation tied to the operation that changes a standing permission.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use subc_control::operator_prompt;
use subc_protocol::manifest::is_display_safe_char;
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use subc_protocol::{ErrorBody, Frame, FrameType};
use tokio::sync::mpsc;

use crate::{manifest, scope_reader::PendingControlReplies, RouteBindings, RouteFrameContext};

const CONFIRM_TIMEOUT: Duration = Duration::from_secs(290);

/// Call only after a successful confirmation. The daemon answers the same way
/// for a silent confirmation as it does when it asked the person.
pub(crate) fn verified_after_confirmation(operation: &str) -> bool {
    !manifest::SILENT_CONFIRM_OPERATIONS.contains(&operation)
}

pub(crate) fn should_prompt(state: &crate::ModuleState, repeats_choice: bool) -> bool {
    !repeats_choice
        || !state
            .runtime
            .engine
            .safety_settings()
            .choices()
            .skip_repeat_choices
}

pub(crate) use plexus_core::card_words::questions::{Question, MAX_SUMMARY_CHARS};

/// The rule of subc-daemon 0.69.1, src/operator_confirm.rs::valid_summary,
/// which isn't public. The character rule is the one the daemon itself calls.
pub fn valid_summary(summary: &str) -> bool {
    !summary.is_empty()
        && summary.chars().count() <= MAX_SUMMARY_CHARS
        && summary.trim() == summary
        && summary.chars().all(is_display_safe_char)
}

pub(crate) fn label(text: &str, max_chars: usize, fallback: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if is_display_safe_char(c) { c } else { ' ' })
        .collect();
    plexus_core::text::bounded_label(&clean, max_chars).unwrap_or_else(|| fallback.into())
}

pub(crate) async fn agent_name(state: &crate::ModuleState, agent_id: &str) -> String {
    fleet_label(state, agent_id)
        .await
        .unwrap_or_else(|| agent_id.to_owned())
}

/// The agent's name from the fleet, or `None` when the fleet doesn't name it.
pub(crate) async fn fleet_label(state: &crate::ModuleState, agent_id: &str) -> Option<String> {
    fleet_labels(state, &[agent_id]).await.remove(agent_id)
}

/// The names that the fleet has for these agents. One that it doesn't name is
/// left out, and so are all when it doesn't answer soon.
pub(crate) async fn fleet_labels(
    state: &crate::ModuleState,
    agent_ids: &[&str],
) -> std::collections::BTreeMap<String, String> {
    use crate::catalog_consumer::{card_fleet_labels, EntorhinalFleet};

    #[cfg(test)]
    if let Some(fleet) = state.runtime.plugin_access_fleet.as_ref() {
        return card_fleet_labels(fleet, agent_ids).await;
    }
    let fleet = EntorhinalFleet(state.runtime.catalog_consumer_connection_file.as_deref());
    card_fleet_labels(&fleet, agent_ids).await
}

pub(crate) fn plugin_revoke_summary(agent: &str, plugin: &str) -> String {
    format!(
        "Stop {} using {}",
        label(agent, 60, "this Fonso"),
        label(plugin, 100, "this plugin")
    )
}

#[derive(Debug)]
pub(crate) struct Refusal {
    pub code: &'static str,
    pub reason: String,
    pub causes: Option<cortexkit_causes::Causes>,
}

impl Refusal {
    fn unavailable(reason: impl ToString) -> Self {
        Self {
            code: "operator_confirmation_unavailable",
            reason: reason.to_string(),
            causes: None,
        }
    }
}

/// Whether a refusal's message is one of the core's finished sentences. The
/// admin client prints those without the code in front. A sentence this build
/// doesn't know yet is printed with its code.
pub fn is_finished_sentence(message: &str) -> bool {
    [
        operator_prompt::SETUP_REQUIRED_REFUSAL,
        operator_prompt::ROOT_USER_REFUSAL,
        operator_prompt::ACCOUNT_WITHOUT_PASSWORD_REFUSAL,
        operator_prompt::NO_PRESENCE_REFUSAL,
        operator_prompt::NOWHERE_TO_ASK_REFUSAL,
    ]
    .contains(&message)
}

/// Whether this request can need confirmation, without consulting mutable state.
/// The admin client uses this to leave enough time for a person's response.
pub fn may_need_confirmation(method: &str, params: &Value) -> bool {
    match method {
        manifest::ADMIN_ISSUE_TICKET_OP => params["dry_run"] != true,
        manifest::ADMIN_GRANT_OP
        | manifest::ADMIN_REVOKE_GRANT_OP
        | crate::plugin_access::REVOKE
        | plexus_core::permissions::REVOKE_METHOD
        | crate::app_ops::ADD_MCP
        | crate::app_ops::REMOVE_MCP
        | crate::app_ops::ACCEPT_MCP_CHANGE
        | manifest::ADMIN_REMOVE_POLICY_OP
        | manifest::ADMIN_LABEL_REMOVE_OP
        | manifest::ADMIN_REPIN_ACTION_OP
        | manifest::ADMIN_MAIL_CHECK_OP => true,
        // Asking first can replace a block, and a restriction with an end one
        // that lasts longer.
        manifest::ADMIN_SET_POLICY_OP => {
            params["effect"] != "block" || !params["expires_at"].is_null()
        }
        manifest::ADMIN_REBIND_CREDENTIAL_OP => params["apply"] == true,
        manifest::ADMIN_WIDEN_CEILING_OP
        | manifest::ADMIN_DELETE_CONNECTION_OP
        | manifest::GITHUB_BIND_OP
        | manifest::GITHUB_UNBIND_OP
        | manifest::GITHUB_GRANT_OP
        | manifest::GITHUB_IMPORT_OP
        | manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP
        | manifest::ADMIN_ADD_WRITE_CONNECTION_OP
        | manifest::ADMIN_ADD_POLL_CONNECTION_OP
        | manifest::ADMIN_WIDEN_AND_GRANT_OP
        | manifest::ADMIN_LABEL_ADD_OP
        | manifest::ADMIN_GRANT_LABEL_OP
        | manifest::ADMIN_ONBOARD_GITHUB_BOT_OP
        | manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP
        | manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP
        | manifest::ADMIN_GITHUB_WATCH_PROVISION_OP => params["dry_run"] == false,
        _ => false,
    }
}

pub(crate) fn summary(method: &str, params: &Value) -> Option<String> {
    // The composite operations bundle several changes and read part of their
    // plan from the store, so each handler builds its summary from its own
    // plan and asks exactly once. A policy other than `allow` loosens only if
    // the stored ones hold back more, which its handler finds out.
    if !may_need_confirmation(method, params)
        || is_composite(method)
        || method == manifest::ADMIN_MAIL_CHECK_OP
        || (method == manifest::ADMIN_SET_POLICY_OP && params["effect"] != "allow")
    {
        return None;
    }
    // Only authority identifiers are included, never credential IDs, inventory
    // contents, or arbitrary argument dumps. Restrict caller-supplied labels to
    // identifier characters so they cannot add sentences or prompt formatting.
    let label = |field: &str, fallback: &str| {
        params[field]
            .as_str()
            .unwrap_or(fallback)
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_:./*".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(60)
            .collect::<String>()
    };
    let connection = label("connection_id", "the connection");
    Some(match method {
        manifest::ADMIN_GRANT_OP => format!(
            "grant {} {} on {connection}",
            label("grantee_principal", "direct"),
            label("authority_kind", "invoke")
        ),
        manifest::ADMIN_WIDEN_CEILING_OP => format!("widen the action ceiling on {connection}"),
        manifest::ADMIN_SET_POLICY_OP => format!(
            "allow {} on {connection}",
            label("action_selector", "the selected actions")
        ),
        manifest::ADMIN_REPIN_ACTION_OP => format!(
            "repin and unquarantine {} on {connection}",
            label("action", "the action")
        ),
        manifest::ADMIN_REBIND_CREDENTIAL_OP => {
            format!("replace credential authority on {connection}")
        }
        manifest::GITHUB_IMPORT_OP => "import GitHub App handle authority".to_string(),
        manifest::GITHUB_BIND_OP => format!(
            "bind repository authority to GitHub handle {}",
            label("app_handle_id", "the handle")
        ),
        manifest::GITHUB_GRANT_OP => format!(
            "grant {} authority on GitHub handle {}",
            label("kind", "invoke"),
            if params["all_handles"] == true {
                "all enabled handles".to_owned()
            } else {
                label("app_handle_id", "the handle")
            }
        ),
        _ => unreachable!("only simple widening ceremonies build a summary here"),
    })
}

/// The management operations that ask for confirmation themselves, once, with
/// a summary of their whole plan.
fn is_composite(method: &str) -> bool {
    matches!(
        method,
        manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP
            | manifest::ADMIN_ISSUE_TICKET_OP
            | manifest::ADMIN_LABEL_ADD_OP
            | manifest::ADMIN_GRANT_LABEL_OP
            | manifest::ADMIN_ADD_WRITE_CONNECTION_OP
            | manifest::ADMIN_ADD_POLL_CONNECTION_OP
            | manifest::ADMIN_WIDEN_AND_GRANT_OP
            | manifest::ADMIN_GITHUB_WATCH_PROVISION_OP
            | manifest::ADMIN_ONBOARD_GITHUB_BOT_OP
            | manifest::ADMIN_REVOKE_GRANT_OP
            | manifest::ADMIN_REMOVE_POLICY_OP
            | manifest::ADMIN_LABEL_REMOVE_OP
            | manifest::ADMIN_DELETE_CONNECTION_OP
            | manifest::GITHUB_UNBIND_OP
            | manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP
            | manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP
            | crate::plugin_access::REVOKE
            | plexus_core::permissions::REVOKE_METHOD
            | crate::app_ops::ADD_MCP
            | crate::app_ops::REMOVE_MCP
            | crate::app_ops::ACCEPT_MCP_CHANGE
    )
}

pub(crate) fn audit_refusal(state: &crate::ModuleState, method: &str, refusal: &Refusal) -> Value {
    let mut response = crate::tool_error(refusal.code, &refusal.reason);
    let mut audit =
        plexus_core::storage::AuditRecord::ceremony("direct", None, None, method, "", None);
    audit.risk = None;
    audit.decision = "deny".to_string();
    audit.reason_code = refusal.code.to_string();
    audit.gate = Some("operator_confirmation".to_string());
    audit.outcome = Some("refused".to_string());
    audit.request_id = Some(crate::fresh_request_id());
    if let Err(error) = state.store().append_audit(&audit) {
        crate::warn_audit_failed(&mut response, "the Verify it's you refusal", &error);
    }
    response
}

pub(crate) struct ConfirmRoute<'a> {
    pub route: RouteFrameContext,
    pub writer: &'a mpsc::Sender<Frame>,
    pub bindings: &'a RouteBindings,
}

impl ConfirmRoute<'_> {
    /// Return the audited refusal, if any. Even an affirmative answer cannot
    /// authorize a write after the requesting route has closed.
    pub async fn check(
        &self,
        state: &crate::ModuleState,
        method: &str,
        summary: &str,
    ) -> Result<Option<Value>, crate::ModuleError> {
        self.check_question(state, method, &Question::plain(summary))
            .await
    }

    pub async fn check_question(
        &self,
        state: &crate::ModuleState,
        method: &str,
        question: &Question,
    ) -> Result<Option<Value>, crate::ModuleError> {
        self.check_as(state, method, question, false).await
    }

    /// The device check before a change that can widen access, such as
    /// removing a standing denial. `operation` must not be in the manifest's
    /// `confirm_operations`, so the daemon always asks the person and never
    /// confirms silently for a trusted app. An incomplete check keeps the
    /// legacy declined code; the cause distinguishes it from a person's No.
    pub async fn check_device(
        &self,
        state: &crate::ModuleState,
        operation: &str,
        summary: &str,
    ) -> Result<Option<Value>, crate::ModuleError> {
        self.check_device_question(state, operation, &Question::plain(summary))
            .await
    }

    pub async fn check_device_question(
        &self,
        state: &crate::ModuleState,
        operation: &str,
        question: &Question,
    ) -> Result<Option<Value>, crate::ModuleError> {
        self.check_as(state, operation, question, true).await
    }

    async fn check_as(
        &self,
        state: &crate::ModuleState,
        method: &str,
        question: &Question,
        failure_declines: bool,
    ) -> Result<Option<Value>, crate::ModuleError> {
        let mut refusal = match confirm(
            method,
            question,
            self.route,
            self.writer,
            &self.bindings.control_replies,
        )
        .await
        {
            Err(refusal) => refusal,
            Ok(())
                if self
                    .bindings
                    .binding(self.route.channel, self.route.epoch)?
                    .is_none() =>
            {
                Refusal::unavailable(
                    "the caller route closed while waiting for you to verify it's you",
                )
            }
            Ok(()) => return Ok(None),
        };
        let incomplete = refusal.code != "operator_confirmation_declined";
        if failure_declines {
            refusal.code = "operator_confirmation_declined";
        }
        Ok(Some(crate::blocking_section(|| {
            let reply = audit_refusal(state, method, &refusal);
            if incomplete
                && matches!(
                    method,
                    crate::plugin_access::REVOKE
                        | plexus_core::permissions::REVOKE_METHOD
                        | crate::permissions::UNBLOCK_OPERATION
                )
            {
                app_check_cause(&refusal, reply)
            } else {
                reply
            }
        })))
    }
}

pub(crate) fn app_check_cause(refusal: &Refusal, reply: Value) -> Value {
    crate::app_causes::RefusalCause::before_change(plexus_core::causes::Why::CheckNotCompleted)
        .reply(
            reply,
            refusal.causes.as_ref().map(|causes| (causes, "subc")),
        )
}

struct Withdrawal<'a> {
    pending: &'a PendingControlReplies,
    writer: &'a mpsc::Sender<Frame>,
    route: RouteFrameContext,
    correlation: u64,
    accepted: bool,
    answered: bool,
}

impl Drop for Withdrawal<'_> {
    fn drop(&mut self) {
        self.pending.forget(self.correlation);
        if self.accepted && !self.answered {
            if let Ok(cancel) = Frame::build_with_version(
                self.route.version,
                FrameType::Cancel,
                crate::wire::control_flags(),
                0,
                0,
                self.correlation,
                Vec::new(),
            ) {
                match self.writer.try_send(cancel) {
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                    Err(mpsc::error::TrySendError::Full(cancel)) => {
                        let writer = self.writer.clone();
                        tokio::spawn(async move {
                            let _ = writer.send(cancel).await;
                        });
                    }
                }
            }
        }
    }
}

pub(crate) async fn confirm(
    operation: &str,
    question: &Question,
    route: RouteFrameContext,
    writer: &mpsc::Sender<Frame>,
    pending: &Arc<PendingControlReplies>,
) -> Result<(), Refusal> {
    #[cfg(test)]
    TEST_CONFIRMATION_CALLS.with(|calls| calls.set(calls.get() + 1));
    confirm_with_timeout(operation, question, route, writer, pending, CONFIRM_TIMEOUT).await
}

#[cfg(test)]
thread_local! {
    static TEST_CONFIRMATION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn test_confirmation_calls() -> usize {
    TEST_CONFIRMATION_CALLS.with(std::cell::Cell::get)
}

pub(crate) async fn confirm_with_timeout(
    operation: &str,
    question: &Question,
    route: RouteFrameContext,
    writer: &mpsc::Sender<Frame>,
    pending: &Arc<PendingControlReplies>,
    timeout: Duration,
) -> Result<(), Refusal> {
    if !valid_summary(&question.summary) {
        return Err(Refusal {
            code: "operator_summary_invalid",
            reason: "the Verify it's you summary must be 1–200 characters, with no surrounding whitespace, control characters or invisible formatting characters".to_string(),
            causes: None,
        });
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut request = OperatorConfirmRequest::new(&question.summary, route.channel, route.epoch)
        .with_kind(Some(subc_protocol::session::OperatorConfirmKind::Operation))
        .with_operation(Some(operation.to_owned()));
    if pending.operator_confirm_words() {
        request.words = question
            .words
            .as_ref()
            .and_then(|words| serde_json::to_value(words).ok());
    }
    let body = serde_json::to_vec(&request).map_err(Refusal::unavailable)?;
    let (correlation, replies) = pending
        .register()
        .map_err(|error| Refusal::unavailable(error.0))?;
    let mut withdrawal = Withdrawal {
        pending,
        writer,
        route,
        correlation,
        accepted: false,
        answered: false,
    };
    let frame = Frame::build_with_version(
        route.version,
        FrameType::Request,
        crate::wire::control_flags(),
        0,
        0,
        correlation,
        body,
    )
    .map_err(Refusal::unavailable)?;
    tokio::time::timeout_at(deadline, writer.send(frame))
        .await
        .map_err(|_| Refusal::unavailable("the deadline to send Verify it's you elapsed"))?
        .map_err(|_| Refusal::unavailable("the daemon connection is closed"))?;
    withdrawal.accepted = true;
    // PendingControlReplies returns synchronous receivers for its scope.describe
    // callers. Receive on the blocking pool so the async dispatch loop remains
    // free to deliver the daemon's answer.
    let wait = tokio::task::spawn_blocking(move || {
        replies.recv_timeout(deadline.saturating_duration_since(tokio::time::Instant::now()))
    });
    let reply = tokio::time::timeout_at(deadline, wait)
        .await
        .map_err(|_| Refusal::unavailable("the deadline for Verify it's you elapsed"))?
        .map_err(Refusal::unavailable)?
        .map_err(|_| Refusal::unavailable("the daemon did not answer Verify it's you in time"))?;
    withdrawal.answered = true;
    if reply.header.ty == FrameType::Response {
        return match serde_json::from_slice::<OperatorConfirmReply>(&reply.body) {
            Ok(reply) if reply.outcome == "confirmed" => Ok(()),
            _ => Err(Refusal::unavailable("unrecognized Verify it's you reply")),
        };
    }
    match serde_json::from_slice::<ErrorBody>(&reply.body) {
        Ok(error) if reply.header.ty == FrameType::Error => Err(Refusal {
            code: if error.code == subc_protocol::error_codes::OPERATOR_DECLINED {
                "operator_confirmation_declined"
            } else {
                "operator_confirmation_unavailable"
            },
            // The core's sentence tells the person what to do. `detail` itself is
            // for programs and never goes into the message.
            reason: operator_prompt::refusal_sentence_in(error.detail.as_ref()).map_or_else(
                || format!("{}: {}", error.code, error.message),
                str::to_owned,
            ),
            causes: error
                .detail
                .as_ref()
                .and_then(cortexkit_causes::Causes::from_detail),
        }),
        _ => Err(Refusal::unavailable("unreadable Verify it's you refusal")),
    }
}

/// A wire-level fake for handler tests; it never connects to a presence service.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn approving_test_peer(
    mut requests: mpsc::Receiver<Frame>,
    writer: &mpsc::Sender<Frame>,
    pending: &PendingControlReplies,
) {
    while let Some(frame) = tokio::time::timeout(crate::bounded::HANG_GUARD, requests.recv())
        .await
        .expect("test peer request deadline")
    {
        if frame.header.channel == 0 && frame.header.ty == FrameType::Request {
            let request: OperatorConfirmRequest =
                serde_json::from_slice(&frame.body).expect("confirmation request");
            assert!(
                valid_summary(&request.summary),
                "invalid operator summary: {}",
                request.summary
            );
            assert!(pending.complete(
                Frame::build_with_version(
                    frame.header.ver,
                    FrameType::Response,
                    crate::wire::control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                )
                .unwrap()
            ));
        } else {
            writer.send(frame).await.expect("test response receiver");
            return;
        }
    }
}
