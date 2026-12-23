//! Plugin reads made by flows.
//!
//! Automations' flows may call a plugin's read tools as the Fonso stamped on
//! the flow. Each call is checked here at call time, in this order: the flow
//! names a Fonso; the tool exists and is active; its effective label is still
//! `read`. Governance then checks the Fonso's plugin permission and
//! Automations' module grant, the same two checks code programs pass, and
//! refuses anything that would need an approval card, because a flow has no
//! one to show it to. A read is cut off at [`FLOW_READ_LIMIT`], below the
//! 30 seconds Automations waits for a flow call's reply, and stops at once on
//! CANCEL. A read changes nothing, so either answer says it is safe to repeat.

use super::*;
use plexus_core::scope::CallScope;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long a flow's plugin read may run. Automations stops waiting for a
/// flow call's reply after 30 seconds; this leaves time for the reply.
pub(crate) const FLOW_READ_LIMIT: Duration = Duration::from_secs(25);

fn refusal(code: &str, message: &str) -> Value {
    json!({"error": {"code": code, "message": message, "transmission": "not_sent"}})
}

fn unavailable(state: &ModuleState, tool: &tool_provider::PluginTool) -> Value {
    let mut reply = denial_response(&plexus_core::Denial::PluginToolUnavailable);
    reply["error"]["message"] = json!("this plugin tool is held for review or switched off");
    reply["error"]["transmission"] = json!("not_sent");
    facade::explain_removed_tool(state, tool, reply)
}

fn not_read_only() -> Value {
    refusal(
        "tool_not_read_only",
        "flows can call only plugin tools marked read-only",
    )
}

/// Check a flow's call to `tool` before governance sees it.
pub(super) fn admit(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    scope: &CallScope,
) -> Result<(), Value> {
    if scope.plugin_flow_agent().is_none() {
        return Err(refusal(
            "plugin_needs_fonso",
            "plugin access is given per Fonso, and this flow belongs to no Fonso",
        ));
    }
    if tool.hidden().is_some() && !tool.reads() {
        // It counts as a tool that changes data until the service lists it.
        return Err(not_read_only());
    }
    if !tool.active() {
        return Err(unavailable(state, tool));
    }
    if !tool.reads() {
        return Err(not_read_only());
    }
    // The snapshot can trail a label or hold the person set a moment ago, so
    // read the tool's stored row as well.
    match state.store().catalog_action(
        plexus_core::storage::catalog_plugins::OWNER,
        &tool.connection,
        &tool.action,
    ) {
        Ok(Some(action)) => {
            if action.status != "active" {
                return Err(unavailable(state, tool));
            }
            // A server-listed tool's label already holds the person's choice
            // over the server's hint; a reviewed tool has its reviewed risk.
            if action.tool_label.as_deref().unwrap_or(&action.risk) != "read" {
                return Err(not_read_only());
            }
        }
        // Governance refuses an action it cannot find.
        Ok(None) => {}
        Err(_) => return Err(denial_response(&plexus_core::Denial::StoreFailure)),
    }
    Ok(())
}

enum Finish {
    // Boxed so the channel's messages stay small.
    Done(Box<Result<plexus_core::governance::DispatchOutcome, plexus_core::Denial>>),
    Cancelled,
}

/// What a flow's read that stopped early answers. `left` says whether the
/// request was handed to the vendor before it stopped.
fn stopped(code: &str, message: &str, left: bool) -> Value {
    json!({"error": {
        "code": code,
        "message": message,
        "retryable": true,
        "transmission": if left { "failed" } else { "not_sent" },
    }})
}

fn timed_out(left: bool) -> Value {
    stopped(
        "request_deadline_exceeded",
        "The read ran past its 25-second limit and was stopped. Reads change nothing, so it is safe to run again.",
        left,
    )
}

fn cancelled(left: bool) -> Value {
    stopped(
        "cancelled",
        "The read was cancelled. Reads change nothing, so it is safe to run again.",
        left,
    )
}

/// When a flow's plugin read must answer: [`FLOW_READ_LIMIT`] after `now`,
/// or the request's own deadline if that comes first.
pub(super) fn read_deadline(now: Instant, budget: Instant) -> Instant {
    (now + FLOW_READ_LIMIT).min(budget)
}

/// Run a flow's plugin read and answer within [`FLOW_READ_LIMIT`] (or the
/// request's own budget, if that ends first), or at once on CANCEL. The read
/// runs on its own thread so the reply need not wait for it; its vendor legs
/// are cut off at the same deadline, and it writes its audit rows when it
/// ends. Never answers `outcome_unknown`: a read is safe to repeat.
pub(super) fn dispatch(
    state: &ModuleState,
    tool: Option<&tool_provider::PluginTool>,
    engine: composition::FacadeEngine,
    request: plexus_core::AuthorizationRequest,
    budget: &request_execution::RequestBudget,
) -> Value {
    let deadline = read_deadline(Instant::now(), budget.deadline);
    let left = Arc::new(AtomicBool::new(false));
    let (send, answer) = std::sync::mpsc::channel();
    if let Some(cancel) = &budget.cancel {
        let send = send.clone();
        cancel.on_cancel(move || {
            let _ = send.send(Finish::Cancelled);
        });
    }
    let worker_left = Arc::clone(&left);
    let spawned = std::thread::Builder::new()
        .name("plexus-flow-read".into())
        .spawn(move || {
            let result = plexus_core::transport::with_call_deadline(deadline, worker_left, || {
                engine.invoke_held(request, deadline)
            });
            let _ = send.send(Finish::Done(Box::new(result)));
        });
    if let Err(error) = spawned {
        tracing::warn!(target: "wire", %error, "could not start a flow's plugin read");
        return tool_error(
            "resource_exhausted",
            "could not start the read; nothing was sent",
        );
    }
    let wait = deadline.saturating_duration_since(Instant::now());
    match answer.recv_timeout(wait) {
        Ok(Finish::Done(result)) => match *result {
            Ok(outcome) if matches!(outcome.outcome, TransportOutcome::OutcomeUnknown) => {
                // Only a vendor leg cut off at the deadline, or a lost
                // connection, leaves a read's outcome open. Nothing changed.
                timed_out(true)
            }
            // A flow has nobody to ask and nobody to tell, so no Fonso is named.
            Ok(outcome) => facade::plugin_outcome(state, tool, None, outcome),
            Err(denial) => denial_response(&denial),
        },
        Ok(Finish::Cancelled) => cancelled(left.load(Ordering::SeqCst)),
        Err(_) => timed_out(left.load(Ordering::SeqCst)),
    }
}
