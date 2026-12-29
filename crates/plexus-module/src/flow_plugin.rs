//! Plugin reads made by flows.
//!
//! Automations' flows may call a plugin's read tools as the Fonso stamped on
//! the flow. Each call is checked here at call time, in this order: the flow
//! names a Fonso; the tool exists and is active; its effective label is still
//! `read`. Governance then checks the Fonso's plugin permission and
//! Automations' module grant, the same two checks code programs pass, and
//! refuses anything that would need an approval card, because a flow has no
//! one to show it to. A read is cut off [`FLOW_READ_LIMIT`] after its request
//! arrived, below the 30 seconds Automations waits for a flow call's reply, and
//! stops at once on CANCEL, also while it waits for a work slot. A read that was
//! stopped before it was sent is never sent. A read changes nothing, so either
//! answer says it is safe to repeat.

use super::*;
use plexus_core::scope::CallScope;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long after its arrival a flow's plugin read may run. Automations stops
/// waiting for a flow call's reply after 30 seconds; this leaves time for the
/// reply.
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

/// A leg that is cut off at the deadline can end a moment before it.
const NEAR_THE_LIMIT: Duration = Duration::from_millis(250);

/// How a read ended. The large ones are boxed so the channel's messages stay
/// small.
enum Finish {
    Done(Box<Result<plexus_core::governance::DispatchOutcome, plexus_core::Denial>>),
    /// The plugin's sign-in has none of the permissions that the plugin needs.
    NoPermission(Box<more_access::NoPermission>),
    /// As above, and governance refuses the call for a reason of its own.
    Refused(plexus_core::Denial),
    NotStarted(std::io::Error),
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

/// The request was handed over, and the answer never came. `cause` says why, if
/// a program on this computer was asked.
fn interrupted(cause: Option<&str>) -> Value {
    let cause = cause.unwrap_or("The connection to the service ended before the answer came.");
    stopped(
        "read_interrupted",
        &format!("{cause} Reads change nothing, so it is safe to run again."),
        true,
    )
}

fn cancelled(left: bool) -> Value {
    stopped(
        "cancelled",
        "The read was cancelled. Reads change nothing, so it is safe to run again.",
        left,
    )
}

/// The answer to a flow's plugin read that is cancelled while it waits for a
/// work slot, because saying no needs no slot. Never ends for another call:
/// those go on after a CANCEL.
pub(super) async fn cancelled_in_queue(
    state: &ModuleState,
    mode: &CallMode,
    frame: &Frame,
    budget: &request_execution::RequestBudget,
) -> Value {
    let cancel = budget.cancel.as_ref();
    if let Some(cancel) = cancel.filter(|_| *mode == CallMode::Flow) {
        let (send, stopped) = tokio::sync::oneshot::channel();
        cancel.on_cancel(move || {
            let _ = send.send(());
        });
        if stopped.await.is_ok() && names_plugin_tool(state, frame) {
            return plugin_reply::tool_result(&cancelled(false));
        }
    }
    std::future::pending().await
}

fn names_plugin_tool(state: &ModuleState, frame: &Frame) -> bool {
    let request = serde_json::from_slice::<Value>(&frame.body).unwrap_or_default();
    request.get("method").is_none()
        && request["name"]
            .as_str()
            .is_some_and(|name| state.runtime.plugin_tools.current().names_plugin_tool(name))
}

/// When a flow's plugin read must answer: [`FLOW_READ_LIMIT`] after its request
/// arrived, or the request's own deadline if that comes first. What the request
/// spent in the queue and on earlier checks is gone.
fn read_deadline(budget: &request_execution::RequestBudget) -> Instant {
    (budget.started + FLOW_READ_LIMIT).min(budget.deadline)
}

/// Run a flow's plugin read and answer by [`read_deadline`], or at once on
/// CANCEL. The read runs on its own thread so the reply need not wait for it.
/// Whatever can take long is on that thread, so also the question whether the
/// sign-in has a permission, which the vault answers. The read's vendor legs
/// are cut off at the same deadline, and it writes its audit rows when it ends.
/// Never answers `outcome_unknown`: a read is safe to repeat.
pub(super) fn dispatch(
    state: &Arc<ModuleState>,
    tool: &tool_provider::PluginTool,
    engine: composition::FacadeEngine,
    request: plexus_core::AuthorizationRequest,
    budget: &Arc<request_execution::RequestBudget>,
) -> Value {
    let deadline = read_deadline(budget);
    let stop = |left: bool| {
        if budget.cancelled() {
            cancelled(left)
        } else {
            timed_out(left)
        }
    };
    if budget.cancelled() || Instant::now() >= deadline {
        return stop(false);
    }
    // Governance asks this again right before the send, after every wait that
    // the read's thread can have.
    let guard_budget = Arc::clone(budget);
    let engine = engine.with_dispatch_guard(Arc::new(move |_| {
        (guard_budget.cancelled() || Instant::now() >= deadline)
            .then_some(plexus_core::Denial::RequestDeadlineExceeded)
    }));
    let left = Arc::new(AtomicBool::new(false));
    let (send, answer) = std::sync::mpsc::channel();
    if let Some(cancel) = &budget.cancel {
        let send = send.clone();
        cancel.on_cancel(move || {
            let _ = send.send(Finish::Cancelled);
        });
    }
    let worker_left = Arc::clone(&left);
    let worker_state = Arc::clone(state);
    let worker_budget = Arc::clone(budget);
    // A tool that the service hides brings a card of its own.
    let listed_at = tool.hidden().is_none().then(|| tool.connection.clone());
    let spawned = std::thread::Builder::new()
        .name("plexus-flow-read".into())
        .spawn(move || {
            if let Err(error) = plexus_core::thread_protection::protect_current_thread() {
                let _ = send.send(Finish::NotStarted(error));
                return;
            }
            if !fleet_guard::first_book::call(
                &worker_state,
                request.acting_agent(),
                &request.connection_id,
                &worker_budget,
                deadline,
            ) {
                let _ = send.send(Finish::Refused(
                    plexus_core::Denial::RequestDeadlineExceeded,
                ));
                return;
            }
            let lacking = listed_at
                .and_then(|connection| more_access::no_permission_at(&worker_state, &connection));
            let finish = match lacking {
                Some(lacking) => match engine.check_tool_without_permission(request) {
                    Ok(()) => Finish::NoPermission(Box::new(lacking)),
                    Err(denial) => Finish::Refused(denial),
                },
                None => Finish::Done(Box::new(plexus_core::transport::with_call_deadline(
                    deadline,
                    worker_left,
                    || engine.invoke_held(request, deadline),
                ))),
            };
            let _ = send.send(finish);
        });
    let wait = deadline.saturating_duration_since(Instant::now());
    let finish = match spawned {
        Ok(_) => answer.recv_timeout(wait),
        Err(error) => Ok(Finish::NotStarted(error)),
    };
    match finish {
        Ok(Finish::Done(result)) => match *result {
            // The read's thread noticed the CANCEL or the deadline first.
            Err(plexus_core::Denial::RequestDeadlineExceeded) => stop(false),
            Err(denial) => denial_response(&denial),
            Ok(outcome) => match &outcome.outcome {
                TransportOutcome::NotSent { code, .. } if code == "request_deadline_exceeded" => {
                    stop(false)
                }
                // Only a vendor leg cut off at the deadline, or a lost
                // connection, leaves a read's outcome open. Nothing changed.
                TransportOutcome::OutcomeUnknown if Instant::now() + NEAR_THE_LIMIT < deadline => {
                    interrupted(outcome.unknown_cause)
                }
                TransportOutcome::OutcomeUnknown => timed_out(true),
                // A flow has nobody to ask and nobody to tell, so no Fonso is
                // named.
                _ => facade::plugin_outcome(state, Some(tool), None, outcome),
            },
        },
        Ok(Finish::NoPermission(lacking)) => lacking.refuse(state, tool, None),
        Ok(Finish::Refused(plexus_core::Denial::RequestDeadlineExceeded)) => stop(false),
        Ok(Finish::Refused(denial)) => facade::plugin_denial(state, tool, &denial),
        Ok(Finish::NotStarted(error)) => {
            tracing::warn!(target: "wire", %error, "could not start a flow's plugin read");
            tool_error(
                "resource_exhausted",
                "could not start the read; nothing was sent",
            )
        }
        Ok(Finish::Cancelled) => cancelled(left.load(Ordering::SeqCst)),
        Err(_) => timed_out(left.load(Ordering::SeqCst)),
    }
}
