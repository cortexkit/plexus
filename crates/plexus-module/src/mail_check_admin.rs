//! Operator-only receipt-time check. Even this route returns only counts.

use super::*;
use plexus_core::governance::assigned_mail::{AssignedMailCall, AssignedMailRefusal, MailAction};
use plexus_mail::{google::check, look::thread_arguments};

const SUMMARY: &str = "Read the newest 20 conversations in the inbox of the connected Gmail account and show only counts. Nothing is stored.";

pub(super) async fn run(
    route: RouteFrameContext,
    params: &Value,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    bindings: &Arc<RouteBindings>,
) -> Result<Value, ModuleError> {
    if !params.is_null() && !params.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(refusal("invalid_arguments"));
    }
    if let Err(failure) = operator_confirmation::confirm(
        manifest::ADMIN_MAIL_CHECK_OP,
        &operator_confirmation::Question::plain(SUMMARY),
        route,
        writer,
        &bindings.control_replies,
    )
    .await
    {
        return Ok(refusal(failure.code));
    }
    if bindings.binding(route.channel, route.epoch)?.is_none() {
        return Ok(refusal("operator_confirmation_unavailable"));
    }
    let state = Arc::clone(state);
    let result = tokio::task::spawn_blocking(move || {
        let engine = &state.runtime.engine;
        let account = engine.assigned_mail_check_account().map_err(|error| match error {
            AssignedMailRefusal::SignInNeeded | AssignedMailRefusal::AccountGone => "no_bound_sign_in",
            error => error.code(),
        })?;
        let call = |action, arguments| engine.call_assigned_mail(AssignedMailCall {
            assignment_id: "check",
            account_id: &account,
            action,
            arguments,
        }).map(|reply| reply.body).map_err(AssignedMailRefusal::code);
        let search = call(MailAction::SearchThreads, json!({
            "query": "in:inbox", "view": "THREAD_VIEW_MINIMAL", "pageSize": check::CONVERSATIONS,
        }))?;
        check::inspect(search, |thread| call(MailAction::GetThread, thread_arguments(thread)))
    }).await;
    Ok(match result {
        Ok(Ok(report)) => json!({"result": report}),
        Ok(Err(code)) => refusal(code),
        Err(_) => refusal("temporary"),
    })
}

fn refusal(code: &str) -> Value {
    json!({"error": {"code": code}})
}
