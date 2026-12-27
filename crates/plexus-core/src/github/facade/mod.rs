//! GitHub bot request ingress; only calls with an owned receipt may reach the GitHub API.
pub mod effects;
mod expectation;
pub mod gates;
mod issue_labels;
mod moderation;
mod read_back;
pub mod request_map;
pub mod run_scope;
pub mod taxonomy;
pub(crate) mod validation;
pub mod vendor_band;

use crate::credentials::CredentialSource;
use crate::github::moved_bot::MovedBot;
use crate::github::receipt::Claim;
use crate::github::receipt::DEFAULT_CLAIM_LEASE_SECONDS;
use crate::github::vocabulary;
use crate::governance::GovernanceEngine;
use crate::storage::PlexusStore;
use crate::transport::Transport;
use serde_json::{json, Value};

/// Send a GitHub App bot request on an agent's behalf.
///
/// The caller's route must have been opened under a session scope held by the
/// subc daemon (see [`crate::scope`]), and that scope must let the call act as
/// its agent; otherwise [`gates::run_scoped`] refuses before GitHub is
/// contacted. Before each write is sent, the scope is checked again with the
/// daemon, and the scope is recorded on the request's audit rows.
#[allow(clippy::too_many_arguments)]
pub fn bot_request_scoped<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    store: &PlexusStore,
    engine: &GovernanceEngine<C, T>,
    caller_principal: &str,
    scope: Option<&crate::scope::CallScope>,
    request: &Value,
    nonce: &str,
    request_id: &str,
    claim_owner: &str,
    now: i64,
) -> Value {
    bot_request_scoped_with_expect(
        store,
        engine,
        caller_principal,
        scope,
        request,
        nonce,
        None,
        request_id,
        claim_owner,
        now,
    )
}

/// Like [`bot_request_scoped`], with an optional caller-pinned bot handle and
/// repository-binding generation. `expect` is not sent to GitHub.
#[allow(clippy::too_many_arguments)]
pub fn bot_request_scoped_with_expect<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    store: &PlexusStore,
    engine: &GovernanceEngine<C, T>,
    caller_principal: &str,
    scope: Option<&crate::scope::CallScope>,
    request: &Value,
    nonce: &str,
    expect: Option<&Value>,
    request_id: &str,
    claim_owner: &str,
    now: i64,
) -> Value {
    bot_request_scoped_with_preconditions(
        store,
        engine,
        caller_principal,
        scope,
        request,
        nonce,
        expect,
        None,
        None,
        request_id,
        claim_owner,
        now,
    )
}

/// Like [`bot_request_scoped_with_expect`], with an optional run scope that
/// must remain a live child of the authoritative route scope before each write,
/// and an optional GitHub vocabulary digest for the write and its pre-reads.
#[allow(clippy::too_many_arguments)]
pub fn bot_request_scoped_with_preconditions<
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
>(
    store: &PlexusStore,
    engine: &GovernanceEngine<C, T>,
    caller_principal: &str,
    scope: Option<&crate::scope::CallScope>,
    request: &Value,
    nonce: &str,
    expect: Option<&Value>,
    run_scope: Option<&Value>,
    action_digest: Option<&Value>,
    request_id: &str,
    claim_owner: &str,
    now: i64,
) -> Value {
    bot_request(
        store,
        engine,
        caller_principal,
        scope,
        None,
        request,
        nonce,
        expect,
        run_scope,
        action_digest,
        request_id,
        claim_owner,
        now,
    )
    .expect("a local bot request always has a reply")
}

/// Serve an already admitted moved agent using the same handle, write grants
/// and receipt path as a local agent. `None` conceals an inadmissible binding.
#[allow(clippy::too_many_arguments)]
pub fn bot_request_moved<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    store: &PlexusStore,
    engine: &GovernanceEngine<C, T>,
    moved: &MovedBot<'_>,
    scope: &crate::scope::CallScope,
    request: &Value,
    nonce: &str,
    expect: Option<&Value>,
    run_scope: Option<&Value>,
    action_digest: Option<&Value>,
    request_id: &str,
    claim_owner: &str,
    now: i64,
) -> Option<Value> {
    if moved.is_run() {
        return None;
    }
    bot_request(
        store,
        engine,
        &moved.principal(),
        Some(scope),
        Some(moved),
        request,
        nonce,
        expect,
        run_scope,
        action_digest,
        request_id,
        claim_owner,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn bot_request<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    store: &PlexusStore,
    engine: &GovernanceEngine<C, T>,
    caller_principal: &str,
    scope: Option<&crate::scope::CallScope>,
    moved: Option<&MovedBot<'_>>,
    request: &Value,
    nonce: &str,
    expect: Option<&Value>,
    run_scope: Option<&Value>,
    action_digest: Option<&Value>,
    request_id: &str,
    claim_owner: &str,
    now: i64,
) -> Option<Value> {
    let generation = match store.github_repo_binding_generation() {
        Ok(generation) => generation,
        Err(error) => {
            tracing::warn!(
                target: "storage",
                %request_id,
                %nonce,
                %error,
                "GitHub binding generation preflight failed"
            );
            let mut reply = gates::run_scoped_mode(
                store,
                caller_principal,
                scope,
                moved,
                request,
                nonce,
                expect,
                run_scope,
                action_digest,
                request_id,
                claim_owner,
                now,
                DEFAULT_CLAIM_LEASE_SECONDS,
                true,
            );
            if moved.is_some() && reply.gate == "G2" {
                return None;
            }
            let mut outcome = if reply.move_gate.is_some()
                || matches!(
                    reply.claim,
                    Some(Claim::Replay(_) | Claim::Unknown(_) | Claim::InFlight)
                ) {
                replay_or_refusal(&reply)
            } else {
                reply.refusal_code = Some("store_failure".into());
                // No receipt was claimed on this attempt, so resending the
                // identical request with the same nonce is safe.
                json!({"status":"refused","refusal_code":"store_failure","retry_same_nonce":true})
            };
            include_saved_comment(&reply, &mut outcome);
            if let Err(error) = store.audit_github_facade(&reply) {
                tracing::error!(
                    target: "storage",
                    %nonce,
                    request_id = %reply.request_id,
                    %error,
                    "GitHub facade audit failed"
                );
            }
            return Some(json!({"result":outcome}));
        }
    };
    let mut reply = gates::run_scoped_mode(
        store,
        caller_principal,
        scope,
        moved,
        request,
        nonce,
        expect,
        run_scope,
        action_digest,
        request_id,
        claim_owner,
        now,
        DEFAULT_CLAIM_LEASE_SECONDS,
        false,
    );
    if moved.is_some() && reply.gate == "G2" {
        return None;
    }
    let mut outcome = match reply.claim.as_ref() {
        Some(Claim::PendingApproval(row)) => {
            json!({"status":"pending_approval", "action_request_id":row.action_request_id})
        }
        Some(Claim::Owned(_)) => vendor_band::run_with_residence(
            engine,
            store,
            &mut reply,
            nonce,
            claim_owner,
            now,
            moved,
        ),
        _ => replay_or_refusal(&reply),
    };
    include_saved_comment(&reply, &mut outcome);
    if let Err(error) = store.audit_github_facade(&reply) {
        tracing::error!(
            target: "storage",
            %nonce,
            request_id = %reply.request_id,
            %error,
            "GitHub facade audit failed"
        );
    }
    Some(json!({"result":outcome, "repo_binding_generation":generation}))
}

fn include_saved_comment(reply: &gates::GateReply, outcome: &mut Value) {
    if outcome["status"] == "completed" || outcome.get("comment").is_some() {
        return;
    }
    let saved = match reply.claim.as_ref() {
        Some(Claim::Replay(row) | Claim::Unknown(row)) => row.saved_comment(),
        _ => reply.saved_comment.as_ref(),
    };
    if let Some(comment) = saved {
        outcome["comment"] = comment.clone();
    }
}

fn replay_or_refusal(reply: &gates::GateReply) -> Value {
    if let Some(gate) = &reply.move_gate {
        let moving = matches!(
            gate,
            crate::storage::github_store::agent_move::BotMoveGate::Moving
        );
        let mut value = json!({"status":"refused","refusal_code":gate.code(),"code":gate.code(),
            "transmission":"not_sent","retryable":moving,"retry_same_nonce":true});
        if let Some(detail) = gate.detail() {
            value["detail"] = detail;
        }
        return value;
    }
    if let Some(Claim::Replay(row) | Claim::Unknown(row)) = &reply.claim {
        let mut outcome = row
            .outcome
            .clone()
            .unwrap_or_else(|| json!({"status":row.state,"refusal_code":row.refusal_code}));
        // Stored terminal refusals were finished as refused, so the same nonce
        // replays the refusal and a new attempt needs a new nonce. Older stored
        // outcomes written before the flag existed gain it here from that
        // terminal receipt state.
        if outcome.get("status").and_then(Value::as_str) == Some("refused")
            && outcome.get("retry_same_nonce").is_none()
        {
            outcome["retry_same_nonce"] = json!(false);
        }
        if outcome["status"] == "outcome_unknown" {
            let writes = crate::github::bot_action::BotAction::IssueLabel
                .description()
                .writes;
            let completed: Vec<_> = row
                .effects
                .iter()
                .filter(|effect| {
                    effect.outcome.is_some() && writes.iter().any(|leg| leg.action == effect.effect)
                })
                .map(|effect| &effect.effect)
                .collect();
            if !completed.is_empty() {
                outcome["legs_sent"] = json!(completed);
            }
        }
        return outcome;
    }
    let code = reply.refusal_code.clone();
    // Every admission refusal here happens before the receipt is claimed, so
    // resending the identical request with the same nonce is safe, except for
    // `nonce_payload_mismatch`: that nonce already belongs to a different
    // payload, so the identical request refuses the same way forever and a new
    // attempt needs a new nonce. For `nonce_in_flight` safe means waiting for
    // the current owner to resolve the request, then retrying the same nonce.
    if code.as_deref() == Some("consent_unavailable") {
        return json!({"status":"refused","refusal_code":code,"code":code,
            "action":reply.action,"transmission":"not_sent","retry_same_nonce":true,
            "message":format!("consent_unavailable for action '{}': flows cannot request consent", reply.action)});
    }
    let mut value = json!({"status":"refused","refusal_code":code});
    if code.as_deref() == Some(vocabulary::UNSUPPORTED) {
        value["code"] = json!(vocabulary::UNSUPPORTED);
        value["transmission"] = json!("not_sent");
        value["retryable"] = json!(false);
        value["retry_same_nonce"] = json!(false);
        return value;
    }
    // A payload mismatch can never succeed with the same nonce: the nonce
    // already belongs to a different payload, so callers must use a new nonce.
    value["retry_same_nonce"] = json!(code.as_deref() != Some("nonce_payload_mismatch"));
    if let Some(field) = &reply.invalid_request_field {
        value["code"] = json!("invalid_request");
        value["field"] = json!(field);
        value["transmission"] = json!("not_sent");
    }
    if let Some(dimension) = match code.as_deref() {
        Some("stale_authority{dimension: expected_handle}") => Some("expected_handle"),
        Some("stale_authority{dimension: expected_binding}") => Some("expected_binding"),
        _ => None,
    } {
        value["code"] = json!("stale_authority");
        value["dimension"] = json!(dimension);
        value["transmission"] = json!("not_sent");
    }
    if let Some(refusal) = &reply.grant_refusal {
        value["code"] = json!(refusal.code());
        value["detail"] = json!(refusal.detail());
    }
    if code.as_deref() == Some("delegating_scope_required") {
        value["scope_role"] = json!("route");
    }
    value
}
