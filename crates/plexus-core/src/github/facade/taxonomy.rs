//! Stable facade refusals from governed authorization and transport outcomes.
use crate::governance::{self, Denial, TransportOutcome};
use serde_json::{json, Value};

#[derive(Debug)]
pub(super) struct Failure {
    pub code: String,
    pub retryable: bool,
}

impl From<&str> for Failure {
    fn from(code: &str) -> Self {
        code.to_owned().into()
    }
}

impl From<String> for Failure {
    fn from(code: String) -> Self {
        let retryable = matches!(
            code.as_str(),
            "store_failure"
                | "pre_dispatch_read_incomplete{reason: lease_expired}"
                | "pre_dispatch_read_incomplete{reason: invalid_response}"
                | crate::github::credential::UNRESOLVABLE_TRANSIENT
        );
        Self { code, retryable }
    }
}

pub(super) fn denied(reason: &Denial, gate: &str) -> Failure {
    Failure {
        code: denial(reason, gate),
        retryable: reason.clears_by_waiting(),
    }
}

pub(super) fn dispatched(result: governance::DispatchOutcome) -> Result<Value, Failure> {
    let outcome = result.outcome;
    let retryable = result.retryability != crate::transport::Retryability::Terminal
        || match &outcome {
            TransportOutcome::NotSent { code, .. } => matches!(
                code.as_str(),
                "rate_limited"
                    | "throttled"
                    | "transport_transient"
                    | "github_watch_not_held"
                    | "stale_authority"
                    | "agent_moving"
                    | "store_error"
                    | "store_failure"
                    | crate::github::credential::UNRESOLVABLE_TRANSIENT
            ),
            TransportOutcome::VendorFailed { code, .. } => {
                matches!(code.as_str(), "http_429" | "http_503")
            }
            _ => false,
        };
    dispatch(outcome).map_err(|code| Failure { code, retryable })
}

pub(super) fn denial(denial: &Denial, gate: &str) -> String {
    if let Denial::GrantRefusal(refusal) = denial {
        return refusal.wire().to_string();
    }
    governance::pipeline_denial(denial, gate)
}

pub(super) fn dispatch(outcome: TransportOutcome) -> Result<Value, String> {
    match outcome {
        TransportOutcome::Completed { response } => Ok(response.unwrap_or(Value::Null)),
        TransportOutcome::VendorFailed { code, .. }
            if code == "handle_credential_rejected" || code == "http_401" =>
        {
            Err("handle_credential_rejected".into())
        }
        TransportOutcome::VendorFailed { code, message } => {
            // GitHub refuses a workflow run request with 403 or 409 where other
            // writes get 422. Only a projection the transport made itself has
            // this form, so no vendor text gets through.
            if let Some(status @ ("403" | "409" | "422")) = code.strip_prefix("http_") {
                let errors = super::validation::diagnostic_errors(&message);
                if !errors.is_empty() {
                    return Err(format!(
                        "vendor_rejected{{status: {status}, errors: {}}}",
                        serde_json::to_string(&errors).expect("validation errors are JSON")
                    ));
                }
            }
            let status = code.strip_prefix("http_").unwrap_or(&code);
            Err(format!("vendor_rejected{{status: {status}}}"))
        }
        // A handle credential refusal already carries its failure class and
        // is the caller-facing spelling.
        TransportOutcome::NotSent { code, .. }
            if code.starts_with("handle_credential_unresolvable{") =>
        {
            Err(code)
        }
        TransportOutcome::NotSent { code, message }
            if code == crate::github::credential::PERMISSION_NOT_GIVEN =>
        {
            Err(json!({"code":code, "detail":{"message":message}}).to_string())
        }
        TransportOutcome::NotSent { code, .. }
            if code == crate::github::receipt::DELETION_LIMIT_REACHED =>
        {
            Err(
                json!({"code":code, "detail":{"message":super::moderation::LIMIT_MESSAGE}})
                    .to_string(),
            )
        }
        TransportOutcome::NotSent { code, .. } => Err(match code.as_str() {
            "aborted_stale_authorization" => {
                "stale_authority{dimension: authorization_snapshot_stale}"
            }
            "grant_hash_mismatch" => "stale_authority{dimension: grant_hash_mismatch}",
            "reservation_expired" => "stale_authority{dimension: reservation_expired}",
            "stale_authority" => "stale_authority{dimension: residence}",
            "agent_moved" => "agent_moved",
            "agent_moving" => "agent_moving",
            // The bot handle has no credential configured, or its credential
            // cannot be resolved. Retrying cannot fix that; an operator has to
            // repair the handle's credential.
            "credential_missing" | "handle_credential_unresolvable" => {
                crate::github::credential::UNRESOLVABLE_PERMANENT
            }
            "nonce_in_flight" => "nonce_in_flight",
            crate::github::vocabulary::UNSUPPORTED => crate::github::vocabulary::UNSUPPORTED,
            "store_failure" | "store_error" => "store_failure",
            _ => "transport_not_sent",
        }
        .into()),
        TransportOutcome::OutcomeUnknown => Err("outcome_unknown".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_known_not_sent_codes_have_facade_spellings() {
        for (raw, mapped) in [
            (
                "aborted_stale_authorization",
                "stale_authority{dimension: authorization_snapshot_stale}",
            ),
            (
                "grant_hash_mismatch",
                "stale_authority{dimension: grant_hash_mismatch}",
            ),
            (
                "reservation_expired",
                "stale_authority{dimension: reservation_expired}",
            ),
            (
                "credential_missing",
                "handle_credential_unresolvable{class: permanent}",
            ),
            (
                "handle_credential_unresolvable{class: auth_required}",
                "handle_credential_unresolvable{class: auth_required}",
            ),
            (
                "handle_credential_unresolvable{class: transient}",
                "handle_credential_unresolvable{class: transient}",
            ),
            ("nonce_in_flight", "nonce_in_flight"),
            ("rate_limited", "transport_not_sent"),
            ("store_failure", "store_failure"),
        ] {
            assert_eq!(
                dispatch(TransportOutcome::NotSent {
                    code: raw.into(),
                    message: "ignored".into()
                }),
                Err(mapped.into())
            );
        }
    }
}
