use super::*;
use serde_json::json;

fn dispatched(transmission: &str, response: Value, message: Option<&str>) -> Value {
    let mut facade = json!({"result": {
        "reservation_id": "reservation-sample",
        "transmission": transmission,
        "retryability": "terminal",
        "response": response,
    }});
    if let Some(message) = message {
        facade["result"]["message"] = json!(message);
    }
    facade
}

#[test]
fn a_completed_call_answers_with_the_structured_answer_only() {
    let answer = json!({"id": "c1", "tags": ["a"]});
    let body = tool_result(&dispatched("completed", answer.clone(), None));
    assert_eq!(
        body,
        json!({"content": [{"type": "text", "text": answer.to_string()}],
            "isError": false, "structuredContent": answer})
    );
    // Answers that are not objects stay text only.
    let body = tool_result(&dispatched("completed", json!([1, 2]), None));
    assert_eq!(
        body,
        json!({"content": [{"type": "text", "text": "[1,2]"}], "isError": false})
    );
    let body = tool_result(&dispatched("completed", Value::Null, None));
    assert_eq!(
        body,
        json!({"content": [{"type": "text", "text": "null"}], "isError": false})
    );
}

#[test]
fn a_prose_answer_keeps_the_vendor_content() {
    let content = json!([{"type": "text", "text": "Done."}, {"type": "resource_link", "uri": "x"}]);
    let body = tool_result(&dispatched(
        "completed",
        json!({"content": content, "isError": false}),
        None,
    ));
    assert_eq!(body, json!({"content": content, "isError": false}));
    assert!(
        structured_answer(&dispatched("completed", json!({"content": content}), None)).is_none()
    );
    // Content the contract would refuse falls back to the answer's JSON text.
    let body = tool_result(&dispatched("completed", json!({"content": []}), None));
    assert_eq!(
        body,
        json!({"content": [{"type": "text", "text": "{\"content\":[]}"}], "isError": false})
    );
}

#[test]
fn dispatched_failures_keep_their_code_and_retry_facts() {
    let body = tool_result(&dispatched(
        "failed",
        json!({"code": "mcp_tool_error"}),
        Some("vendor refused"),
    ));
    assert_eq!(
        body,
        json!({
            "content": [{"type": "text", "text": "mcp_tool_error: vendor refused"}],
            "isError": true,
            "errorCode": "mcp_tool_error",
            "structuredContent": {"code": "mcp_tool_error", "message": "vendor refused",
                "reservation_id": "reservation-sample", "retryability": "terminal",
                "transmission": "failed"},
        })
    );
    // The service's own words stand beside the message, too.
    let mut quoted = dispatched(
        "failed",
        json!({"code": "mcp_tool_error"}),
        Some("Linear: no"),
    );
    quoted["result"]["service_message"] = json!("no");
    quoted["result"]["service_message_cut"] = json!(true);
    let body = tool_result(&quoted);
    assert_eq!(body["structuredContent"]["service_message"], "no");
    assert_eq!(body["structuredContent"]["service_message_cut"], true);
    let unknown = tool_result(&dispatched(
        "outcome_unknown",
        Value::Null,
        Some("vendor outcome is unresolved"),
    ));
    assert_eq!(unknown["errorCode"], "outcome_unknown");
    assert_eq!(
        unknown["structuredContent"]["transmission"],
        "outcome_unknown"
    );
    assert!(structured_answer(&dispatched("failed", json!({"code": "x"}), None)).is_none());
}

#[test]
fn refusals_keep_the_facade_code_and_members() {
    let denied = denial_response(&plexus_core::Denial::ConsentRefused {
        code: "consent_denied",
        elicitation_id: "card-1".into(),
    });
    let body = tool_result(&denied);
    assert_eq!(body["isError"], true);
    assert_eq!(body["errorCode"], "consent_denied");
    assert_eq!(body["structuredContent"], denied["error"]);
    let said = body["content"][0]["text"].as_str().unwrap();
    assert!(
        said.starts_with("consent_denied: The person said no"),
        "{said}"
    );

    let expired = denial_response(&plexus_core::Denial::RequestDeadlineExceeded);
    let body = tool_result(&expired);
    assert_eq!(body["errorCode"], "request_deadline_exceeded");
    assert_eq!(body["structuredContent"]["transmission"], "not_sent");

    let pending =
        json!({"error": {"code": "access_pending", "message": "Waiting.", "elicitation_id": "e1"}});
    let body = tool_result(&pending);
    assert_eq!(body["content"][0]["text"], "Waiting.");
    assert_eq!(body["errorCode"], "access_pending");

    let odd = json!({"error": {"code": "Not.Snake", "message": "m"}});
    let body = tool_result(&odd);
    assert_eq!(body["errorCode"], "invalid_answer");
    assert_eq!(body["structuredContent"]["code"], "Not.Snake");
}

/// A runner stops a turn after several failures of a tool. A call that somebody stopped on
/// purpose must not count as one.
#[test]
fn a_call_that_was_stopped_on_purpose_says_by_whom() {
    use plexus_core::{ConnectionDenial, Denial, PolicyDenial};
    let card = |code| Denial::ConsentRefused {
        code,
        elicitation_id: "card-1".into(),
    };
    for (denial, by) in [
        (card("consent_denied"), json!({"by": "person"})),
        (card("consent_expired"), json!({"by": "no_answer"})),
        (
            Denial::Policy(PolicyDenial::Blocked),
            json!({"by": "policy"}),
        ),
        (
            Denial::Policy(PolicyDenial::TargetDenied),
            json!({"by": "policy"}),
        ),
        (card("consent_withdrawn"), Value::Null),
        (Denial::StoreFailure, Value::Null),
        (Denial::Connection(ConnectionDenial::Unhealthy), Value::Null),
    ] {
        let body = tool_result(&denial_response(&denial));
        assert_eq!(body["refused"], by, "{body}");
        assert!(valid(&body), "{body}");
    }
    let failed = tool_result(&dispatched(
        "failed",
        json!({"code": "mcp_tool_error"}),
        None,
    ));
    assert_eq!(failed["refused"], Value::Null);
}

#[test]
fn an_answer_over_the_reply_bound_is_refused_by_name() {
    let answer = json!({"text": "x".repeat(MAX_RESULT_BYTES)});
    let body = tool_result(&dispatched("completed", answer, None));
    assert_eq!(body["errorCode"], "response_too_large", "{body}");
    assert_eq!(
        body["structuredContent"]["error"]["transmission"],
        "completed"
    );
}

/// Catches a Fonso that gives up, or tells the person that it lacks a
/// permission, because the vault was restarting.
#[test]
fn a_sign_in_that_is_out_of_reach_says_so_and_can_be_tried_again() {
    use plexus_core::credentials::TransientCredentialError as Reason;
    use plexus_core::{CredentialDenial, Denial};
    for reason in [
        Reason::VaultLocked,
        Reason::HomeUnreachable,
        Reason::RefreshFailed,
    ] {
        let denial = Denial::Credential(CredentialDenial::Transient(reason));
        let error = &denial_response(&denial)["error"];
        assert_eq!(error["code"], denial.reason_code());
        assert_eq!(error["retryable"], true);
        assert_eq!(error["transmission"], "not_sent");
        assert_eq!(error["message"], denial.sign_in_out_of_reach().unwrap());
    }
    let missing = Denial::Credential(CredentialDenial::AuthRequired);
    assert!(denial_response(&missing)["error"]
        .get("retryable")
        .is_none());
}
