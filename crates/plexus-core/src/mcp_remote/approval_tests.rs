//! A stand-in stateless (2026-07-28) MCP server that pauses `tools/call` with
//! an approval form, exercised through the real transport: the answer is sent
//! once, only with consent and only for the declared form; everything else
//! ends the call without a second leg.

use super::tests::{config, request};
use super::*;
use crate::manifest::ApprovalChallenge;
use crate::transport::{DispatchConsent, VendorApprovalEvent, VendorLegGate};

const STATE: &str = "opaque-state/+=\u{e9}";

/// The approval form Google's Workspace servers send for a destructive tool.
fn challenge() -> Value {
    json!({
        "resultType": "input_required",
        "inputRequests": {"approval-1": {
            "method": "elicitation/create",
            "params": {
                "mode": "form",
                "message": "PRIVATE_CANARY approve deleting the file?",
                "requestedSchema": {
                    "type": "object",
                    "required": ["approval_choice"],
                    "properties": {"approval_choice": {
                        "type": "string",
                        "title": "PRIVATE_CANARY title",
                        "enum": ["ALLOW_ONCE", "DENY_ONCE"],
                        "enumNames": ["Allow once", "Deny"],
                    }},
                },
            },
        }},
        "requestState": STATE,
    })
}

fn complete() -> Value {
    json!({"resultType": "complete", "content": [], "structuredContent": {"ok": true}})
}

fn declared() -> ApprovalChallenge {
    ApprovalChallenge {
        property: "approval_choice".into(),
        allow_once: "ALLOW_ONCE".into(),
    }
}

struct Run {
    response: TransportResponse,
    /// Every JSON-RPC body the server received, in order.
    received: Vec<Value>,
    event: Option<VendorApprovalEvent>,
}

/// Dispatch one call against a modern server whose `tools/call` replies are
/// `replies` in order. The server accepts one request more than the replies
/// cover, so a leg the transport should not have sent shows up in `received`
/// rather than failing to connect.
fn run(
    declare: bool,
    consent: DispatchConsent,
    replies: Vec<Value>,
    gate: Option<VendorLegGate>,
) -> Run {
    let received = Arc::new(Mutex::new(Vec::<Value>::new()));
    let log = received.clone();
    let calls = replies.len();
    let (base, _server) = crate::test_http::FixedRequestServer::start(
        calls + 2,
        "mcp-approval",
        move |_, wire| {
            let rpc: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
            let mut log = log.lock().unwrap();
            log.push(rpc.clone());
            let result = if rpc["method"] == "server/discover" {
                json!({"resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}}})
            } else {
                let call = log.len() - 2;
                replies.get(call).cloned().unwrap_or_else(complete)
            };
            let body = json!({"jsonrpc": "2.0", "id": rpc["id"], "result": result}).to_string();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        },
    );
    let mut config = config(format!("{base}/mcp"));
    if declare {
        config.approval_challenge = Some(declared());
    }
    let mut transport = McpRemoteTransport::for_test("approval", config);
    if let Some(gate) = gate {
        transport = transport.with_vendor_leg_gate(gate);
    }
    let mut call = request("approval", "delete_file");
    call.consent = consent;
    let record = call.vendor_approval.clone();
    let response = transport.dispatch(call, &ResolvedCredential::new(b"CANARY".to_vec(), None, 1));
    let received = received.lock().unwrap().clone();
    Run {
        response,
        received,
        event: record.event(),
    }
}

fn assert_refused(run: &Run, legs: usize) {
    assert_not_sent(run, legs, VendorApprovalEvent::Refused);
}

/// Either way the call ends refused after `legs` calls and the caller reads
/// the same reply; only the event for governance differs.
fn assert_not_sent(run: &Run, legs: usize, event: VendorApprovalEvent) {
    assert_eq!(
        run.received
            .iter()
            .filter(|rpc| rpc["method"] == "tools/call")
            .count(),
        legs,
        "tool calls sent: {:?}",
        run.received
    );
    assert_eq!(
        run.received.len(),
        legs + 1,
        "only discovery besides the calls"
    );
    assert_eq!(run.response.transmission, TransmissionState::NotSent);
    assert_eq!(run.response.retryability, Retryability::Terminal);
    assert_eq!(
        run.response.error_code.as_deref(),
        Some("server_input_required_unsupported")
    );
    assert_eq!(
        run.response.error_message.as_deref(),
        Some(VENDOR_APPROVAL_REFUSAL_MESSAGE)
    );
    assert!(run.response.response.is_none());
    assert!(!format!("{:?}", run.response).contains("PRIVATE_CANARY"));
    assert_eq!(run.event, Some(event));
}

fn capabilities(rpc: &Value) -> &Value {
    &rpc["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
}

#[test]
fn a_consented_call_answers_allow_once_with_a_new_request() {
    for consent in [DispatchConsent::ApprovedCard, DispatchConsent::AllowRule] {
        let run = run(true, consent, vec![challenge(), complete()], None);
        assert_eq!(run.response.transmission, TransmissionState::Sent);
        assert_eq!(run.response.response, Some(json!({"ok": true})));
        assert_eq!(run.event, Some(VendorApprovalEvent::Answered));
        let [discover, first, answer] = run.received.as_slice() else {
            panic!("expected discovery and two legs: {:?}", run.received)
        };
        assert_eq!(discover["method"], "server/discover");
        assert_eq!(capabilities(first), &json!({"elicitation": {"form": {}}}));
        assert_eq!(answer["method"], "tools/call");
        assert_ne!(answer["id"], first["id"], "the answer is a new request");
        assert_eq!(
            answer["params"],
            json!({
                "_meta": first["params"]["_meta"],
                "name": "delete_file",
                "arguments": {"value": "ordinary"},
                "inputResponses": {"approval-1": {
                    "action": "accept",
                    "content": {"approval_choice": "ALLOW_ONCE"},
                }},
                "requestState": STATE,
            })
        );
    }

    // A server that keeps no state sends no requestState, and none is added.
    let mut stateless = challenge();
    stateless.as_object_mut().unwrap().remove("requestState");
    let run = run(
        true,
        DispatchConsent::ApprovedCard,
        vec![stateless, complete()],
        None,
    );
    assert_eq!(run.response.response, Some(json!({"ok": true})));
    assert!(run.received[2]["params"].get("requestState").is_none());
}

#[test]
fn without_consent_the_request_is_refused_and_never_answered() {
    let run = run(true, DispatchConsent::None, vec![challenge()], None);
    assert_eq!(
        capabilities(&run.received[1]),
        &json!({"elicitation": {"form": {}}})
    );
    assert_not_sent(&run, 1, VendorApprovalEvent::NeedsConsent);
}

#[test]
fn an_undeclared_connector_never_offers_or_answers_an_approval() {
    let run = run(
        false,
        DispatchConsent::ApprovedCard,
        vec![challenge()],
        None,
    );
    assert_eq!(capabilities(&run.received[1]), &json!({}));
    assert_refused(&run, 1);
}

#[test]
fn only_the_declared_form_is_answered() {
    type Edit = (&'static str, fn(&mut Value));
    let edits: [Edit; 7] = [
        ("two input requests", |result| {
            let second = result["inputRequests"]["approval-1"].clone();
            result["inputRequests"]["approval-2"] = second;
        }),
        ("no input requests", |result| {
            result["inputRequests"] = json!({});
        }),
        ("another method", |result| {
            result["inputRequests"]["approval-1"]["method"] = json!("sampling/createMessage");
        }),
        ("url mode", |result| {
            result["inputRequests"]["approval-1"]["params"]["mode"] = json!("url");
        }),
        ("an extra property", |result| {
            result["inputRequests"]["approval-1"]["params"]["requestedSchema"]["properties"]
                ["reason"] = json!({"type": "string"});
        }),
        ("a non-string choice", |result| {
            result["inputRequests"]["approval-1"]["params"]["requestedSchema"]["properties"]
                ["approval_choice"]["type"] = json!("boolean");
        }),
        ("no allow-once choice", |result| {
            result["inputRequests"]["approval-1"]["params"]["requestedSchema"]["properties"]
                ["approval_choice"]["enum"] = json!(["ALLOW_ALWAYS", "DENY_ONCE"]);
        }),
    ];
    for (case, edit) in edits {
        let mut result = challenge();
        edit(&mut result);
        // Without consent too, these are refusals: a card must never be filed
        // for a question it could not show honestly.
        for consent in [DispatchConsent::ApprovedCard, DispatchConsent::None] {
            let run = run(true, consent, vec![result.clone()], None);
            assert_eq!(run.received.len(), 2, "{case}: {:?}", run.received);
            assert_refused(&run, 1);
        }
    }
}

#[test]
fn a_second_request_after_the_answer_ends_the_call() {
    let run = run(
        true,
        DispatchConsent::ApprovedCard,
        vec![challenge(), challenge()],
        None,
    );
    assert_refused(&run, 2);
}

#[test]
fn the_answer_is_a_leg_the_role_gate_can_refuse() {
    let legs = Arc::new(AtomicUsize::new(0));
    let counted = legs.clone();
    // Discovery and the first call are admitted; the role is lost before
    // the answer.
    let gate = VendorLegGate::new(move |_connection_id| {
        if counted.fetch_add(1, Ordering::SeqCst) < 2 {
            Ok(None)
        } else {
            Err("this computer no longer holds watch.github".to_string())
        }
    });
    let run = run(
        true,
        DispatchConsent::ApprovedCard,
        vec![challenge()],
        Some(gate),
    );
    assert_eq!(legs.load(Ordering::SeqCst), 3, "the answer asked the gate");
    assert_eq!(run.received.len(), 2, "the answer was not sent");
    assert_eq!(run.response.transmission, TransmissionState::NotSent);
    assert_eq!(
        run.response.error_code.as_deref(),
        Some("github_watch_not_held")
    );
}

#[test]
fn a_reused_request_does_not_carry_an_earlier_event() {
    let refused = run(false, DispatchConsent::None, vec![challenge()], None);
    assert_eq!(refused.event, Some(VendorApprovalEvent::Refused));

    let (base, server) = crate::test_http::FixedRequestServer::start(2, "mcp-reuse", |_, wire| {
        let rpc: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        let result = if rpc["method"] == "server/discover" {
            json!({"resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}}})
        } else {
            complete()
        };
        let body = json!({"jsonrpc": "2.0", "id": rpc["id"], "result": result}).to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let call = request("reuse", "delete_file");
    call.vendor_approval.record(VendorApprovalEvent::Refused);
    let record = call.vendor_approval.clone();
    let response = McpRemoteTransport::for_test("reuse", config(format!("{base}/mcp"))).dispatch(
        call.clone(),
        &ResolvedCredential::new(b"CANARY".to_vec(), None, 1),
    );
    server.join().unwrap();
    assert_eq!(response.response, Some(json!({"ok": true})));
    assert_eq!(record.event(), None, "the earlier event was cleared");
}

#[test]
fn the_declared_form_check_names_each_mismatch() {
    use approval::{answerable_key, Unanswerable};
    let declared = declared();
    assert_eq!(answerable_key(&challenge(), &declared), Ok("approval-1"));
    let mut modeless = challenge();
    modeless["inputRequests"]["approval-1"]["params"]
        .as_object_mut()
        .unwrap()
        .remove("mode");
    assert_eq!(
        answerable_key(&modeless, &declared),
        Ok("approval-1"),
        "form is the elicitation default"
    );
    let mut numeric_state = challenge();
    numeric_state["requestState"] = json!(7);
    assert_eq!(
        answerable_key(&numeric_state, &declared),
        Err(Unanswerable::InvalidRequestState)
    );
    let mut other_required = challenge();
    other_required["inputRequests"]["approval-1"]["params"]["requestedSchema"]["required"] =
        json!(["reason"]);
    assert_eq!(
        answerable_key(&other_required, &declared),
        Err(Unanswerable::SchemaMismatch)
    );
    let other_property = ApprovalChallenge {
        property: "choice".into(),
        ..declared
    };
    assert_eq!(
        answerable_key(&challenge(), &other_property),
        Err(Unanswerable::SchemaMismatch)
    );
}
