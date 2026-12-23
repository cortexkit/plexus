//! An agent's read through the module against a stateless (2026-07-28) MCP
//! server that asks for a confirmation in the middle of the call: the person
//! gets one card, and the server gets one answer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use plexus_core::consent_card::{
    ConsentCards, ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_DETACH,
    CONSENT_REQUEST,
};
use plexus_core::credentials::CredentialSource;
use plexus_core::scope::CallScope;
use plexus_core::{
    CatalogActionInput, GovernanceEngine, GrantInput, McpConnection, McpRemoteTransport,
    MockTransport, PlexusStore, StubCredentialSource, Transport,
};
use serde_json::{json, Value};

use crate::composition::ModuleRuntime;
use crate::test_http::FixedRequestServer;
use crate::ModuleState;

const CONNECTION: &str = "conn-mail";
const ACTION: &str = "search_threads";
const AGENT: &str = "agent-mail";
/// The server's own wording, which must not reach the card or the reply.
const SERVER_TEXT: &str = "PRIVATE_CANARY results from outside the company";

/// The confirmation form the fixture manifest declares.
fn declared_question() -> Value {
    json!({
        "resultType": "input_required",
        "inputRequests": {"approval-1": {
            "method": "elicitation/create",
            "params": {
                "mode": "form",
                "message": SERVER_TEXT,
                "requestedSchema": {
                    "type": "object",
                    "required": ["approval_choice"],
                    "properties": {"approval_choice": {
                        "type": "string", "enum": ["ALLOW_ONCE", "DENY_ONCE"]
                    }},
                },
            },
        }},
        "requestState": "state-1",
    })
}

fn found() -> Value {
    json!({"resultType": "complete", "content": [], "structuredContent": {"threads": ["t1"]}})
}

/// Answers every wait with `choice` and keeps what was filed.
struct Cards {
    choice: &'static str,
    filed: Mutex<Vec<Value>>,
}

impl ElicitationRoute for Cards {
    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        let mut filed = self.filed.lock().unwrap();
        if operation == CONSENT_REQUEST {
            filed.push(params);
            return Ok(json!({"elicitation_id": "card-1"}));
        }
        let pending = self.choice == "pending";
        if operation == CONSENT_AWAIT && pending {
            return Err(ElicitationCallError::NotSent);
        }
        let mut record = json!({"elicitation_id": "card-1", "kind": "consent",
            "args_digest": filed.last().unwrap()["args_digest"],
            "state": if pending { "pending" } else { "answered" }});
        if !pending {
            record["answered_choice_id"] = json!(self.choice);
        }
        if operation == CONSENT_DETACH {
            record["detached"] = json!(true);
        }
        Ok(record)
    }
}

struct Rig {
    state: Arc<ModuleState>,
    store: Arc<PlexusStore>,
    cards: Arc<Cards>,
    received: Arc<Mutex<Vec<Value>>>,
    _server: FixedRequestServer,
}

/// `replies` answer the `tools/call` requests in order. The server accepts more
/// requests than that, so a call that should not have been sent is recorded
/// rather than failing to connect.
fn rig(choice: &'static str, replies: Vec<Value>) -> Rig {
    let received = Arc::new(Mutex::new(Vec::<Value>::new()));
    let log = received.clone();
    let (base, server) = FixedRequestServer::start(replies.len() + 3, "mail", move |_, wire| {
        let rpc: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        let result = if rpc["method"] == "server/discover" {
            json!({"resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}}})
        } else {
            let mut log = log.lock().unwrap();
            log.push(rpc.clone());
            replies.get(log.len() - 1).cloned().unwrap_or_else(found)
        };
        let body = json!({"jsonrpc": "2.0", "id": rpc["id"], "result": result}).to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });

    let schema = json!({"type": "object", "properties": {"query": {"type": "string"}}});
    let manifest = plexus_core::ingest_value(json!({
        "schema_version": 1, "key": "mail", "name": "Gmail",
        "description": "A mail service that asks before some searches",
        "reuse_path": "mcp_direct", "reuse_rationale": "test fixture", "tier": "S1",
        "transport": {"kind": "mcp_remote", "url": format!("{base}/mcp"),
            "approval_challenge": {"property": "approval_choice", "allow_once": "ALLOW_ONCE"}},
        "auth": {"mode": "none"}, "credential_bindings": [],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [{"name": ACTION, "risk": "read", "input_schema": schema}],
        "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 60}},
        "availability": "ga"
    }))
    .unwrap();
    let store = Arc::new(crate::test_support::open_memory_store("service-question"));
    store.upsert_manifest("system", &manifest).unwrap();
    store
        .insert_connection("direct", CONNECTION, "mail", "active", &json!({}))
        .unwrap();
    store
        .upsert_catalog_action(&CatalogActionInput {
            connection_id: CONNECTION.into(),
            principal: "direct".into(),
            name: ACTION.into(),
            title: Some("Search threads".into()),
            schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    store
        .insert_grant(&GrantInput {
            grant_id: "grant-mail".into(),
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec![ACTION.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();

    let transport = McpRemoteTransport::default();
    transport.register_connection(McpConnection::from_manifest(CONNECTION, &manifest.manifest));
    let cards = Arc::new(Cards {
        choice,
        filed: Mutex::default(),
    });
    let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        Arc::new(MockTransport::default()),
    );
    runtime.engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::default()) as Arc<dyn CredentialSource>,
        Arc::new(transport) as Arc<dyn Transport>,
    )
    .with_scope_reader(crate::consent_test_support::live_reader(scope(None)))
    .with_consent_cards(Arc::new(ConsentCards::new(cards.clone())));
    Rig {
        state: Arc::new(ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime,
        }),
        store,
        cards,
        received,
        _server: server,
    }
}

fn scope(flow: Option<&str>) -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "head-mail".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(AGENT.into()),
        flow_id: flow.map(str::to_owned),
        delegates: false,
        owner_authorized: true,
    }
}

impl Rig {
    async fn search(&self, scope: CallScope) -> Value {
        crate::test_support::send_tool_call(
            &self.state,
            subc_protocol::Principal::Direct,
            Some(scope),
            None,
            crate::manifest::INVOKE_TOOL,
            json!({"op": "call", "connection": CONNECTION, "action": ACTION,
                "args": {"query": "is:unread"}}),
        )
        .await
    }

    fn received(&self) -> Vec<Value> {
        self.received.lock().unwrap().clone()
    }

    fn filed(&self) -> Vec<Value> {
        self.cards.filed.lock().unwrap().clone()
    }

    /// The outcomes of the calls that reached the transport, in order.
    fn dispatched(&self) -> Vec<(Option<String>, String)> {
        let mut rows: Vec<_> = self
            .store
            .list_audit("direct")
            .unwrap()
            .into_iter()
            .filter(|row| row.gate.as_deref() == Some("dispatch"))
            .collect();
        // The first attempt's row names the bare request id, and the second
        // one repeats it behind a prefix.
        rows.sort_by_key(|row| row.request_id.as_ref().map(String::len));
        rows.into_iter()
            .map(|row| {
                let summary = row.args_redaction_summary.unwrap();
                let (_, event) = summary.split_once("vendor_approval:").unwrap();
                (row.outcome, event.to_owned())
            })
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_the_service_questions_runs_once_after_one_card() {
    let rig = rig(
        "approve",
        vec![declared_question(), declared_question(), found()],
    );
    let reply = rig.search(scope(None)).await;
    assert_eq!(reply["result"]["transmission"], "completed", "{reply}");
    assert!(reply.to_string().contains("t1"), "{reply}");

    let filed = rig.filed();
    assert_eq!(filed.len(), 1);
    assert_eq!(filed[0]["title"], "Search threads on Gmail");
    assert_eq!(
        filed[0]["facts"][2],
        json!({"label": "Why now",
            "value": "Gmail asks for your confirmation before it answers this."})
    );
    assert!(!filed[0].to_string().contains("PRIVATE_CANARY"));
    assert!(!reply.to_string().contains("PRIVATE_CANARY"));

    // The question that was left open, then the approved call and its answer.
    let received = rig.received();
    let answers: Vec<bool> = received
        .iter()
        .map(|rpc| rpc["params"].get("inputResponses").is_some())
        .collect();
    assert_eq!(answers, [false, false, true]);
    assert_eq!(
        received[2]["params"]["inputResponses"]["approval-1"]["content"],
        json!({"approval_choice": "ALLOW_ONCE"})
    );
    assert_eq!(
        rig.dispatched(),
        [
            (Some("not_sent".into()), "needs_consent consent:none".into()),
            (
                Some("completed".into()),
                "answered consent:approved_card".into()
            )
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_card_sends_the_service_no_answer() {
    let rig = rig("deny", vec![declared_question()]);
    let reply = rig.search(scope(None)).await;
    assert_eq!(reply["error"]["code"], "consent_denied", "{reply}");
    assert_eq!(rig.received().len(), 1);
    assert_eq!(rig.filed().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_waiting_for_its_card_is_recalled_without_a_second_question() {
    let rig = rig("pending", vec![declared_question()]);
    for _ in 0..2 {
        let reply = rig.search(scope(None)).await;
        assert_eq!(reply["error"]["code"], "access_pending", "{reply}");
        assert_eq!(rig.received().len(), 1);
        assert_eq!(rig.filed().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn questions_no_card_can_settle_are_refused_as_not_sent() {
    let mut two = declared_question();
    two["inputRequests"]["approval-2"] = two["inputRequests"]["approval-1"].clone();
    let mut other_form = declared_question();
    other_form["inputRequests"]["approval-1"]["params"]["requestedSchema"]["properties"]
        ["approval_choice"]["type"] = json!("boolean");
    let mut no_once = declared_question();
    no_once["inputRequests"]["approval-1"]["params"]["requestedSchema"]["properties"]
        ["approval_choice"]["enum"] = json!(["ALLOW_ALWAYS", "DENY_ONCE"]);
    let again = vec![declared_question(); 3];
    for (case, flow, replies, calls, cards) in [
        ("two questions", None, vec![two], 1, 0),
        ("another form", None, vec![other_form], 1, 0),
        ("no allow-once choice", None, vec![no_once], 1, 0),
        ("a flow", Some("flow-1"), vec![declared_question()], 1, 0),
        // The question, the approved call, and the answer it asks about again.
        ("a question after the answer", None, again, 3, 1),
    ] {
        let rig = rig("approve", replies);
        let reply = rig.search(scope(flow)).await;
        assert!(
            reply
                .to_string()
                .contains("server_input_required_unsupported"),
            "{case}: {reply}"
        );
        assert!(reply.to_string().contains("not_sent"), "{case}: {reply}");
        assert_eq!(rig.received().len(), calls, "{case}");
        assert_eq!(rig.filed().len(), cards, "{case}");
    }
}
