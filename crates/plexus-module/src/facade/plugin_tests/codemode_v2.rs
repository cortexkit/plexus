//! plugin-codemode-v2: plugin tool replies on a route that negotiated
//! `tool-result/v1`, and the `Returns:` line a server-listed tool's
//! description learns from its answers.

use super::*;
use cortexkit_role_tool_provider::TOOL_RESULT_V1_CAPABILITY;
use plexus_core::storage::{ToolChoice, ToolRevision};
use plexus_core::transport::MockResponse;

const VERSION: &str = "plugin-codemode-v2";

fn negotiated() -> Option<Vec<String>> {
    Some(vec![TOOL_RESULT_V1_CAPABILITY.into()])
}

async fn run_route(
    state: &Arc<ModuleState>,
    consumer_capabilities: Option<Vec<String>>,
) -> Arc<RouteBindings> {
    bound_declaring(
        state,
        "basal",
        stamp(AGENT, Some(RUN)),
        CallMode::Codemode,
        consumer_capabilities,
    )
    .await
}

/// One call on a code program's route, recorded with the route's declared
/// capabilities and, when the test chose one, the CallToolResult the vendor
/// sent. The mock transport answers with what the MCP transport's decoder
/// makes of that result, which is all Plexus ever receives.
async fn recorded_on(
    state: &Arc<ModuleState>,
    routes: &Arc<RouteBindings>,
    consumer_capabilities: Option<Vec<String>>,
    vendor_reply: Option<&Value>,
    request: Value,
) -> Value {
    let reply = call_request(state, routes, &request).await;
    let mut sample = json!({
        "route": {"principal": principal("basal"), "scope": stamp(AGENT, Some(RUN)),
            "call_mode": CallMode::Codemode, "consumer_capabilities": consumer_capabilities},
        "request": request,
        "reply": reply,
    });
    if let Some(vendor_reply) = vendor_reply {
        sample["vendor_reply"] = vendor_reply.clone();
    }
    sample
}

fn vendor_sends(transport: &MockTransport, vendor_reply: &Value) {
    transport.set_response(MockResponse::Success(plexus_core::decode_mcp_tool_result(
        vendor_reply.clone(),
    )));
}

fn search(call_key: &str) -> Value {
    json!({"name": MCP_TOOL, "arguments": {}, "call_key": call_key})
}

fn catalog_request() -> Value {
    json!({"name": TOOL_CATALOG,
        "arguments": {"preset": "head", "params": {"tools": ["plugin:zeta/v1"]}}})
}

fn search_entry(sample: &Value) -> Value {
    sample["reply"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools: {sample}"))
        .iter()
        .find(|tool| tool["name"] == MCP_TOOL)
        .cloned()
        .unwrap_or_else(|| panic!("{MCP_TOOL} is not listed: {sample}"))
}

/// Keys are written in sorted order so the expected outline does not depend
/// on whether serde_json keeps insertion order.
fn structured_vendor_reply() -> Value {
    json!({
        "content": [{"type": "text", "text": "Found 1 document."}],
        "structuredContent": {
            "documents": [{"id": "d1", "owner": {"id": "u1", "name": "Ada"}, "title": "Launch plan"}],
            "total": 1,
        },
    })
}

const LEARNED: &str = "Search workspaces by title. Reads data.\nReturns: { documents[] { id, owner { id, name }, title }, total }";

#[tokio::test]
async fn negotiated_plugin_replies_carry_only_the_vendor_answer() {
    let _stable = crate::remaining_tool_guard_tests::StableDispatch::enable();
    let (state, transport) = mock_module();
    install_server_tools(&state);
    let routes = run_route(&state, negotiated()).await;

    let vendor = structured_vendor_reply();
    vendor_sends(&transport, &vendor);
    let structured = recorded_on(
        &state,
        &routes,
        negotiated(),
        Some(&vendor),
        search("fixture/structured"),
    )
    .await;
    let answer = &vendor["structuredContent"];
    assert_eq!(
        structured["reply"],
        json!({"content": [{"type": "text", "text": answer.to_string()}],
            "isError": false, "structuredContent": answer}),
        "{structured}"
    );

    let text = json!({"content": [{"type": "text",
        "text": "{\n  \"body\": \"Ship it\",\n  \"createdAt\": \"2025-01-02\",\n  \"id\": \"c9\"\n}"}]});
    vendor_sends(&transport, &text);
    let from_text = recorded_on(
        &state,
        &routes,
        negotiated(),
        Some(&text),
        search("fixture/text"),
    )
    .await;
    let parsed = json!({"body": "Ship it", "createdAt": "2025-01-02", "id": "c9"});
    assert_eq!(
        from_text["reply"],
        json!({"content": [{"type": "text", "text": parsed.to_string()}],
            "isError": false, "structuredContent": parsed}),
        "{from_text}"
    );

    let prose =
        json!({"content": [{"type": "text", "text": "Saved the draft."}], "isError": false});
    vendor_sends(&transport, &prose);
    let from_prose = recorded_on(
        &state,
        &routes,
        negotiated(),
        Some(&prose),
        search("fixture/prose"),
    )
    .await;
    assert_eq!(
        from_prose["reply"],
        json!({"content": prose["content"], "isError": false}),
        "{from_prose}"
    );

    // The vendor's own tool error reaches Plexus as the fixed mcp_tool_error
    // refusal; the vendor's text stays in the operator log.
    let failed = json!({"content": [{"type": "text", "text": "Issue LIN-1 was not found."}], "isError": true});
    transport.set_response(MockResponse::VendorError {
        code: "mcp_tool_error".into(),
        message: "unused: the transport sends a fixed message".into(),
    });
    let vendor_error = recorded_on(
        &state,
        &routes,
        negotiated(),
        Some(&failed),
        search("fixture/vendor-error"),
    )
    .await;
    let reply = &vendor_error["reply"];
    assert_eq!(reply["isError"], true, "{reply}");
    assert_eq!(reply["errorCode"], "mcp_tool_error", "{reply}");
    let error = &reply["structuredContent"];
    assert_eq!(error["code"], "mcp_tool_error", "{reply}");
    assert_eq!(error["transmission"], "failed", "{reply}");
    assert_eq!(error["retryability"], "terminal", "{reply}");
    assert!(error["reservation_id"].is_string(), "{reply}");
    assert!(!reply.to_string().contains("LIN-1"), "{reply}");

    // A connection that drops after the MCP call was sent has no vendor
    // CallToolResult to record, and its outcome cannot be inferred.
    transport.set_response(MockResponse::OutcomeUnknown);
    let outcome_unknown = recorded_on(
        &state,
        &routes,
        negotiated(),
        None,
        search("fixture/outcome-unknown"),
    )
    .await;
    let reply = &outcome_unknown["reply"];
    assert_eq!(reply["isError"], true, "{reply}");
    assert_eq!(reply["errorCode"], "outcome_unknown", "{reply}");
    assert_eq!(
        reply["structuredContent"]["transmission"], "outcome_unknown",
        "{reply}"
    );

    for sample in [
        &structured,
        &from_text,
        &from_prose,
        &vendor_error,
        &outcome_unknown,
    ] {
        let reply = &sample["reply"];
        for member in ["result", "reservation_id", "retryability", "transmission"] {
            assert!(reply.get(member).is_none(), "{member}: {reply}");
        }
    }

    // The same success on a route that did not negotiate keeps today's body.
    let legacy = run_route(&state, None).await;
    vendor_sends(&transport, &vendor);
    let unchanged = recorded_on(
        &state,
        &legacy,
        None,
        Some(&vendor),
        search("fixture/not-negotiated"),
    )
    .await;
    let reply = &unchanged["reply"];
    assert_eq!(reply["result"]["transmission"], "completed", "{reply}");
    assert_eq!(reply["result"]["response"], *answer, "{reply}");
    assert_eq!(reply["structuredContent"], reply["result"], "{reply}");
    assert_eq!(reply["isError"], false, "{reply}");
    assert!(reply.get("errorCode").is_none(), "{reply}");

    for (name, sample) in [
        ("success-structured.json", &structured),
        ("success-json-text.json", &from_text),
        ("success-prose.json", &from_prose),
        ("vendor-error.json", &vendor_error),
        ("outcome-unknown.json", &outcome_unknown),
        ("success-not-negotiated.json", &unchanged),
    ] {
        pinned_in(VERSION, name, sample);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_plugin_calls_answer_in_tool_result_v1_when_negotiated() {
    let (declined, sends) =
        answer_held_plugin_call_on("zeta_remove", "deny", ChangeWhileHeld::None, negotiated())
            .await;
    assert_eq!(sends, 0);
    assert_eq!(declined["isError"], true, "{declined}");
    assert_eq!(declined["errorCode"], "consent_denied", "{declined}");
    assert_eq!(declined["structuredContent"]["code"], "consent_denied");
    assert!(declined.get("error").is_none(), "{declined}");
    pinned_in(
        VERSION,
        "card-declined.json",
        &json!({"request": {"name": "zeta_remove", "arguments": {}, "call_key": "fixture/held"},
            "consumer_capabilities": negotiated(), "reply": declined}),
    );

    let (allowed, sends) =
        answer_held_plugin_call_on("zeta_edit", "approve", ChangeWhileHeld::None, negotiated())
            .await;
    assert_eq!(sends, 1);
    assert_eq!(
        allowed,
        json!({"content": [{"type": "text", "text": "{\"ok\":true}"}],
            "isError": false, "structuredContent": {"ok": true}})
    );

    let (ended, sends) = answer_held_plugin_call_on(
        "zeta_edit",
        "approve",
        ChangeWhileHeld::EndRun,
        negotiated(),
    )
    .await;
    assert_eq!(sends, 0);
    assert_eq!(ended["errorCode"], "scope_ended", "{ended}");
    assert_eq!(ended["structuredContent"]["transmission"], "not_sent");
    assert!(ended["structuredContent"]["retryability"].is_string());
}

fn structure(state: &ModuleState) -> u64 {
    state
        .store()
        .subscribe_connections_overview()
        .borrow()
        .structure
}

#[tokio::test]
async fn learned_outline_joins_the_description_without_holding_the_tool() {
    let (state, transport) = mock_module();
    let install = install_server_tools(&state);
    let connection = install.connection.clone();
    let routes = run_route(&state, negotiated()).await;
    let before = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    let first = search_entry(&before);
    assert_eq!(
        first["description"],
        "Search workspaces by title. Reads data."
    );
    assert_eq!(first["result_format"], "tool-result/v1");

    // A refusal teaches nothing and writes nothing.
    transport.set_response(MockResponse::VendorError {
        code: "mcp_tool_error".into(),
        message: String::new(),
    });
    let written = structure(&state);
    call_request(&state, &routes, &search("learn/error")).await;
    assert_eq!(structure(&state), written);

    vendor_sends(&transport, &structured_vendor_reply());
    call_request(&state, &routes, &search("learn/first")).await;
    let catalog = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    let learned = search_entry(&catalog);
    assert_eq!(learned["description"], LEARNED, "{learned}");
    // The description is in no pin: the call pin stays and the tool stays on.
    assert_eq!(learned["schema_digest"], first["schema_digest"]);
    let row = |state: &ModuleState| {
        state
            .store()
            .server_tools(OWNER, &connection)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|row| row.name == "search")
            .unwrap()
    };
    assert_eq!(row(&state).status, "active");
    install.rediscover(&state);
    assert_eq!(row(&state).status, "active");
    let again = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    assert_eq!(search_entry(&again)["description"], LEARNED);
    pinned_in(VERSION, "catalog.json", &catalog);

    // The same fields again change nothing, so nothing is written.
    let written = structure(&state);
    call_request(&state, &routes, &search("learn/same")).await;
    assert_eq!(structure(&state), written);

    // A new field is added to what was learned.
    vendor_sends(
        &transport,
        &json!({"content": [], "structuredContent": {"documents": [], "next": "c2", "total": 0}}),
    );
    call_request(&state, &routes, &search("learn/more")).await;
    let grown = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    assert_eq!(
        search_entry(&grown)["description"],
        format!("{}, next }}", LEARNED.strip_suffix(" }").unwrap())
    );

    // A switched-off or held tool does not learn.
    let learn = |state: &ModuleState| {
        state
            .store()
            .learn_server_tool_answer_shape(OWNER, &connection, "search", |_| {
                Some("\"value\"".into())
            })
            .unwrap()
    };
    state
        .store()
        .set_server_tool(
            OWNER,
            &connection,
            ToolChoice {
                name: "search",
                off: Some(true),
                label: None,
                revision: None,
            },
            "desktop",
        )
        .unwrap()
        .unwrap();
    assert!(!learn(&state));
    let revision = row(&state).revision;
    state
        .store()
        .set_server_tool(
            OWNER,
            &connection,
            ToolChoice {
                name: "search",
                off: Some(false),
                label: None,
                revision: Some(&revision),
            },
            "desktop",
        )
        .unwrap()
        .unwrap();
    let mut changed = install;
    changed
        .discovered
        .iter_mut()
        .find(|tool| tool.name == "search")
        .unwrap()
        .input_schema = json!({"type": "object", "properties": {"title": {"type": "string"}}});
    changed.rediscover(&state);
    assert_eq!(row(&state).status, "held");
    assert!(!learn(&state));

    // Approving the changed tool moves its pins, so learning starts again.
    let revision = row(&state).revision;
    state
        .store()
        .approve_server_tools(
            OWNER,
            &connection,
            &[ToolRevision {
                name: "search".into(),
                revision,
            }],
        )
        .unwrap()
        .unwrap();
    state.runtime.plugin_tools.replace(state.store());
    let reset = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    assert_eq!(
        search_entry(&reset)["description"],
        "Search workspaces by title. Reads data."
    );
}

#[tokio::test]
async fn declared_output_schema_sets_the_outline_and_stops_learning() {
    let (state, transport) = mock_module();
    let mut install = install_server_tools(&state);
    install
        .discovered
        .iter_mut()
        .find(|tool| tool.name == "search")
        .unwrap()
        .output_schema = Some(json!({"type": "object", "properties": {
        "cursor": {"type": "string"},
        "items": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}}}},
    }}));
    install.rediscover(&state);
    let routes = run_route(&state, negotiated()).await;
    let declared = "Search workspaces by title. Reads data.\nReturns: { cursor, items[] { id } }";
    let catalog = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    assert_eq!(search_entry(&catalog)["description"], declared);

    vendor_sends(&transport, &structured_vendor_reply());
    let reply = call_request(&state, &routes, &search("schema/call")).await;
    assert_eq!(reply["isError"], false, "{reply}");
    let catalog = recorded_on(&state, &routes, negotiated(), None, catalog_request()).await;
    assert_eq!(search_entry(&catalog)["description"], declared);
}

#[test]
fn samples_match_their_checksums() {
    use sha2::{Digest, Sha256};
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
        return;
    }
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(VERSION);
    let sums = std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap();
    let expected: String = [
        "card-declined.json",
        "catalog.json",
        "outcome-unknown.json",
        "success-json-text.json",
        "success-not-negotiated.json",
        "success-prose.json",
        "success-structured.json",
        "vendor-error.json",
    ]
    .into_iter()
    .map(|name| {
        let bytes = std::fs::read(directory.join(name)).unwrap();
        format!("{:x}  {name}\n", Sha256::digest(bytes))
    })
    .collect();
    assert_eq!(sums, expected);
}
