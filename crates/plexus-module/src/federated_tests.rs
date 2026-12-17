use super::*;
#[path = "federated_invoke_tests.rs"]
mod invoke_kept_gates;
#[path = "federated_github_tests.rs"]
mod moved_bot;
use subc_protocol::{
    manifest::ProviderRole,
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, RemoteClaim, ScopeAttributes,
        ScopeKind, ScopeStamp,
    },
    BindIdentity, RouteTarget,
};

fn reserved(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

fn stamp() -> ScopeStamp {
    ScopeStamp::new(
        reserved("callosum"),
        "fed-base:peer:pairing",
        1,
        ScopeKind::Federated,
    )
    .with_attributes(
        ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
            FederatedPeerClass::Computer,
            "a".repeat(32),
            "pairing".into(),
            "Peer".into(),
        ))),
    )
}

fn state(enabled: bool) -> Arc<ModuleState> {
    let store = Arc::new(test_support::open_memory_store("federated-admission"));
    let mut runtime = runtime_for_test(store);
    runtime.set_federated_callers_enabled_for_test(enabled);
    Arc::new(ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime,
    })
}

fn bind_body(principal: Principal, scope: Option<ScopeStamp>, mode: CallMode) -> Value {
    serde_json::to_value(ModuleControlRequest::RouteBind {
        route_channel: 17,
        epoch: 3,
        target: RouteTarget::ToolProvider {
            module_id: DEFAULT_MODULE_ID.into(),
        },
        identity: BindIdentity::new("federated-test", "session"),
        principal: Some(principal),
        scope,
        call_mode: Some(mode),
        role_versions: None,
        consumer_capabilities: None,
        admission_facts: None,
    })
    .unwrap()
}

async fn bind(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, body: Value) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        wire::control_flags(),
        0,
        0,
        1,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let (writer, mut responses) = mpsc::channel(1);
    handle_control_request(frame, &writer, state, routes)
        .await
        .unwrap();
    bounded::recv_within(
        responses.recv(),
        std::time::Duration::from_secs(5),
        "federated bind reply",
    )
    .await
}

async fn bind_accepted(
    state: &Arc<ModuleState>,
    scope: ScopeStamp,
    mode: CallMode,
) -> Arc<RouteBindings> {
    bind_wire_accepted(state, bind_body(reserved("callosum"), Some(scope), mode)).await
}

async fn bind_wire_accepted(state: &Arc<ModuleState>, body: Value) -> Arc<RouteBindings> {
    let routes = Arc::new(RouteBindings::new());
    let reply = bind(state, &routes, body).await;
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(routes.binding(17, 3).unwrap().is_some());
    routes
}

async fn assert_bind_denied(body: Value, enabled: bool) {
    let state = state(enabled);
    let routes = Arc::new(RouteBindings::new());
    let principal: Option<Principal> = serde_json::from_value(body["principal"].clone()).unwrap();
    let reply = bind(&state, &routes, body).await;
    // Compare against the unchanged wire refusal, including its frame kind.
    let (writer, mut responses) = mpsc::channel(1);
    send_principal_denied(&writer, reply.header.ver, reply.header.corr, &principal)
        .await
        .unwrap();
    let expected = bounded::recv_within(
        responses.recv(),
        std::time::Duration::from_secs(5),
        "expected bind denial",
    )
    .await;
    assert_eq!(reply.header.ty, FrameType::Error);
    let actual: Value = serde_json::from_slice(&reply.body).unwrap();
    let expected: Value = serde_json::from_slice(&expected.body).unwrap();
    assert_eq!(actual["code"], "principal_denied");
    assert_eq!(actual, expected);
    assert!(routes.binding(17, 3).unwrap().is_none());
}

async fn call(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, body: Value) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        17,
        3,
        2,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let (writer, mut responses) = mpsc::channel(1);
    assert!(handle_frame(frame, &writer, state, routes).await.unwrap());
    bounded::recv_within(
        responses.recv(),
        std::time::Duration::from_secs(10),
        "federated frame reply",
    )
    .await
}

fn reply(frame: Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn metadata_state() -> Arc<ModuleState> {
    let state = state(true);
    let store = state.store();
    let mut manifest: Value = serde_json::from_str(
        &subc_jsonc::jsonc_to_json(include_str!("../../../catalog/searxng_rest.jsonc")).unwrap(),
    )
    .unwrap();
    manifest["tier"] = json!("S3");
    let actions = [
        ("meta.read", "read"),
        ("meta.write", "write"),
        ("meta.destructive", "destructive"),
    ];
    let schema = json!({"type":"object", "properties":{"query":{"type":"string"}}});
    let template = manifest["actions_baseline"][0].clone();
    manifest["actions_baseline"] = Value::Array(
        actions
            .iter()
            .map(|(name, risk)| {
                let mut baseline = template.clone();
                baseline["name"] = json!(name);
                baseline["risk"] = json!(risk);
                baseline["http"]["args_schema"] = schema.clone();
                baseline
            })
            .collect(),
    );
    store
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &plexus_core::ingest_value(manifest).unwrap(),
        )
        .unwrap();
    for (principal, id, status) in [
        ("direct", "shared", "active"),
        ("reserved:callosum", "shared", "revoked"),
        ("reserved:callosum", "callosum-only", "active"),
        // Not "shared": a pending row may register a transport, so a second
        // owner on the same bare id would make every `shared` call refuse.
        ("reserved:prefrontal", "prefrontal-pending", "pending"),
    ] {
        store
            .insert_connection(
                principal,
                id,
                "searxng_rest",
                status,
                &json!({"private_filter":"private-value"}),
            )
            .unwrap();
        for (name, risk) in actions {
            store
                .upsert_catalog_action(&plexus_core::storage::CatalogActionInput {
                    connection_id: id.into(),
                    principal: principal.into(),
                    name: name.into(),
                    title: Some(format!("{principal} {name}")),
                    schema: schema.clone(),
                    schema_hash: "private-schema-hash".into(),
                    risk: risk.into(),
                    // Deliberately stale: discovery must compute severity, not copy it.
                    severity: "S1".into(),
                    ask_first: true,
                    status: "active".into(),
                    quarantine_reason: Some("private-quarantine-reason".into()),
                    reconciliation: Some(json!({"private":"reconciliation"})),
                })
                .unwrap();
        }
    }
    state
}

async fn metadata_routes(state: &Arc<ModuleState>, negotiated: bool) -> Arc<RouteBindings> {
    let routes = Arc::new(RouteBindings::new());
    let mut body = bind_body(reserved("callosum"), Some(stamp()), CallMode::Classic);
    if negotiated {
        body["consumer_capabilities"] = json!(["tool-result/v1"]);
    }
    assert_eq!(
        bind(state, &routes, body).await.header.ty,
        FrameType::Response
    );
    routes
}

fn assert_item_keys(reply: &Value, member: &str, expected: &[&str], count: usize) {
    let items = reply["result"][member].as_array().unwrap();
    assert_eq!(items.len(), count, "{reply}");
    let expected: std::collections::BTreeSet<_> = expected.iter().copied().collect();
    for item in items {
        let keys: std::collections::BTreeSet<_> = item
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, expected, "{item}");
    }
    assert_eq!(reply["isError"], false, "{reply}");
    assert_eq!(reply["structuredContent"], reply["result"], "{reply}");
    let mirrored: Value =
        serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mirrored, json!({"result":reply["result"]}), "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_connections_list_projects_exact_keys_from_direct() {
    let state = metadata_state();
    for negotiated in [false, true] {
        let routes = metadata_routes(&state, negotiated).await;
        let actual = reply(
            call(
                &state,
                &routes,
                json!({"name":"connections","arguments":{"op":"list"}}),
            )
            .await,
        );
        assert_item_keys(
            &actual,
            "connections",
            &["connection_id", "app_key", "status"],
            1,
        );
        assert_eq!(
            actual["result"]["connections"],
            json!([{
                "connection_id":"shared", "app_key":"searxng_rest", "status":"active"
            }])
        );
    }
    assert!(state
        .store()
        .list_action_requests("direct")
        .unwrap()
        .is_empty());
    assert!(state.store().list_audit("direct").unwrap().is_empty());
    assert!(state
        .store()
        .list_audit("reserved:callosum")
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_catalog_apps_projects_exact_keys() {
    let state = metadata_state();
    for negotiated in [false, true] {
        let routes = metadata_routes(&state, negotiated).await;
        let actual = reply(
            call(
                &state,
                &routes,
                json!({"name":"catalog","arguments":{"op":"apps"}}),
            )
            .await,
        );
        assert_item_keys(&actual, "apps", &["key", "name", "tier"], 1);
        assert_eq!(actual["result"]["apps"][0]["key"], "searxng_rest");
        assert_eq!(actual["result"]["apps"][0]["tier"], "S3");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_catalog_list_projects_exact_keys_and_authorization_severity() {
    let state = metadata_state();
    for negotiated in [false, true] {
        let routes = metadata_routes(&state, negotiated).await;
        let actual = reply(
            call(
                &state,
                &routes,
                json!({"name":"catalog","arguments":{"op":"list","connection":"shared"}}),
            )
            .await,
        );
        assert_item_keys(
            &actual,
            "actions",
            &["name", "title", "risk", "severity", "schema", "status"],
            3,
        );
        for (name, severity) in [
            ("meta.read", "S2"),
            ("meta.write", "S3"),
            ("meta.destructive", "S3"),
        ] {
            let action = actual["result"]["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["name"] == name)
                .unwrap();
            assert_eq!(action["severity"], severity, "{action}");
            assert_eq!(action["title"], format!("direct {name}"));
            assert_eq!(action["status"], "active");
            assert_eq!(
                action["schema"],
                json!({"type":"object", "properties":{"query":{"type":"string"}}})
            );
        }
        let hidden = reply(
            call(
                &state,
                &routes,
                json!({"name":"catalog","arguments":{"op":"list","connection":"callosum-only"}}),
            )
            .await,
        );
        assert_item_keys(
            &hidden,
            "actions",
            &["name", "title", "risk", "severity", "schema", "status"],
            0,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_catalog_inspect_projects_exact_keys_and_authorization_severity() {
    let state = metadata_state();
    for negotiated in [false, true] {
        let routes = metadata_routes(&state, negotiated).await;
        let actual = reply(call(&state, &routes, json!({"name":"catalog","arguments":{"op":"inspect","connection":"shared","action":"meta.write"}})).await);
        assert_item_keys(
            &actual,
            "actions",
            &["name", "title", "risk", "severity", "schema", "status"],
            1,
        );
        assert_eq!(actual["result"]["actions"][0]["title"], "direct meta.write");
        assert_eq!(actual["result"]["actions"][0]["severity"], "S3");
        let hidden = reply(call(&state, &routes, json!({"name":"catalog","arguments":{"op":"inspect","connection":"callosum-only","action":"meta.write"}})).await);
        assert_item_keys(
            &hidden,
            "actions",
            &["name", "title", "risk", "severity", "schema", "status"],
            0,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_local_replies_keep_complete_legacy_bytes_with_admission_on_or_off() {
    for enabled in [false, true] {
        let mut state = metadata_state();
        Arc::get_mut(&mut state)
            .unwrap()
            .runtime
            .set_federated_callers_enabled_for_test(enabled);
        for principal in [Principal::Direct, reserved("prefrontal")] {
            let owner = principal::principal_key(&principal);
            let routes = Arc::new(RouteBindings::new());
            assert_eq!(
                bind(
                    &state,
                    &routes,
                    bind_body(principal, None, CallMode::Classic)
                )
                .await
                .header
                .ty,
                FrameType::Response
            );
            let connections = state.store().list_connections(&owner).unwrap();
            let apps: Vec<_> = state
                .store()
                .list_manifest_summaries(&owner)
                .unwrap()
                .into_iter()
                .map(|app| {
                    let takes_instance_url =
                        state.store().manifest_takes_instance_url(&app.key).unwrap();
                    let mut value = json!(app);
                    value["takes_instance_url"] = json!(takes_instance_url);
                    value
                })
                .collect();
            // Each owner lists its own connection; they no longer share an id.
            let connection = if owner == "direct" {
                "shared"
            } else {
                "prefrontal-pending"
            };
            let actions = state
                .store()
                .list_catalog_actions(&owner, connection)
                .unwrap();
            assert_eq!(actions[0].severity, "S1");
            for (name, arguments, result) in [
                (
                    "connections",
                    json!({"op":"list"}),
                    json!({"connections":connections}),
                ),
                ("catalog", json!({"op":"apps"}), json!({"apps":apps})),
                (
                    "catalog",
                    json!({"op":"list","connection":connection}),
                    json!({"actions":actions}),
                ),
                (
                    "catalog",
                    json!({"op":"inspect","connection":connection,"action":"meta.write"}),
                    json!({"actions":actions.iter().filter(|action| action.name == "meta.write").collect::<Vec<_>>()}),
                ),
            ] {
                let expected = with_call_tool_result_for_route(
                    Some(name),
                    json!({"result":result}),
                    None,
                    false,
                    false,
                );
                let actual =
                    call(&state, &routes, json!({"name":name,"arguments":arguments})).await;
                assert_eq!(
                    actual.body,
                    serde_json::to_vec(&expected).unwrap(),
                    "{owner} {name}"
                );
            }
        }
    }
}

#[tokio::test]
async fn fully_stamped_callosum_is_refused_with_hook_off_even_after_declaration() {
    assert_bind_denied(
        bind_body(reserved("callosum"), Some(stamp()), CallMode::Classic),
        false,
    )
    .await;
}

#[test]
fn manifest_declares_federated_scopes_together_with_admission() {
    let manifest = manifest::build(DEFAULT_MODULE_ID);
    let provides = manifest.capabilities.unwrap().provides;
    assert!(provides.iter().any(|cap| cap == "scope-federated/v1"));
    assert!(provides.iter().any(|cap| cap == "peer-build/v1"));
}

#[tokio::test]
async fn unstamped_callosum_is_refused() {
    assert_bind_denied(
        bind_body(reserved("callosum"), None, CallMode::Classic),
        true,
    )
    .await;
}

macro_rules! local_stamp_refused {
    ($test:ident, $kind:ident) => {
        #[tokio::test]
        async fn $test() {
            let mut scope = stamp();
            scope.kind = ScopeKind::$kind;
            assert_bind_denied(
                bind_body(reserved("callosum"), Some(scope), CallMode::Classic),
                true,
            )
            .await;
        }
    };
}
local_stamp_refused!(callosum_head_is_refused, Head);
local_stamp_refused!(callosum_worker_is_refused, Worker);
local_stamp_refused!(callosum_ephemeral_is_refused, Ephemeral);

#[tokio::test]
async fn first_party_principal_on_callosum_federated_stamp_is_refused() {
    for principal in [Principal::Direct, reserved("prefrontal"), reserved("basal")] {
        assert_bind_denied(bind_body(principal, Some(stamp()), CallMode::Classic), true).await;
    }
}

#[tokio::test]
async fn federated_stamp_with_another_owner_is_refused() {
    let mut scope = stamp();
    scope.owner = reserved("prefrontal");
    assert_bind_denied(
        bind_body(reserved("callosum"), Some(scope), CallMode::Classic),
        true,
    )
    .await;
}

#[tokio::test]
async fn federated_stamp_without_attributes_is_refused() {
    let mut scope = stamp();
    scope.attributes.federated = None;
    assert_bind_denied(
        bind_body(reserved("callosum"), Some(scope), CallMode::Classic),
        true,
    )
    .await;
}

#[tokio::test]
async fn nonlinked_parent_is_refused() {
    for parent in [ParentState::Pending, ParentState::Ended] {
        assert_bind_denied(
            bind_body(
                reserved("callosum"),
                Some(stamp().with_parent_state(Some(parent))),
                CallMode::Classic,
            ),
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn noncomputer_peer_is_refused() {
    for class in [
        FederatedPeerClass::Phone,
        FederatedPeerClass::Sim,
        FederatedPeerClass::Unknown,
    ] {
        let mut scope = stamp();
        scope.attributes.federated.as_mut().unwrap().peer_class = class;
        assert_bind_denied(
            bind_body(reserved("callosum"), Some(scope), CallMode::Classic),
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn app_peer_without_an_app_harness_is_refused_at_bind() {
    let mut body = bind_body(reserved("callosum"), Some(stamp()), CallMode::Classic);
    body["scope"]["attributes"]["federated"]["peer_class"] = json!("app");
    assert_bind_denied(body, true).await;
}

#[tokio::test]
async fn unknown_remote_claim_is_denied_at_bind_never_claimless() {
    let mut body = bind_body(reserved("callosum"), Some(stamp()), CallMode::Classic);
    body["scope"]["attributes"]["federated"]["remote_claim"] =
        json!({"kind":"future_claim", "agent_id":"local-agent"});
    assert_bind_denied(body, true).await;
}

#[tokio::test]
async fn enabled_admission_accepts_only_federated_identity_not_first_party_standing() {
    assert!(!principal::trust_for_principal(&Some(reserved("callosum"))).is_first_party());
    for claim in [
        None,
        Some(RemoteClaim::agent("agent")),
        Some(RemoteClaim::worker("owner", "b".repeat(64), None)),
        Some(RemoteClaim::flow("flow", 1, "install", "c".repeat(64))),
        Some(RemoteClaim::run("agent")),
    ] {
        for parent in [None, Some(ParentState::Linked)] {
            let mut scope = stamp().with_parent_state(parent);
            scope.attributes.federated.as_mut().unwrap().remote_claim = claim.clone();
            bind_accepted(&state(true), scope, CallMode::Classic).await;
        }
    }
}

fn served_frames() -> Vec<Value> {
    vec![
        json!({"name":"invoke", "arguments":{"op":"call", "connection":"github-handle-app-x", "action":"github.pulls.open", "args":{}}}),
        json!({"name":"web_search", "arguments":{"query":"test"}}),
        json!({"name":"github_code_search", "arguments":{"query":"test"}}),
        json!({"name":"connections", "arguments":{"op":"list"}}),
        json!({"name":"catalog", "arguments":{"op":"apps"}}),
        json!({"name":"catalog", "arguments":{"op":"list", "connection":"github-handle-app-x"}}),
        json!({"name":"catalog", "arguments":{"op":"inspect", "connection":"github-handle-app-x", "action":"github.issue.get"}}),
    ]
}

fn assert_frame_denied(body: &Value, frame: Frame) {
    assert_eq!(frame.header.ty, FrameType::Response, "{body}");
    let actual = reply(frame);
    assert_eq!(
        actual["error"]["code"], "caller_not_allowed",
        "{body}: {actual}"
    );
    assert_eq!(
        actual["error"]["transmission"], "not_sent",
        "{body}: {actual}"
    );
    assert!(actual["error"]["message"].is_string());
    assert_eq!(actual.as_object().unwrap().len(), 1, "{body}: {actual}");
    assert_eq!(
        actual["error"].as_object().unwrap().len(),
        3,
        "{body}: {actual}"
    );
}

#[tokio::test]
async fn new_federated_stamp_members_decode_without_changing_tool_admission() {
    let state = metadata_state();
    let catalog = json!({"name":"catalog","arguments":{"op":"apps"}});
    for (claim, new_claim_key, new_claim_value) in [
        (json!({"kind":"run", "agent_id":"agent"}), "run_id", "run-1"),
        (
            json!({
                "kind":"flow", "flow_id":"flow", "flow_version":1,
                "flow_install_id":"install", "flow_code_hash":"b".repeat(64)
            }),
            "agent_id",
            "flow-owner",
        ),
    ] {
        let mut legacy = bind_body(reserved("callosum"), Some(stamp()), CallMode::Classic);
        legacy["scope"]["attributes"]["federated"]["remote_claim"] = claim;
        let mut extended = legacy.clone();
        // Put the additions on the wire so the bind handler must decode them.
        let facts = &mut extended["scope"]["attributes"]["federated"];
        facts["origin_principal"] = json!({"kind":"reserved", "module_id":"aft"});
        facts["peer_box_id"] = json!("0123456789abcdef0123456789abcdef");
        facts["project"] = json!({
            "project_id":"project", "root_key":{"kind":"remote", "key":"owner/repo"}
        });
        facts["remote_claim"][new_claim_key] = json!(new_claim_value);

        let legacy = bind_wire_accepted(&state, legacy).await;
        let extended = bind_wire_accepted(&state, extended).await;
        let expected = reply(call(&state, &legacy, catalog.clone()).await);
        assert_item_keys(&expected, "apps", &["key", "name", "tier"], 1);
        let actual = reply(call(&state, &extended, catalog.clone()).await);
        assert_eq!(actual, expected, "claim member: {new_claim_key}");

        for routes in [&legacy, &extended] {
            for name in ["github", "github_read", "github_react"] {
                let body = json!({"name":name, "arguments":{}});
                assert_frame_denied(&body, call(&state, routes, body.clone()).await);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frame_gate_walks_every_advertised_tool_and_management_operation_by_name() {
    let state = state(true);
    let routes = bind_accepted(&state, stamp(), CallMode::Classic).await;
    let mut denied = Vec::new();
    for role in manifest::build(DEFAULT_MODULE_ID).provides {
        match role {
            ProviderRole::ToolProvider { tools, .. } => {
                for tool in tools {
                    let operations = tool.schema["properties"]["op"]["enum"]
                        .as_array()
                        .cloned()
                        .unwrap_or_else(|| vec![Value::Null]);
                    for op in operations {
                        // This literal list is independent of the admission
                        // classifier; new advertised tools must start denied.
                        let served = match tool.name.as_str() {
                            "invoke" | "web_search" | "github_code_search" => true,
                            "connections" => op == "list",
                            "catalog" => matches!(op.as_str(), Some("apps" | "list" | "inspect")),
                            _ => false,
                        };
                        if !served {
                            denied.push(json!({"name":tool.name, "arguments":{"op":op}}));
                        }
                        denied.push(json!({"method":tool.name, "params":{"op":op}}));
                    }
                }
            }
            ProviderRole::ManagementSurface { operations, .. } => {
                for operation in operations {
                    denied.push(json!({"method":operation.name, "params":{}}));
                    denied.push(json!({"name":operation.name, "arguments":{}}));
                }
            }
            _ => {}
        }
    }
    for name in [
        "github",
        "github_read",
        "github_react",
        "events",
        "events_get",
        "requests",
        "tool.withdraw",
        "github.read.bulk",
        "grants.would_ask",
        "permissions.list",
        "permissions.revoke",
        "unknown.operation",
    ] {
        denied.push(json!({"name":name, "arguments":{}}));
        denied.push(json!({"method":name, "params":{}}));
    }
    for name in ["connections", "catalog"] {
        for op in [Value::Null, json!(17), json!("future_op"), json!({})] {
            denied.push(json!({"name":name,"arguments":{"op":op}}));
        }
        denied.push(json!({"name":name,"arguments":{}}));
    }
    for method in ["tool.catalog", "role.describe"] {
        denied.push(json!({"method":method,"params":{}}));
    }
    for body in denied {
        let frame = call(&state, &routes, body.clone()).await;
        // Derived from the dispatch tables, so a new app method can't fall
        // through to the legacy assertion below.
        if body
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|method| {
                crate::connections_app::is_method(method)
                    || crate::app_ops::Method::parse(method).is_some()
            })
        {
            // App methods refuse with protocol errors, not legacy response envelopes.
            assert_eq!(frame.header.ty, FrameType::Error, "{body}");
            assert_eq!(reply(frame)["code"], "caller_not_allowed", "{body}");
        } else {
            assert_frame_denied(&body, frame);
        }
    }
    assert!(state
        .store()
        .list_audit("reserved:callosum")
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn method_refusal_precedes_retired_identity_validation_in_both_fields() {
    let state = state(true);
    let routes = bind_accepted(&state, stamp(), CallMode::Classic).await;
    for method in [
        "permissions.revoke",
        "admin.delete_connection",
        "github.read.bulk",
        "unknown.method",
    ] {
        for field in ["assertion", "agent_assertion"] {
            let body = json!({"method":method,"params":{field:"retired"}});
            assert_frame_denied(&body, call(&state, &routes, body.clone()).await);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_and_nonobject_frames_are_denied_by_entry_gate() {
    let state = state(true);
    let routes = bind_accepted(&state, stamp(), CallMode::Classic).await;
    for body in [
        Value::Null,
        json!([]),
        json!(false),
        json!({"method":"permissions.revoke", "params":{"padding":"x".repeat(MAX_REQUEST_BYTES)}}),
    ] {
        let actual = reply(call(&state, &routes, body).await);
        assert_eq!(actual["error"]["code"], "caller_not_allowed");
        assert_eq!(actual["error"]["transmission"], "not_sent");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_method_of_any_type_with_allowed_name_reaches_no_handler() {
    let state = state(true);
    let routes = bind_accepted(&state, stamp(), CallMode::Classic).await;
    for method in [
        json!("permissions.revoke"),
        json!("unknown.method"),
        Value::Null,
        json!(17),
        json!(false),
        json!([]),
        json!({}),
    ] {
        for name in ["invoke", "tool.catalog", "role.describe"] {
            let body = json!({"method":method,"name":name,"params":{"agent_assertion":"retired"},"arguments":{}});
            assert_frame_denied(&body, call(&state, &routes, body.clone()).await);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_rows_replace_the_placeholder_only_after_backing_gates_pass() {
    fn unpack(tool: &str, value: Value) -> Value {
        let result: cortexkit_role_tool_provider::result::ToolResult =
            serde_json::from_value(value.clone()).unwrap();
        cortexkit_role_tool_provider::result::validate(&result).unwrap();
        if tool == "github_code_search" {
            assert!(value.get("error").is_none());
            if value["isError"] == true {
                assert_eq!(value["errorCode"], value["structuredContent"]["code"]);
                json!({"error":value["structuredContent"]})
            } else {
                json!({"result":value["structuredContent"]})
            }
        } else {
            value
        }
    }
    for (tool, subject, ordered) in [
        ("web_search", "web_search", false),
        ("web_search", "web_search", true),
        ("github_code_search", "code_search", false),
    ] {
        let (mut state, store, transport, scratch) =
            super::github_read_frame_tests::imported_runtime();
        let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
        runtime.set_federated_callers_enabled_for_test(true);
        runtime.engine = runtime
            .engine
            .clone()
            .with_consent_cards(crate::consent_test_support::pending_cards())
            .with_scope_reader(crate::consent_test_support::live_reader(
                CallScope::from_stamp(&stamp()),
            ));
        let (app, action, source) = if tool == "web_search" {
            (
                "exa_rest",
                "search",
                include_str!("../../../catalog/exa_rest.jsonc"),
            )
        } else {
            (
                "grep_app",
                "searchGitHub",
                include_str!("../../../catalog/grep_app.jsonc"),
            )
        };
        let mut manifest: Value =
            serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap();
        manifest["auth"] = json!({"mode":"none"});
        manifest["credential_bindings"] = json!([]);
        store
            .upsert_manifest(
                plexus_core::storage::CATALOG_PRINCIPAL,
                &plexus_core::ingest_value(manifest).unwrap(),
            )
            .unwrap();
        store
            .insert_connection("direct", "backing", app, "active", &json!({}))
            .unwrap();
        store
            .upsert_catalog_action(&plexus_core::storage::CatalogActionInput {
                principal: "direct".into(),
                connection_id: "backing".into(),
                name: action.into(),
                title: None,
                schema: json!({"type":"object"}),
                schema_hash: "schema".into(),
                risk: "read".into(),
                severity: "S1".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        if ordered {
            store.set_web_search_order(&["exa".into()]).unwrap();
        }
        let db = rusqlite::Connection::open(scratch.as_ref() as &Path).unwrap();
        db.execute("DELETE FROM grants", []).unwrap();
        db.execute("UPDATE connections SET ceiling_risk='read',ceiling_selectors=?1 WHERE connection_id='backing'",[json!([action]).to_string()]).unwrap();
        transport.set_response(plexus_core::MockResponse::Success(
            if tool == "web_search" {
                json!({"results":[]})
            } else {
                json!({"content":[]})
            },
        ));
        let routes = bind_accepted(&state, stamp(), CallMode::Classic).await;
        let body = json!({"name":tool,"arguments":{"query":"rust async book"}});
        let missing = unpack(tool, reply(call(&state, &routes, body.clone()).await));
        let mut expected = denial_response(&plexus_core::Denial::ConsentUnavailable {
            action: subject.into(),
        });
        if tool == "github_code_search" {
            expected["error"]["message"] = json!("consent_unavailable for tool 'github_code_search': no admissible session or consent route is available");
        }
        assert_eq!(missing["error"], expected["error"]);
        db.execute("INSERT INTO federated_rows (id,peer_fingerprint,pairing_id,peer_class,selector,claim_kind,canonical_claim_identity,owner_principal,subject,scope,peer_name,effect,granted_at_ms,card_ref,card_refs_json) VALUES ('plxf_search',?1,'pairing','computer','claimless','','','',?2,'read','Peer','allow',1,'el_seed','[\"el_seed\"]')",rusqlite::params!["a".repeat(32),subject]).unwrap();
        let served = unpack(tool, reply(call(&state, &routes, body.clone()).await));
        assert!(served.get("result").is_some(), "{served}");
        assert_eq!(transport.requests().len(), 1);
        if tool == "web_search" {
            let cached = reply(call(&state, &routes, body.clone()).await);
            assert_eq!(cached["result"]["cached"], true, "{cached}");
            assert_eq!(transport.requests().len(), 1);
        }
        for (policy, denial) in [
            (
                "block",
                plexus_core::Denial::Policy(plexus_core::governance::PolicyDenial::Blocked),
            ),
            (
                "ask_first",
                plexus_core::Denial::Policy(plexus_core::governance::PolicyDenial::AskFirst),
            ),
        ] {
            store
                .set_policy("direct", "backing", action, policy, None)
                .unwrap();
            let refused = unpack(tool, reply(call(&state, &routes, body.clone()).await));
            let mut expected = denial_response(&denial);
            expected["error"]["transmission"] = json!("not_sent");
            assert_eq!(refused["error"], expected["error"]);
        }
        store
            .set_policy("direct", "backing", action, "allow", None)
            .unwrap();
        db.execute("UPDATE federated_rows SET effect='deny'", [])
            .unwrap();
        let denied = unpack(tool, reply(call(&state, &routes, body.clone()).await));
        let mut expected = denial_response(&plexus_core::Denial::FederatedConsentDenied);
        expected["error"]["transmission"] = json!("not_sent");
        assert_eq!(denied["error"], expected["error"]);
        store.delete_federated_row("plxf_search").unwrap();
        let revoked = unpack(tool, reply(call(&state, &routes, body.clone()).await));
        assert_eq!(revoked["error"]["code"], "consent_unavailable");
        assert_eq!(
            transport.requests().len(),
            1,
            "refusals cannot serve cache or dispatch"
        );
        for table in ["action_requests", "federated_card_records"] {
            assert_eq!(
                db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        for claim in [
            Some(json!({"kind":"run","agent_id":"run"})),
            Some(
                json!({"kind":"flow","flow_id":"f","flow_version":1,"flow_code_hash":"h","flow_install_id":"i"}),
            ),
            None,
        ] {
            let mut scope = stamp();
            scope.attributes.federated.as_mut().unwrap().remote_claim =
                claim.clone().map(|v| serde_json::from_value(v).unwrap());
            let mut binding = bind_body(reserved("callosum"), Some(scope), CallMode::Classic);
            binding["consumer_capabilities"] = json!(["held-reply/v1"]);
            let held_routes = Arc::new(RouteBindings::new());
            assert_eq!(
                bind(&state, &held_routes, binding).await.header.ty,
                FrameType::Response
            );
            let actual = unpack(tool, reply(call(&state, &held_routes, body.clone()).await));
            let waits = claim.is_none();
            assert_eq!(
                actual["error"]["code"],
                if waits {
                    "access_pending"
                } else {
                    "consent_unavailable"
                },
                "{actual}"
            );
            assert_eq!(actual["error"]["transmission"], "not_sent");
            if waits {
                assert_eq!(actual["error"]["message"], "Waiting for the user to answer this request. Send the same call again to collect the answer.");
                assert!(actual["error"]["elicitation_id"]
                    .as_str()
                    .unwrap()
                    .starts_with("el_"));
            }
            assert_eq!(
                db.query_row("SELECT count(*) FROM federated_card_records", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                i64::from(waits)
            );
        }
        assert_eq!(transport.requests().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federated_flow_skips_local_carrier_and_scope_checks_but_keeps_modes() {
    let state = state(true);
    for top_level_flow in [None, Some("remote-flow".to_string())] {
        let mut scope = stamp();
        scope.attributes.flow_id = top_level_flow;
        let routes = bind_accepted(&state, scope, CallMode::Flow).await;
        for body in served_frames() {
            let actual = reply(call(&state, &routes, body.clone()).await);
            let name = body["name"].as_str().unwrap();
            if tool_provider::mode_refusal(name, &CallMode::Flow, None).is_some() {
                assert_eq!(
                    actual["error"]["code"], "call_mode_unsupported",
                    "{body}: {actual}"
                );
            } else if matches!(name, "connections" | "catalog") {
                assert!(actual.get("result").is_some(), "{body}: {actual}");
            } else if name == "invoke" {
                assert_eq!(
                    actual["error"]["code"], "github_read_required",
                    "{body}: {actual}"
                );
                assert_eq!(actual["error"]["transmission"], "not_sent");
            } else {
                assert_eq!(
                    if name == "github_code_search" {
                        &actual["errorCode"]
                    } else {
                        &actual["error"]["code"]
                    },
                    if name == "web_search" {
                        "web_search_not_granted"
                    } else {
                        "code_search_not_granted"
                    },
                    "{body}: {actual}"
                );
            }
        }
    }
    let routes = bind_accepted(&state, stamp(), CallMode::Codemode).await;
    let body = served_frames().remove(0);
    let actual = reply(call(&state, &routes, body).await);
    let mut expected = serde_json::to_value(
        tool_provider::mode_refusal("invoke", &CallMode::Codemode, None).unwrap(),
    )
    .unwrap();
    expected["transmission"] = json!("not_sent");
    assert_eq!(actual["error"], expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_metadata_returns_identical_bytes_to_local_including_federated_flow() {
    let state = state(true);
    let local = Arc::new(RouteBindings::new());
    assert_eq!(
        bind(
            &state,
            &local,
            bind_body(Principal::Direct, None, CallMode::Classic)
        )
        .await
        .header
        .ty,
        FrameType::Response
    );
    for mode in [CallMode::Classic, CallMode::Flow] {
        let scope =
            stamp().with_attributes(stamp().attributes.with_flow_id(Some("remote-flow".into())));
        let routes = bind_accepted(&state, scope, mode).await;
        for name in ["tool.catalog", "role.describe"] {
            let body = json!({"name":name,"arguments":{}});
            let expected = call(&state, &local, body.clone()).await;
            let actual = call(&state, &routes, body).await;
            assert_eq!(expected.header.ty, FrameType::Response, "{name}");
            assert_eq!(actual.header.ty, expected.header.ty, "{name}");
            assert_eq!(actual.body, expected.body, "{name}");
        }
    }
}
