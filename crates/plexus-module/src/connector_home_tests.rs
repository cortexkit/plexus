use super::*;
use crate::connector_home::{ConnectorHome, RolePeer};
use std::sync::Mutex;
use subc_protocol::ErrorBody;

const NOT_WATCHING_SUMMARY: &str =
    "Not watching GitHub yet: Agents and Projects hasn't given this computer the GitHub watching role.";

struct Double {
    replies: Mutex<std::collections::VecDeque<Result<Value, ErrorBody>>>,
    calls: Mutex<Vec<(String, Value)>>,
}
impl Double {
    fn new(replies: Vec<Result<Value, ErrorBody>>) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies.into()),
            calls: Mutex::new(vec![]),
        })
    }
}
impl RolePeer for Double {
    fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        self.calls.lock().unwrap().push((method.into(), params));
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(error("unavailable")))
            .and_then(|reply| crate::connector_home::role_reply(json!({"result":reply})))
    }
}
fn error(code: &str) -> ErrorBody {
    ErrorBody {
        code: code.into(),
        message: code.into(),
        detail: None,
    }
}
fn held() -> Result<Value, ErrorBody> {
    Ok(role_answer(true, true, false))
}
fn role_answer(known: bool, held_here: bool, stale: bool) -> Value {
    json!({"role":"connector_home", "epoch":7, "known":known, "held_here":held_here,
        "stale":stale, "holder":"device", "holder_name":"Other machine", "source":"cloud"})
}
fn fixture(home: Arc<ConnectorHome>) -> (Scratch, Arc<ModuleState>) {
    let scratch = Scratch::database("connector-home");
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "test".into(),
        isolation: cortexkit_store_types::Isolation::Module,
        backend: cortexkit_store_types::StorageBackend::Sqlite {
            path: scratch.to_string_lossy().into_owned(),
        },
    };
    let mut runtime = runtime_for_test(Arc::new(PlexusStore::open(&descriptor).unwrap()));
    runtime.connector_home = home.clone();
    runtime.watch_github = home.clone();
    runtime.engine = runtime
        .engine
        .with_connector_home_guard(home.governance_guard(Arc::clone(&runtime.store)));
    (
        scratch,
        Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime,
        }),
    )
}
fn call_tool(state: &Arc<ModuleState>, name: &str, op: &str) -> Value {
    let arguments = if name == "github_read" {
        json!({"action":"github.actions.run.superseded","repository":"o/x","args":{"run_id":42}})
    } else if name == "github_react" {
        json!({"repository":"o/x","kind":"issue","target":{"number":42},"reaction":"eyes","request_nonce":"home"})
    } else {
        json!({"op":op})
    };
    call_tool_with(state, name, arguments)
}
fn call_tool_with(state: &Arc<ModuleState>, name: &str, arguments: Value) -> Value {
    let object = json!({"name":name,"arguments":arguments});
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        wire::control_flags(),
        2,
        1,
        8,
        serde_json::to_vec(&object).unwrap(),
    )
    .unwrap();
    let routes = Arc::new(RouteBindings::new());
    routes.insert(2, 1, Principal::Direct).unwrap();
    facade_tool_reply(&frame, object.as_object().unwrap(), state, &routes).unwrap()
}
#[test]
fn unknown_refuses_every_leased_facade_effect_before_dispatch() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    // Calls that name no connection, request or ticket cannot be classified,
    // so they need the lease.
    for (name, op) in [
        ("invoke", "call"),
        ("github_read", ""),
        ("requests", "approve"),
        ("requests", "deny"),
        ("connections", "connect"),
        ("tool.withdraw", ""),
    ] {
        let reply = call_tool(&state, name, op);
        assert_eq!(
            reply["error"]["code"], "connector_home_not_held",
            "{name}/{op}: {reply}"
        );
        assert_eq!(reply["error"]["transmission"], "not_sent");
        assert_eq!(reply["error"]["connectorHome"]["state"], "unknown");
    }
    // Search uses this computer's own provider connections.
    for (name, op) in [("web_search", "search"), ("github_code_search", "")] {
        let reply = call_tool(&state, name, op);
        assert_ne!(
            reply["error"]["code"], "connector_home_not_held",
            "{name}/{op}: {reply}"
        );
    }
    assert_ne!(
        call_tool(&state, "connections", "list")["error"]["code"],
        "connector_home_not_held"
    );
    assert_ne!(
        call_tool(&state, "github", "bindings.read")["error"]["code"],
        "connector_home_not_held"
    );
}
#[test]
fn agent_binding_reads_do_not_require_connector_home() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    assert!(!connector_home::tool_effect(
        "github",
        Some("bindings.read_for_agent")
    ));
    let reply = call_tool(&state, "github", "bindings.read_for_agent");
    assert_eq!(reply["error"]["code"], "invalid_request");
    assert_eq!(reply["error"]["field"], "agent_id");
}

#[test]
fn invoke_is_decided_by_the_connection_it_names() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    state
        .store()
        .create_connection("direct", "conn-github-prs", "github")
        .unwrap();
    state
        .store()
        .create_connection("direct", "conn-exa-rest", "exa_rest")
        .unwrap();
    let invoke = |connection: &str| {
        call_tool_with(
            &state,
            "invoke",
            json!({"op":"call","connection":connection,"action":"search","args":{}}),
        )
    };
    // An operator GitHub connection and a connection nobody can classify both
    // need the lease.
    for connection in ["conn-github-prs", "conn-unknown"] {
        let reply = invoke(connection);
        assert_eq!(
            reply["error"]["code"], "connector_home_not_held",
            "{connection}: {reply}"
        );
        assert_eq!(reply["error"]["transmission"], "not_sent");
    }
    // A search provider's connection passes the connector-home check; the
    // bare fixture call then fails for its own reasons, never for the lease.
    let reply = invoke("conn-exa-rest");
    assert_ne!(reply["error"]["code"], "connector_home_not_held", "{reply}");
    assert!(reply["error"].is_object(), "{reply}");
}

#[test]
fn bot_request_without_home_still_requires_a_delegating_scope() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    // Letting a bot serve on its own Fonso's computer does not authorize an
    // unscoped caller or turn off the lease for a generic invoke.
    let reply = call_tool(&state, "github", "bot_request");
    assert_eq!(
        reply["result"]["refusal_code"], "delegating_scope_required",
        "{reply}"
    );
    assert_eq!(reply["result"]["retry_same_nonce"], json!(true));
    let other = call_tool(&state, "invoke", "call");
    assert_eq!(other["error"]["code"], "connector_home_not_held");
    assert!(other["error"].get("retry_same_nonce").is_none());
}
#[test]
fn held_admits_facade_dispatch_boundary() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![held()])));
    home.refresh().unwrap();
    let (_scratch, state) = fixture(home);
    let reply = call_tool(&state, "invoke", "call");
    assert_ne!(reply["error"]["code"], "connector_home_not_held");
    assert_eq!(reply["error"]["code"], "invalid_request");
}
#[test]
fn not_held_refusal_hides_topology_but_operator_status_keeps_it() {
    let home = ConnectorHome::new(Double::new(vec![Ok(role_answer(true, false, false))]));
    home.refresh().unwrap();
    let reply = home.refusal().unwrap();
    assert_eq!(reply["error"]["connectorHome"], json!({"state":"not_held"}));
    assert!(!reply.to_string().contains("Other machine"));
    assert!(!reply.to_string().contains("cloud"));
    assert_eq!(home.status()["holder_name"], "Other machine");
    assert_eq!(home.status()["epoch"], 7);
    assert_eq!(reply["error"]["connectorHome"]["state"], "not_held");
}

#[test]
fn claim_notifications_follow_confirmed_gain_and_loss_only() {
    let home = ConnectorHome::new(Double::new(vec![
        held(),
        Err(error("unavailable")),
        Ok(role_answer(true, false, false)),
    ]));
    let mut decisions = home.decisions();
    assert!(!*decisions.borrow_and_update());
    home.refresh().unwrap();
    assert!(decisions.has_changed().unwrap());
    assert!(*decisions.borrow_and_update());
    assert!(home.refresh().is_err());
    assert!(!decisions.has_changed().unwrap());
    assert!(*decisions.borrow_and_update());
    home.refresh().unwrap();
    assert!(decisions.has_changed().unwrap());
    assert!(!*decisions.borrow_and_update());
}
#[test]
fn unavailable_after_held_preserves_admission() {
    let home = ConnectorHome::new(Double::new(vec![
        held(),
        Err(error("unavailable")),
        Err(error("key_unavailable")),
    ]));
    home.refresh().unwrap();
    let confirmed = home.status();
    for _ in 0..2 {
        assert!(home.refresh().is_err());
        assert!(home.held());
        assert_eq!(home.status(), confirmed);
    }
}
#[test]
fn unavailable_at_boot_never_admits() {
    let home = ConnectorHome::unavailable();
    assert!(home.refresh().is_err());
    assert_eq!(home.status()["state"], "unknown");
    assert!(home.refusal().is_some());
}
#[test]
fn integrity_failure_revokes_held_admission() {
    let home = ConnectorHome::new(Double::new(vec![
        held(),
        Err(error("claim_integrity_failed")),
    ]));
    home.refresh().unwrap();
    assert!(home.refresh().is_err());
    assert_eq!(home.status()["state"], "integrity_failed");
    assert_eq!(home.status()["code"], "claim_integrity_failed");
    assert!(home.refusal().is_some());
}
#[test]
fn health_reports_unknown_degraded_and_held_state() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![held()])));
    let (_scratch, state) = fixture(home.clone());
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["detail"], "connector_home_not_held");
    assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
    assert_eq!(value["metrics"]["connectorHome"]["state"], "unknown");
    home.refresh().unwrap();
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "ok");
    assert!(value["detail"].is_null());
    assert!(value["summary"].is_null());
    assert_eq!(value["metrics"]["connectorHome"]["state"], "held");
    assert_eq!(value["metrics"]["connectorHome"]["held_elsewhere"], false);
    assert_eq!(value["metrics"]["connectorHome"]["epoch"], 7);
    assert_eq!(value["metrics"]["connectorHome"]["source"], "cloud");
    assert!(value["metrics"]["connectorHome"]["checkedAt"].is_i64());
}

#[test]
fn health_reports_not_watching_for_unknown_stale_and_integrity_failed_reads() {
    for (reply, expected_state) in [
        (Ok(role_answer(false, false, false)), "unknown"),
        (Ok(role_answer(true, false, true)), "unknown"),
        (Err(error("claim_integrity_failed")), "integrity_failed"),
    ] {
        let home = Arc::new(ConnectorHome::new(Double::new(vec![reply.clone()])));
        let (_scratch, state) = fixture(home.clone());
        assert_eq!(home.refresh().is_ok(), reply.is_ok());
        let value = serde_json::to_value(connector_home_health(&state)).unwrap();
        assert_eq!(value["status"], "degraded", "{reply:?}");
        assert_eq!(value["detail"], "connector_home_not_held", "{reply:?}");
        assert_eq!(value["summary"], NOT_WATCHING_SUMMARY, "{reply:?}");
        assert_eq!(value["metrics"]["connectorHome"]["state"], expected_state);
    }
}

#[tokio::test(start_paused = true)]
async fn health_reports_bus_outage_alongside_other_degraded_reasons() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![held()])));
    let (_scratch, state) = fixture(home);
    state.health.note_bus_connect_failed();
    state.health.record_publish_error("nats_publish_failed");
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
    let detail = value["detail"].as_str().unwrap();
    assert!(detail.contains("bus_unreachable:"), "{detail}");
    assert!(detail.contains("connector_home_not_held"), "{detail}");
    assert!(
        detail.contains("event notice publishing is failing"),
        "{detail}"
    );

    state.health.note_bus_connected();
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
    assert_eq!(
        value["detail"],
        "event notice publishing is failing; see lastPublishError; connector_home_not_held"
    );
}

/// Report panic-recovery counts for the runtime's MCP and REST transports in
/// `connector_home_health`. Expect zero for both because neither has panicked.
#[test]
fn health_reports_the_runtime_transports_panic_recoveries() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![held()])));
    home.refresh().unwrap();
    let (_scratch, state) = fixture(home);
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(
        value["metrics"]["transportPanicRecoveries"],
        json!({"mcp": 0, "rest": 0}),
        "the health check must judge the runtime's transports: {value}"
    );
    assert_eq!(value["metrics"]["transportPanicRecoveryAgeMs"], Value::Null);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_still_runs_the_scheduler_pass() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    // Ten test ticks: the scheduler stamps a pass within one.
    const UNHELD_WAIT_MS: u64 = 10 * crate::test_support::TEST_SCHEDULER_TICK.as_millis() as u64;
    let (shutdown, stop) = mpsc::channel(1);
    let task = crate::test_support::spawn_test_scheduler(state.clone(), stop);
    tokio::time::sleep(std::time::Duration::from_millis(UNHELD_WAIT_MS)).await;
    drop(shutdown);
    task.await.unwrap();
    let value = serde_json::to_value(state.health.report()).unwrap();
    assert!(value["metrics"]["schedulerPassAgeMs"].as_u64().unwrap() < UNHELD_WAIT_MS);
}

#[test]
fn unknown_core_guard_refuses_reservations_on_unclassified_connections() {
    let (_scratch, state) = fixture(Arc::new(ConnectorHome::unavailable()));
    let request = plexus_core::AuthorizationRequest::new("direct", "missing", "action", json!({}));
    let denial = state.runtime.engine.authorize(request).unwrap_err();
    assert_eq!(denial.reason_code(), "connector_home_not_held");
    // Approval looks the request up first: a request that does not exist has
    // no connection to act on, so nothing is classified or sent.
    let denial = state
        .runtime
        .engine
        .approve_request("direct", "missing", "direct")
        .unwrap_err();
    assert_eq!(denial.reason_code(), "approval_missing");
}

/// Require an explicit entry for every served tool in `TOOL_EFFECTS`, which
/// decides whether a call requires this instance's lease to serve connectors.
/// An omitted tool would bypass that check and could send vendor requests
/// from an instance that does not hold the lease.
#[test]
fn every_advertised_tool_has_a_connector_home_decision() {
    let manifest = manifest::build("plexus");
    let mut served: Vec<&str> = manifest
        .provides
        .iter()
        .flat_map(|role| match role {
            subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } => {
                tools.iter().map(|tool| tool.name.as_str()).collect()
            }
            _ => Vec::new(),
        })
        .collect();
    served.push(manifest::WITHDRAW_TOOL);
    assert!(served.len() >= 10, "advertised tools: {served:?}");
    for name in served {
        assert!(
            crate::connector_home::TOOL_EFFECTS
                .iter()
                .any(|(tool, _, _)| *tool == name),
            "tool {name} has no connector-home decision in TOOL_EFFECTS"
        );
    }
}

#[test]
fn reader_requires_held_here_and_known() {
    for (known, held_here, expected) in [
        (true, false, "not_held"),
        (false, true, "unknown"),
        (true, true, "held"),
    ] {
        let peer = Double::new(vec![Ok(role_answer(known, held_here, false))]);
        let home = ConnectorHome::new(peer.clone());
        home.refresh().unwrap();
        assert_eq!(home.status()["state"], expected);
        assert_eq!(
            home.held(),
            known && held_here,
            "serving requires held_here and known"
        );
        assert_eq!(
            *peer.calls.lock().unwrap(),
            vec![("role.read".into(), json!({"role":"connector_home"}))]
        );
    }
}

#[test]
fn reader_never_read_and_read_unheld() {
    for (known, stale, expected) in [(false, true, "unknown"), (true, false, "not_held")] {
        let reply = json!({"epoch":0,"held_here":false,"holder":null,"holder_name":null,"known":known,"role":"connector_home","source":if known {json!("cloud")} else {Value::Null},"stale":stale});
        let home = ConnectorHome::new(Double::new(vec![Ok(reply)]));
        home.refresh().unwrap();
        assert!(!home.held());
        assert_eq!(home.status()["state"], expected);
        assert_eq!(
            home.status()["epoch"],
            if known { json!(0) } else { Value::Null }
        );
    }
}

#[test]
fn reader_stale_never_replaces_a_confirmed_answer() {
    let home = ConnectorHome::new(Double::new(vec![
        Ok(role_answer(true, true, true)),
        held(),
        Ok(role_answer(true, true, true)),
        Ok(role_answer(true, false, true)),
        Ok(role_answer(true, false, false)),
    ]));
    home.refresh().unwrap();
    assert!(!home.held(), "a stale held answer cannot start service");
    home.refresh().unwrap();
    let confirmed = home.status();
    for _ in 0..2 {
        home.refresh().unwrap();
        assert!(
            home.held(),
            "any stale answer must preserve confirmed admission"
        );
        assert_eq!(home.status(), confirmed);
    }
    home.refresh().unwrap();
    assert!(!home.held(), "a fresh not-held answer must stop service");
    assert_eq!(home.status()["holder_name"], "Other machine");
}

#[test]
fn reader_integrity_stops_serving_until_verified_read() {
    for prior_hold in [true, false] {
        let mut replies = if prior_hold { vec![held()] } else { vec![] };
        replies.extend([
            Err(crate::connector_home::role_reply(
                json!({"error":{"code":"claim_integrity_failed","message":"bad signature"}}),
            )
            .unwrap_err()),
            Err(error("transport_error")),
            Ok(role_answer(true, true, true)),
            held(),
        ]);
        let home = Arc::new(ConnectorHome::new(Double::new(replies)));
        let (_scratch, state) = fixture(home.clone());
        if prior_hold {
            home.refresh().unwrap();
        }
        assert!(home.refresh().is_err());
        assert!(!home.held(), "integrity failure must revoke admission");
        let health = serde_json::to_value(connector_home_health(&state)).unwrap();
        assert_eq!(
            health["metrics"]["connectorHome"]["state"],
            "integrity_failed"
        );
        assert_eq!(
            health["metrics"]["connectorHome"]["code"],
            "claim_integrity_failed"
        );
        assert!(home.refresh().is_err());
        home.refresh().unwrap();
        assert!(!home.held());
        assert_eq!(home.status()["state"], "integrity_failed");
        home.refresh().unwrap();
        assert!(home.held());
        assert!(home.status()["code"].is_null());
    }
}

#[test]
fn reader_malformed_is_never_a_new_hold() {
    let complete = role_answer(true, true, false);
    let mut malformed = vec![Value::Null, json!([]), json!({"held_here":true})];
    for key in [
        "epoch",
        "known",
        "held_here",
        "stale",
        "holder",
        "holder_name",
        "role",
        "source",
    ] {
        let mut missing = complete.clone();
        missing.as_object_mut().unwrap().remove(key);
        malformed.push(missing);
        let mut wrong_type = complete.clone();
        wrong_type[key] = json!([]);
        malformed.push(wrong_type);
    }
    for bad in malformed {
        let home = ConnectorHome::new(Double::new(vec![Ok(bad.clone()), held(), Ok(bad.clone())]));
        assert!(home.refresh().is_err(), "malformed reply admitted: {bad}");
        assert!(
            !home.held(),
            "malformed reply must never start serving: {bad}"
        );
        home.refresh().unwrap();
        let confirmed = home.status();
        assert!(home.refresh().is_err());
        assert!(
            home.held(),
            "malformed replies are unreachable, not revocations"
        );
        assert_eq!(home.status(), confirmed);
    }
}

#[test]
fn reader_ignores_unknown_reply_fields_and_status_prints_reply() {
    let mut reply = role_answer(true, true, false);
    reply["future_field"] = json!({"ignored":true});
    let home = ConnectorHome::new(Double::new(vec![Ok(reply.clone())]));
    let status = home.live_status();
    assert_eq!(status["result"]["role"], reply);
    assert!(home.held());
}

/// One Entorhinal vector: the case name, the request it answers, and the reply
/// as plexus's peer would hand it over (a module error arrives as `Err`).
fn entorhinal_vector_cases(value: &Value) -> Vec<(String, Value, Result<Value, ErrorBody>)> {
    value
        .as_array()
        .expect("Entorhinal vectors are a list of records")
        .iter()
        .map(|record| {
            let name = record["case"]
                .as_str()
                .expect("vector case name")
                .to_owned();
            let request: Value = serde_json::from_str(
                record["request_bytes"]
                    .as_str()
                    .expect("vector request bytes"),
            )
            .expect("vector request is JSON");
            let reply: Value =
                serde_json::from_str(record["reply_bytes"].as_str().expect("vector reply bytes"))
                    .expect("vector reply is JSON");
            let reply = match record["outcome"].as_str() {
                Some("response") => crate::connector_home::role_reply(reply),
                Some("error") => Err(serde_json::from_value(reply).expect("vector error body")),
                other => panic!("unknown vector outcome {other:?} in {name}"),
            };
            (name, request, reply)
        })
        .collect()
}

fn entorhinal_role_vectors(file: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/entorhinal-roles/role-claims-v1")
        .join(file);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn peer_held_answer() -> Value {
    let vectors = entorhinal_role_vectors("read-hub-peer-held.json");
    let [record] = vectors.as_array().unwrap().as_slice() else {
        panic!("expected one Entorhinal peer-held role read");
    };
    assert_eq!(record["op"], "role.read");
    assert_eq!(record["request"], json!({"role": connector_home::ROLE}));
    connector_home::role_reply(record["reply"].clone()).unwrap()
}

fn github_watch_answer(mut answer: Value) -> Value {
    answer["role"] = json!(connector_home::GITHUB_WATCH_ROLE);
    answer
}

#[test]
fn watch_github_health_standby_is_ok_even_when_connector_home_is_held_here() {
    let (_scratch, mut state) = fixture(Arc::new(ConnectorHome::test_admitted()));
    let mut role = github_watch_answer(peer_held_answer());
    role["holder_name"] = json!("Studio Watcher");
    let watcher = Arc::new(ConnectorHome::github_watch_for_test(
        Double::new(vec![Ok(role)]),
        None,
    ));
    watcher.refresh().unwrap();
    Arc::get_mut(&mut state).unwrap().runtime.watch_github = watcher;
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "ok");
    assert!(value["detail"].is_null());
    assert_eq!(
        value["summary"],
        "Standing by: Studio Watcher watches GitHub."
    );
    assert_eq!(value["metrics"]["connectorHome"]["state"], "held");
    assert_eq!(value["metrics"]["watchGithub"]["candidate"], true);
    assert_eq!(value["metrics"]["watchGithub"]["held_elsewhere"], true);
}

#[test]
fn watch_github_health_non_candidate_is_ok() {
    let (_scratch, mut state) = fixture(Arc::new(ConnectorHome::unavailable()));
    let watcher = Arc::new(ConnectorHome::github_watch_for_test(
        Double::new(vec![Ok(github_watch_answer(peer_held_answer()))]),
        Some("github_keys_unavailable"),
    ));
    Arc::get_mut(&mut state).unwrap().runtime.watch_github = watcher.clone();
    for peer_held in [false, true] {
        if peer_held {
            watcher.refresh().unwrap();
        }
        let value = serde_json::to_value(connector_home_health(&state)).unwrap();
        assert_eq!(value["status"], "ok");
        assert!(value["summary"].is_null());
        assert!(value["detail"].is_null());
        assert_eq!(value["metrics"]["connectorHome"]["state"], "unknown");
        assert_eq!(value["metrics"]["watchGithub"]["held_elsewhere"], peer_held);
        assert_eq!(value["metrics"]["watchGithub"]["candidate"], false);
        assert_eq!(
            value["metrics"]["watchGithub"]["candidateReason"],
            "github_keys_unavailable"
        );
    }
}

#[test]
fn watch_github_health_candidate_without_holder_is_degraded() {
    let (_scratch, mut state) = fixture(Arc::new(ConnectorHome::test_admitted()));
    let mut role = github_watch_answer(role_answer(true, false, false));
    role["holder"] = Value::Null;
    role["holder_name"] = Value::Null;
    role["held_elsewhere"] = json!(false);
    let watcher = Arc::new(ConnectorHome::github_watch_for_test(
        Double::new(vec![Ok(role)]),
        None,
    ));
    watcher.refresh().unwrap();
    Arc::get_mut(&mut state).unwrap().runtime.watch_github = watcher;
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["detail"], "connector_home_not_held");
    assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
    assert_eq!(value["metrics"]["connectorHome"]["state"], "held");
    assert_eq!(value["metrics"]["watchGithub"]["candidate"], true);
    assert_eq!(value["metrics"]["watchGithub"]["held_elsewhere"], false);
}

#[test]
fn health_reports_standby_with_anonymous_and_named_peer_holder() {
    let anonymous = peer_held_answer();
    let mut named = anonymous.clone();
    named["holder_name"] = json!("Studio Mac");
    let home = Arc::new(ConnectorHome::new(Double::new(vec![
        Ok(anonymous),
        Ok(named),
    ])));
    let (_scratch, state) = fixture(home.clone());
    for summary in [
        "Standing by: another computer watches GitHub.",
        "Standing by: Studio Mac watches GitHub.",
    ] {
        home.refresh().unwrap();
        assert!(!home.held(), "standby must not admit connector effects");
        let value = serde_json::to_value(connector_home_health(&state)).unwrap();
        assert_eq!(value["status"], "ok");
        assert!(value["detail"].is_null());
        assert_eq!(value["summary"], summary);
        assert_eq!(value["metrics"]["connectorHome"]["held_elsewhere"], true);
    }
}

#[test]
fn health_reports_not_watching_for_stale_peer_hold_even_after_standby() {
    let fresh = peer_held_answer();
    let mut stale = fresh.clone();
    stale["stale"] = json!(true);
    let home = Arc::new(ConnectorHome::new(Double::new(vec![
        Ok(stale.clone()),
        Ok(fresh),
        Ok(stale),
    ])));
    let (_scratch, state) = fixture(home.clone());
    for expected_state in ["unknown", "not_held"] {
        if expected_state == "not_held" {
            home.refresh().unwrap();
            let value = serde_json::to_value(connector_home_health(&state)).unwrap();
            assert_eq!(value["status"], "ok");
        }
        home.refresh().unwrap();
        let value = serde_json::to_value(connector_home_health(&state)).unwrap();
        assert_eq!(value["status"], "degraded");
        assert_eq!(value["detail"], "connector_home_not_held");
        assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
        assert_eq!(value["metrics"]["connectorHome"]["state"], expected_state);
        assert_eq!(value["metrics"]["connectorHome"]["held_elsewhere"], false);
    }
}

#[test]
fn health_reports_not_watching_for_a_legacy_reader_without_held_elsewhere() {
    let mut legacy = peer_held_answer();
    legacy.as_object_mut().unwrap().remove("held_elsewhere");
    let home = Arc::new(ConnectorHome::new(Double::new(vec![Ok(legacy)])));
    let (_scratch, state) = fixture(home.clone());
    home.refresh().unwrap();
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["detail"], "connector_home_not_held");
    assert_eq!(value["summary"], NOT_WATCHING_SUMMARY);
    assert_eq!(value["metrics"]["connectorHome"]["state"], "not_held");
    assert_eq!(value["metrics"]["connectorHome"]["held_elsewhere"], false);
}

#[tokio::test(start_paused = true)]
async fn health_reports_bus_outage_while_standing_by() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![
        Ok(peer_held_answer()),
    ])));
    let (_scratch, state) = fixture(home.clone());
    home.refresh().unwrap();
    state.health.note_bus_connect_failed();
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    assert_eq!(value["status"], "degraded");
    let detail = value["detail"].as_str().unwrap();
    assert!(detail.starts_with("bus_unreachable:"), "{detail}");
    assert!(!detail.contains("connector_home_not_held"), "{detail}");
    assert_eq!(
        value["summary"],
        "Standing by: another computer watches GitHub."
    );
}

#[test]
fn reader_refuses_non_boolean_held_elsewhere() {
    for wrong_type in [Value::Null, json!("true"), json!(1), json!([]), json!({})] {
        let mut reply = peer_held_answer();
        reply["held_elsewhere"] = wrong_type;
        let home = ConnectorHome::new(Double::new(vec![Ok(reply)]));
        assert_eq!(home.refresh().unwrap_err().code, "peer_protocol_error");
        assert!(!home.held());
        assert_eq!(home.status()["state"], "unknown");
    }
}

#[test]
fn entorhinal_role_vectors_through_real_reader() {
    let value = entorhinal_role_vectors("records.json");
    let mut seen = std::collections::BTreeSet::new();
    for (name, request, reply) in entorhinal_vector_cases(&value) {
        match name.as_str() {
            "never_read" => {
                assert_eq!(request["method"], "role.read");
                let mut answer = reply.unwrap();
                assert_eq!(answer["role"], request["params"]["role"]);
                answer["role"] = json!(connector_home::ROLE);
                let home = ConnectorHome::new(Double::new(vec![Ok(answer)]));
                home.refresh().unwrap();
                assert_eq!(home.status()["state"], "unknown");
                assert!(!home.held());
            }
            "take_reserved_plexus" => {
                assert_eq!(request["method"], "role.take");
                assert_eq!(reply.unwrap_err().code, "caller_forbidden");
            }
            _ => panic!("Entorhinal case Plexus has no expectation for: {name}"),
        }
        assert!(
            seen.insert(name.clone()),
            "duplicate Entorhinal case: {name}"
        );
    }
    for name in ["never_read", "take_reserved_plexus"] {
        assert!(seen.contains(name), "missing Entorhinal case: {name}");
    }
}

#[test]
fn entorhinal_hub_reads_through_real_reader() {
    let vectors = entorhinal_role_vectors("read-hub.json");
    let records = vectors.as_array().unwrap();
    assert_eq!(records.len(), 2);
    for record in records {
        assert_eq!(record["op"], "role.read");
        let mut not_held = connector_home::role_reply(record["reply"].clone()).unwrap();
        assert_eq!(not_held["role"], record["request"]["role"]);
        let mut wrong_role = not_held.clone();
        wrong_role["held_here"] = json!(true);
        let home = ConnectorHome::new(Double::new(vec![Ok(wrong_role)]));
        assert_eq!(home.refresh().unwrap_err().code, "peer_protocol_error");
        assert!(
            !home.held(),
            "a hold for another role must not admit effects"
        );

        // The samples are for dreamer roles. Retarget to connector_home, then
        // vary only held_here and stale to exercise the admission transitions.
        not_held["role"] = json!(connector_home::ROLE);
        let mut held = not_held.clone();
        held["held_here"] = json!(true);
        let mut stale_held = held.clone();
        stale_held["stale"] = json!(true);
        let mut stale_not_held = not_held.clone();
        stale_not_held["stale"] = json!(true);

        let steps = [
            (stale_held.clone(), "unknown", false, true),
            (not_held.clone(), "not_held", false, false),
            (stale_held.clone(), "not_held", false, true),
            (held, "held", true, false),
            (stale_held, "held", true, true),
            (stale_not_held, "held", true, true),
            (not_held, "not_held", false, false),
        ];
        let peer = Double::new(steps.iter().map(|(reply, ..)| Ok(reply.clone())).collect());
        let home = Arc::new(ConnectorHome::new(peer));
        let (_scratch, state) = fixture(home.clone());
        for (reply, expected_state, may_serve, preserve_snapshot) in steps {
            let before = home.health_status();
            assert_eq!(home.refresh().unwrap(), reply);
            assert_eq!(home.held(), may_serve, "{reply}");
            let health = serde_json::to_value(connector_home_health(&state)).unwrap();
            let claim = &health["metrics"]["connectorHome"];
            assert_eq!(claim["state"], expected_state, "{reply}");
            if preserve_snapshot {
                assert_eq!(claim, &before, "stale read changed the snapshot: {reply}");
            } else {
                assert_eq!(claim["source"], "hub", "{reply}");
                assert_eq!(claim["epoch"], reply["epoch"], "{reply}");
            }
        }
    }
}

/// On a computer with no hub yet, Entorhinal answers `role.read` from the lease
/// it granted locally (`source: "local"`). Plexus serves on the read only while
/// it reports this computer holding the role, and never reads `role.fence`.
#[test]
fn entorhinal_local_lease_reads_through_real_reader() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/entorhinal-roles/role-local-read-1204/local-read-fence.json");
    let records: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let reply = |case: &str| -> Value {
        let record = records
            .iter()
            .find(|record| record["case"] == case)
            .unwrap_or_else(|| panic!("missing Entorhinal case {case}"));
        assert_eq!(record["outcome"], "response", "{case}");
        let bytes = record["reply_bytes"].as_str().unwrap();
        connector_home::role_reply(serde_json::from_str(bytes).unwrap()).unwrap()
    };
    for (case, expected_state, may_serve) in [
        ("held_read", "held", true),
        ("released_read", "not_held", false),
    ] {
        let answer = reply(case);
        let home = Arc::new(ConnectorHome::new(Double::new(vec![Ok(answer.clone())])));
        let (_scratch, state) = fixture(home.clone());
        assert_eq!(home.refresh().unwrap(), answer);
        assert_eq!(home.held(), may_serve, "{case}");
        let health = serde_json::to_value(connector_home_health(&state)).unwrap();
        let claim = &health["metrics"]["connectorHome"];
        assert_eq!(claim["state"], expected_state, "{case}");
        assert_eq!(claim["source"], "local", "{case}");
        assert_eq!(claim["epoch"], 1, "{case}");
        if case == "released_read" {
            // The read still names this computer even after the lease ends.
            assert!(answer["holder"].is_string());
            assert_eq!(health["status"], "degraded");
            assert_eq!(health["detail"], "connector_home_not_held");
            assert_eq!(health["summary"], NOT_WATCHING_SUMMARY);
        }
    }
    // A never-granted role answers for the role the request named, so the
    // sample carries a placeholder role. Plexus refuses a reply for any role but
    // connector_home, and serves nothing on it once retargeted either.
    let never = reply("never_granted_read");
    let home = ConnectorHome::new(Double::new(vec![Ok(never.clone())]));
    assert_eq!(home.refresh().unwrap_err().code, "peer_protocol_error");
    let mut retargeted = never;
    retargeted["role"] = json!(connector_home::ROLE);
    let home = ConnectorHome::new(Double::new(vec![Ok(retargeted)]));
    home.refresh().unwrap();
    assert!(!home.held());
    assert_eq!(home.status()["state"], "not_held");
    assert_eq!(home.status()["epoch"], 0);
}

#[test]
fn entorhinal_handback_request_does_not_admit_effects() {
    let vectors = entorhinal_role_vectors("handback-requested.json");
    let records = vectors.as_array().unwrap();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["op"], "role.take");
    let handback = connector_home::role_reply(record["reply"].clone()).unwrap();
    assert_eq!(handback["handback_requested"], true);
    assert_eq!(handback["held_here"], false);

    // Plexus never takes the role; the operator does that with `ck roles take`.
    // Deliver the take reply in place of a read to check that it cannot grant admission.
    let peer = Double::new(vec![
        Ok(role_answer(true, false, false)),
        Ok(handback),
        held(),
    ]);
    let home = Arc::new(ConnectorHome::new(peer.clone()));
    let (_scratch, state) = fixture(home.clone());
    let decisions = home.decisions();
    home.refresh().unwrap();
    let before = home.status();
    assert_eq!(before["state"], "not_held");
    assert_eq!(home.refresh().unwrap_err().code, "peer_protocol_error");
    assert_eq!(home.status(), before);
    assert!(!home.held());
    assert!(!decisions.has_changed().unwrap());
    let reply = call_tool(&state, "invoke", "call");
    assert_eq!(reply["error"]["code"], "connector_home_not_held");
    assert_eq!(reply["error"]["transmission"], "not_sent");

    home.refresh().unwrap();
    assert!(decisions.has_changed().unwrap());
    assert!(*decisions.borrow());
    assert_eq!(
        *peer.calls.lock().unwrap(),
        vec![("role.read".into(), json!({"role":connector_home::ROLE})); 3]
    );
}

#[test]
fn a_computer_without_github_credentials_reports_why_it_does_not_ask_for_the_role() {
    // Nothing has been checked yet, and no Entorhinal answers.
    let home = Arc::new(ConnectorHome::production(std::path::Path::new(
        "/absent-connection",
    )));
    let (_scratch, mut state) = fixture(home.clone());
    let watcher = Arc::new(ConnectorHome::github_watch_for_test(
        Double::new(vec![]),
        Some("github_keys_unavailable"),
    ));
    Arc::get_mut(&mut state).unwrap().runtime.watch_github = watcher;
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    let claim = &value["metrics"]["connectorHome"];
    assert_eq!(claim["candidate"], false);
    assert_eq!(claim["candidateReason"], "github_credentials_unreadable");
    // Overall health follows GitHub watching alone.
    assert_eq!(value["status"], "ok");
    assert!(value["summary"].is_null());

    let status = home.live_status();
    assert_eq!(status["connectorHome"]["candidate"], false);
    assert_eq!(
        status["connectorHome"]["candidateReason"],
        "github_credentials_unreadable"
    );
    // Fonsos see only the state, not why this computer can't serve.
    assert!(!home.refusal().unwrap().to_string().contains("candidate"));
}

#[test]
fn a_candidate_for_connector_home_has_no_reason() {
    let home = Arc::new(ConnectorHome::new(Double::new(vec![held(), held()])));
    home.refresh().unwrap();
    let (_scratch, state) = fixture(home.clone());
    let value = serde_json::to_value(connector_home_health(&state)).unwrap();
    let status = home.live_status();
    for claim in [
        &value["metrics"]["connectorHome"],
        &status["result"]["connectorHome"],
    ] {
        assert_eq!(claim["candidate"], true);
        assert!(claim["candidateReason"].is_null());
    }
}
