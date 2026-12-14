//! Quick-session search samples: `web_search` and `code_search` from a head
//! daemon scope with no agent, carried by the runners.
//!
//! The session scope is owned by `reserved:prefrontal`, kind `head`, no
//! `agent_id`, no delegates, no `on_behalf_of_agent`, with `project_id`,
//! `root_key` and `workdir` set. The runner (Model Runner `reserved:broca` or
//! Third-Party Harnesses `reserved:thalamus-harness`) carries the tool calls.
//! Service Connections already authorizes search on the carrying module's
//! built-in search grant; the scope is attribution only.
//!
//! Cases (see fixtures/session-search-v1/README.md):
//! 1. `web_search` carried by `reserved:broca`: allowed; the spend check
//!    request and the usage report carry `project_id` and no `agent_id`.
//! 2. Same from `reserved:thalamus-harness`.
//! 3. `code_search` from the session scope (carried by `reserved:broca`):
//!    allowed.
//! 4. Control: same scope stamp carried by a module without a search grant
//!    (`reserved:aft`): refused with the existing refusal.
//! 5. The audit row for case 1 shows `scope_kind` head, no agent, and the
//!    carrier as acting principal. The audit journal stores no project for
//!    search calls; `project_id` is recorded only on the pinned
//!    `budget.verdict` request and the `spend.event.ingest` usage report.
//!
//! Web-search cases run through the real tool handler under a live `subc`
//! daemon with the existing stand-ins: a local `StubRestServer` for Exa, the
//! `striatum` routing peer and the `astrocyte` Spending Tracker peer from the
//! `web-search-spend-limit-v1` harness. The code-search case runs through the
//! real handler with the existing `grep_app` SSE stand-in and a mock
//! transport.
//!
//! Regeneration:
//!
//! ```sh
//! PLEXUS_REGENERATE_SESSION_SEARCH=/tmp/session-search-captures \
//!   cargo test --locked -p plexus-module --test conformance session_search::
//! ```
//!
//! Review the differences before replacing the pinned files and updating
//! `SHA256SUMS`.

use super::*;
use plexus_core::storage::CatalogActionInput;
use plexus_core::web_search::routing::fake::FakeRouter;
use plexus_core::{MockResponse, MockTransport};
use std::collections::HashMap;
use std::sync::Mutex;
use subc_protocol::manifest::{
    CapabilityDeclarations, ManagementOperation, ManagementOperationKind,
};

const FIXTURES: &str = "tests/fixtures/session-search-v1";
const EXA_CREDENTIAL: &str = "test:session-search";
const SCOPE_REF: &str = "session-search";
const PROJECT_ID: &str = "session-search-project";
/// The daemon refuses a scope whose workdir isn't absolute on the platform it
/// runs on. The folder is never created; it only has to be an absolute path.
fn workdir() -> String {
    if cfg!(windows) {
        r"C:\session-search-workdir".into()
    } else {
        "/tmp/session-search-workdir".into()
    }
}
const ROOT_KEY: &str = "example/session-repo";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(name)
}

fn write_capture(name: &str, body: &[u8]) -> bool {
    let Some(dir) = std::env::var_os("PLEXUS_REGENERATE_SESSION_SEARCH") else {
        return false;
    };
    let mut bytes = body.to_vec();
    bytes.push(b'\n');
    fs::write(Path::new(&dir).join(name), bytes).unwrap();
    true
}

fn pinned(name: &str) -> Vec<u8> {
    fs::read(fixture(name)).unwrap()
}

/// Normalize the event-clock `fetched_at` stamps in a recorded tool reply
/// so the pinned sample is deterministic across runs. The vendor stub
/// returns no timestamp; the Exa adapter stamps the event time, which the
/// service clock deliberately does not replace.
fn normalize_reply_body(frame_body: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(frame_body).unwrap();
    for pointer in ["/result/results", "/structuredContent/results"] {
        if let Some(results) = value.pointer_mut(pointer) {
            if let Some(items) = results.as_array_mut() {
                for item in items.iter_mut() {
                    if item.get("fetched_at").is_some() {
                        item["fetched_at"] = json!("2000-01-01T00:00:00Z");
                    }
                }
            }
        }
    }
    serde_json::to_vec(&value).unwrap()
}

fn assert_pinned_bytes(frame_body: &[u8], name: &str) {
    let normalized = normalize_reply_body(frame_body);
    let mut with_newline = normalized.clone();
    with_newline.push(b'\n');
    if std::env::var_os("PLEXUS_REGENERATE_SESSION_SEARCH").is_some() {
        let dir = std::env::var_os("PLEXUS_REGENERATE_SESSION_SEARCH").unwrap();
        fs::write(Path::new(&dir).join(name), with_newline).unwrap();
        return;
    }
    let expected = pinned(name);
    assert_eq!(
        normalized,
        expected.strip_suffix(b"\n").unwrap(),
        "pinned reply {name} differs"
    );
}

/// Normalize the dynamic fields of a captured outbound request frame so the
/// pinned sample is deterministic across runs: random attempt/producer ids
/// and the wall-clock timestamp are replaced with fixed placeholders.
fn normalize_request_body(body: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(body).unwrap();
    if let Some(params) = value.get_mut("params") {
        for field in ["request_id", "producer_ref", "budget_request_id"] {
            if params.get(field).is_some() {
                params[field] = json!("fixed-session-search-id");
            }
        }
        if params.get("occurred_at_ms").is_some() {
            params["occurred_at_ms"] = json!(1_750_000_000_000i64);
        }
    }
    serde_json::to_vec(&value).unwrap()
}

fn assert_pinned_normalized_request(frame_body: &[u8], name: &str) {
    let normalized = normalize_request_body(frame_body);
    let mut with_newline = normalized.clone();
    with_newline.push(b'\n');
    if let Some(dir) = std::env::var_os("PLEXUS_REGENERATE_SESSION_SEARCH") {
        fs::write(Path::new(&dir).join(name), with_newline).unwrap();
        return;
    }
    let expected = pinned(name);
    assert_eq!(
        normalized,
        expected.strip_suffix(b"\n").unwrap(),
        "pinned request {name} differs"
    );
}

async fn session_peer_registration(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    id: &str,
    capabilities: &[&str],
    methods: &[&str],
) -> (TcpStream, String) {
    register_management_fixture(connection, &daemon.directory, id, |module| {
        module.role_declarations.clear();
        module.capabilities = Some(CapabilityDeclarations {
            provides: capabilities.iter().map(|s| (*s).into()).collect(),
            requires: vec![],
            must_never_reach: vec![],
        });
        for role in &mut module.provides {
            if let ProviderRole::ManagementSurface { operations, .. } = role {
                *operations = methods
                    .iter()
                    .map(|name| ManagementOperation {
                        name: (*name).into(),
                        kind: ManagementOperationKind::Mutate,
                        description: None,
                    })
                    .collect();
            }
        }
    })
    .await
}

struct SessionPeer {
    task: JoinHandle<()>,
    calls: Arc<Mutex<Vec<SessionRecordedCall>>>,
}

struct SessionRecordedCall {
    envelope: Value,
    wire: Vec<u8>,
}

impl SessionPeer {
    fn spawn(mut stream: TcpStream, answer: Value, caller: Principal) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let records = calls.clone();
        let answer = Arc::new(Mutex::new(Some(answer)));
        let scripted = answer.clone();
        let caller = serde_json::to_value(caller).unwrap();
        let task = tokio::spawn(async move {
            let mut ingested = HashMap::new();
            while let Some(frame) = read_frame(&mut stream).await.unwrap() {
                if frame.header.ty != FrameType::Request {
                    continue;
                }
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                let body = if frame.header.channel == 0 {
                    assert_eq!(request["op"], "route.bind");
                    assert_eq!(request["principal"], caller);
                    json!({"op":"route.bind"})
                } else {
                    records.lock().unwrap().push(SessionRecordedCall {
                        envelope: request.clone(),
                        wire: frame.body.to_vec(),
                    });
                    match request["method"].as_str().unwrap() {
                        "role.describe" => json!({"result":FakeRouter::serving_search_describe()}),
                        "route.select" => {
                            let mut result = json!({"decision_id":"session-search-decision","engine":{"provider":"exa","model":"search"}});
                            if let Some(price) = scripted.lock().unwrap().clone() {
                                result["price"] = price;
                            }
                            json!({"result":result})
                        }
                        "route.report" => json!({"result":{}}),
                        "budget.verdict" => {
                            if let Some(reply) = scripted.lock().unwrap().clone() {
                                json!({"result":reply})
                            } else {
                                continue;
                            }
                        }
                        "budget.release" => json!({"result":{"released":true}}),
                        "spend.event.ingest" => {
                            let report = &request["params"];
                            let id = report["producer_ref"].as_str().unwrap().to_owned();
                            let disposition = match ingested.insert(id, report.clone()) {
                                Some(prior) => {
                                    assert_eq!(&prior, report);
                                    "exact_redelivery"
                                }
                                None => "recorded",
                            };
                            json!({"result":{"disposition":disposition,"event_id":"fixture-event",
                                "transitions_written":0,"quarantine_evidence_written":0,"waiting_for_target":false}})
                        }
                        method => panic!("unexpected stand-in operation: {method}"),
                    }
                };
                let response = Frame::build(
                    FrameType::Response,
                    frame.header.flags,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response).await.unwrap();
            }
        });
        Self { task, calls }
    }

    fn calls(&self, method: &str) -> Vec<Value> {
        assert!(!self.task.is_finished(), "the stand-in disconnected");
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.envelope["method"] == method)
            .map(|call| call.envelope.clone())
            .collect()
    }

    fn last_wire(&self, method: &str) -> Vec<u8> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|call| call.envelope["method"] == method)
            .expect("stand-in saw the method")
            .wire
            .clone()
    }

    async fn wait_usage(&self, count: usize) {
        timeout(Duration::from_secs(8), async {
            while self.calls("spend.event.ingest").len() < count {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("usage should drain to the running owner");
    }
}

impl Drop for SessionPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const SESSION_PRICE: &str = r#"{"basis":"metered","rates":{"request.per_request":{"rate":0.01}}}"#;

async fn session_routing_peer(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    caller: Principal,
) -> SessionPeer {
    let (stream, _) = session_peer_registration(
        connection,
        daemon,
        "striatum",
        &["routing/v1", "call-modes/v1", "scope-on-behalf-of/v1"],
        &["role.describe", "route.select", "route.report"],
    )
    .await;
    SessionPeer::spawn(stream, serde_json::from_str(SESSION_PRICE).unwrap(), caller)
}

async fn session_budget_peer(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    caller: Principal,
    verdict: Value,
) -> SessionPeer {
    let (stream, _) = session_peer_registration(
        connection,
        daemon,
        "astrocyte",
        &["budget/v1"],
        &["budget.verdict", "budget.release", "spend.event.ingest"],
    )
    .await;
    SessionPeer::spawn(stream, verdict, caller)
}

async fn session_search_route(
    connection: &subc_transport::ConnectionInfo,
    nonce: &str,
    carrier: (&str, &str),
) -> (TcpStream, (u16, u32)) {
    let mut stream = connect_client(connection).await;
    let opened = federated_control(&mut stream, 1, json!({
        "op":"route.open","target":{"kind":"tool_provider","module_id":MODULE_ID},
        "identity":{"harness":"session-search","session":"test"},
        "consumer_identity":{"module_id":carrier.0,"launch_nonce":carrier.1},
        "consumer_capabilities":[],
        "scope":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":SCOPE_REF,"scope_epoch":1}
    }))
    .await;
    let ClientControlResponse::RouteOpen {
        route_channel,
        route_epoch,
        ..
    } = serde_json::from_value(opened).unwrap()
    else {
        panic!("scoped route.open for {}", carrier.0)
    };
    let _ = nonce;
    (stream, (route_channel, route_epoch))
}

async fn session_search(route: &mut (TcpStream, (u16, u32)), query: &str) -> Frame {
    send_tool_request(
        &mut route.0,
        route.1,
        3,
        manifest::WEB_SEARCH_TOOL,
        json!({"query":query,"max_results":5}),
    )
    .await
}

async fn session_wait_for_peer(client: &mut TcpStream, id: &str) {
    timeout(Duration::from_secs(5), async {
        loop {
            let reply = federated_control(client, 50, json!({"op":"catalog.list"})).await;
            let present = reply["modules"].as_array().unwrap().iter().any(|entry| {
                entry["module_id"] == id
                    && entry["nonce_verified"] == true
                    && entry.get("state").is_none_or(|state| state == "running")
            });
            if present {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("waiting for {id}"));
}

async fn session_connect_search_action(client: &mut TcpStream, app: &str) -> String {
    wait_for_module_catalog(client).await;
    let tools = open_live_route(client).await;
    wait_for_connector_home_held(client, tools).await;
    let admin = open_management_route(client).await;
    let issued = federated_body(send_management_request(client, admin, 40, "plexus.admin.issue_ticket",
        json!({"app_key":app,"credential_id":EXA_CREDENTIAL,"risk_ceiling":"read","action_selectors":["search"]})).await);
    assert!(issued.get("result").is_some(), "{issued}");
    let connected = federated_body(
        send_tool_request(
            client,
            tools,
            41,
            manifest::CONNECTIONS_TOOL,
            json!({"op":"connect","ticket_id":issued["result"]["ticket_id"]}),
        )
        .await,
    );
    assert!(connected.get("result").is_some(), "{connected}");
    issued["result"]["connection_id"].as_str().unwrap().into()
}

/// The deterministic projection of the case-1 audit row: only the columns
/// that are stable across runs. Timestamps, request ids and credential
/// fingerprints are intentionally excluded.
fn project_audit_row(row: &Value) -> Value {
    json!({
        "gate": row["gate"],
        "reason_code": row["reason_code"],
        "outcome": row["outcome"],
        "agent_id": row["agent_id"],
        "actor": row["actor"],
        "acting_principal": row["acting_principal"],
        "scope_owner": row["scope_owner"],
        "scope_ref": row["scope_ref"],
        "scope_epoch": row["scope_epoch"],
        "scope_kind": row["scope_kind"],
        "scope_delegates": row["scope_delegates"],
        "scope_owner_authorized": row["scope_owner_authorized"],
        "query_text": row["query_text"],
        "result_count": row["result_count"],
    })
}

fn find_store_files(dir: &Path) -> Vec<PathBuf> {
    let mut pending = vec![dir.to_path_buf()];
    let mut found = Vec::new();
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext == "db" || ext == "sqlite" || ext == "sqlite3")
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

fn read_session_audit_rows(home: &Path) -> Vec<Value> {
    let mut rows = Vec::new();
    for path in find_store_files(home) {
        let Ok(db) = rusqlite::Connection::open(&path) else {
            continue;
        };
        let table: bool = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='audit_journal'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)
            .unwrap_or(false);
        if !table {
            continue;
        }
        let mut statement = db
            .prepare(
                "SELECT gate, reason_code, outcome, agent_id, actor, acting_principal,
                        scope_owner, scope_ref, scope_epoch, scope_kind,
                        scope_delegates, scope_owner_authorized, query_text, result_count
                 FROM audit_journal WHERE gate = 'web_search' ORDER BY journal_id",
            )
            .unwrap();
        let mapped = statement
            .query_map([], |row| {
                Ok(json!({
                    "gate": row.get::<_, Option<String>>(0)?,
                    "reason_code": row.get::<_, String>(1)?,
                    "outcome": row.get::<_, Option<String>>(2)?,
                    "agent_id": row.get::<_, Option<String>>(3)?,
                    "actor": row.get::<_, String>(4)?,
                    "acting_principal": row.get::<_, String>(5)?,
                    "scope_owner": row.get::<_, Option<String>>(6)?,
                    "scope_ref": row.get::<_, Option<String>>(7)?,
                    "scope_epoch": row.get::<_, Option<i64>>(8)?,
                    "scope_kind": row.get::<_, Option<String>>(9)?,
                    "scope_delegates": row.get::<_, Option<bool>>(10)?,
                    "scope_owner_authorized": row.get::<_, Option<bool>>(11)?,
                    "query_text": row.get::<_, Option<String>>(12)?,
                    "result_count": row.get::<_, Option<i64>>(13)?,
                }))
            })
            .unwrap();
        for row in mapped {
            rows.push(row.unwrap());
        }
    }
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_daemon_session_search_scope_attribution() {
    let vendor = StubRestServer::start(
        vec![StubRestRoute::new(
            "POST",
            "/search",
            200,
            json!({"results":[{"url":"https://example.com/session","title":"Session fixture result"}]}),
        )],
        None,
    )
    .unwrap();
    let catalog = Scratch::directory("session-search-catalog");
    let exa = fs::read_to_string(shipped_catalog_dir().join("exa_rest.jsonc")).unwrap();
    fs::write(
        catalog.join("exa_rest.jsonc"),
        exa.replace("https://api.exa.ai", vendor.endpoint()),
    )
    .unwrap();
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &[
            "prefrontal",
            "broca",
            "thalamus-harness",
            "aft",
            "striatum",
            "astrocyte",
        ],
    )
    .await;
    let (mut owner, owner_nonce) =
        session_peer_registration(&connection, &daemon, "prefrontal", &[], &[]).await;
    let (_broca_peer, broca_nonce) =
        session_peer_registration(&connection, &daemon, "broca", &[], &[]).await;
    let (_thalamus_peer, thalamus_nonce) =
        session_peer_registration(&connection, &daemon, "thalamus-harness", &[], &[]).await;
    let (_aft_peer, aft_nonce) =
        session_peer_registration(&connection, &daemon, "aft", &[], &[]).await;
    let _ = owner_nonce;
    let plexus = Principal::Reserved {
        module_id: MODULE_ID.into(),
    };
    let router = session_routing_peer(&connection, &daemon, plexus.clone()).await;
    let _ = router;
    let mut operator = connect_client(&connection).await;
    session_wait_for_peer(&mut operator, "striatum").await;
    session_connect_search_action(&mut operator, "exa_rest").await;

    // Carriers admit the runners' route.opens to plexus under prefrontal's
    // scope, and plexus's own route.select to striatum under the same scope.
    let carriers = json!([
        {"principal":{"kind":"reserved","module_id":"broca"},"targets":["plexus"]},
        {"principal":{"kind":"reserved","module_id":"thalamus-harness"},"targets":["plexus"]},
        {"principal":{"kind":"reserved","module_id":"aft"},"targets":["plexus"]},
        {"principal":{"kind":"reserved","module_id":"plexus"},"targets":["striatum"]}
    ]);
    let synced = federated_control(
        &mut owner,
        2,
        json!({"op":"scope.sync","generation":1,"scopes":[
            {"ref":SCOPE_REF,"scope_epoch":1,"kind":"head",
             "project_id":PROJECT_ID,"workdir":workdir(),
             "root_key":{"kind":"remote","key":ROOT_KEY},
             "carriers":carriers}
        ]}),
    )
    .await;
    let results = synced["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{synced}");
    assert_eq!(results[0]["outcome"], "created", "{synced}");

    let budget = session_budget_peer(
        &connection,
        &daemon,
        plexus.clone(),
        json!({"decision":"allow"}),
    )
    .await;
    session_wait_for_peer(&mut operator, "astrocyte").await;

    // Case 1: web_search carried by reserved:broca.
    let mut broca = session_search_route(&connection, &broca_nonce, ("broca", &broca_nonce)).await;
    let broca_query = "session search broca";
    let broca_body = federated_body(session_search(&mut broca, broca_query).await);
    assert!(
        broca_body.get("result").is_some(),
        "broca search must be allowed: {broca_body}"
    );
    assert_pinned_bytes(
        &serde_json::to_vec(&broca_body).unwrap(),
        "01-broca-web-search.reply.json",
    );
    let verdicts = budget.calls("budget.verdict");
    assert_eq!(verdicts.len(), 1, "one spend check for the broca search");
    let params = &verdicts[0]["params"];
    assert_eq!(params["project_id"], PROJECT_ID, "{params}");
    assert!(
        params.get("agent_id").is_none(),
        "no agent on a head scope with no agent_id: {params}"
    );
    assert_pinned_normalized_request(
        &budget.last_wire("budget.verdict"),
        "01-broca-budget-verdict.request.json",
    );
    budget.wait_usage(1).await;
    let usages = budget.calls("spend.event.ingest");
    assert_eq!(usages.len(), 1, "{usages:?}");
    assert_eq!(usages[0]["params"]["owner"]["project_id"], PROJECT_ID);
    assert!(
        usages[0]["params"]["owner"].get("agent_id").is_none(),
        "usage carries project only: {}",
        usages[0]["params"]["owner"]
    );
    assert_pinned_normalized_request(
        &budget.last_wire("spend.event.ingest"),
        "01-broca-usage.request.json",
    );

    // Case 2: web_search carried by reserved:thalamus-harness.
    let mut thalamus = session_search_route(
        &connection,
        &thalamus_nonce,
        ("thalamus-harness", &thalamus_nonce),
    )
    .await;
    let thalamus_query = "session search thalamus";
    let thalamus_body = federated_body(session_search(&mut thalamus, thalamus_query).await);
    assert!(
        thalamus_body.get("result").is_some(),
        "thalamus search must be allowed: {thalamus_body}"
    );
    assert_pinned_bytes(
        &serde_json::to_vec(&thalamus_body).unwrap(),
        "02-thalamus-web-search.reply.json",
    );
    let verdicts = budget.calls("budget.verdict");
    assert_eq!(verdicts.len(), 2, "one spend check per allowed search");
    let params = &verdicts[1]["params"];
    assert_eq!(params["project_id"], PROJECT_ID, "{params}");
    assert!(
        params.get("agent_id").is_none(),
        "no agent on a head scope with no agent_id: {params}"
    );
    // Pin the thalamus spend check and usage from this call only. The peer
    // records every call, so select the latest wire for each method: both
    // belong to the thalamus search above.
    {
        let wire = budget.last_wire("budget.verdict");
        let envelope: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(envelope["params"]["project_id"], PROJECT_ID);
        assert_pinned_normalized_request(&wire, "02-thalamus-budget-verdict.request.json");
    }
    budget.wait_usage(2).await;
    {
        let wire = budget.last_wire("spend.event.ingest");
        let envelope: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(envelope["params"]["owner"]["project_id"], PROJECT_ID);
        assert_pinned_normalized_request(&wire, "02-thalamus-usage.request.json");
    }

    // Case 4 (control): same scope, carrier without a search grant.
    let verdicts_before = budget.calls("budget.verdict").len();
    let usages_before = budget.calls("spend.event.ingest").len();
    let mut aft = session_search_route(&connection, &aft_nonce, ("aft", &aft_nonce)).await;
    let refused_body = federated_body(session_search(&mut aft, "session control probe").await);
    assert_eq!(
        refused_body["error"]["code"], "web_search_not_granted",
        "control must hit the existing refusal: {refused_body}"
    );
    assert_pinned_bytes(
        &serde_json::to_vec(&refused_body).unwrap(),
        "04-control-refused.reply.json",
    );
    assert_eq!(
        budget.calls("budget.verdict").len(),
        verdicts_before,
        "a refused search must not reach the spend check"
    );
    assert_eq!(
        budget.calls("spend.event.ingest").len(),
        usages_before,
        "a refused search must not report usage"
    );

    // Case 5: the audit row for case 1.
    let rows = read_session_audit_rows(&daemon.directory.join("home"));
    let row = rows
        .iter()
        .find(|row| row["actor"] == "reserved:broca" && row["query_text"] == broca_query)
        .unwrap_or_else(|| panic!("no audit row for the broca search: {rows:?}"));
    assert_eq!(row["scope_kind"], "head", "{row}");
    assert!(row["agent_id"].is_null(), "no agent on this scope: {row}");
    assert_eq!(row["acting_principal"], "reserved:broca", "{row}");
    assert_eq!(row["scope_owner"], "reserved:prefrontal", "{row}");
    assert_eq!(row["scope_ref"], SCOPE_REF, "{row}");
    let projected = project_audit_row(row);
    let bytes = serde_json::to_vec(&projected).unwrap();
    if write_capture("01-broca-audit.json", &bytes) {
    } else {
        let expected = pinned("01-broca-audit.json");
        assert_eq!(
            bytes,
            expected.strip_suffix(b"\n").unwrap(),
            "pinned audit row differs"
        );
    }

    check_sha256sums();
    drop((broca, thalamus, aft));
}

fn check_sha256sums() {
    if std::env::var_os("PLEXUS_REGENERATE_SESSION_SEARCH").is_some() {
        return;
    }
    let content = fs::read(fixture("SHA256SUMS")).expect("SHA256SUMS must exist");
    let text = String::from_utf8(content).expect("SHA256SUMS is UTF-8");
    let mut listed = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (hash, name) = line.split_once("  ").expect("SHA256SUMS line format");
        listed.push(name.to_string());
        let bytes =
            fs::read(fixture(name)).unwrap_or_else(|_| panic!("listed file missing: {name}"));
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest as _;
        hasher.update(&bytes);
        assert_eq!(
            format!("{:x}", hasher.finalize()),
            hash,
            "hash mismatch for {name}"
        );
    }
    listed.sort();
    let mut present: Vec<String> = fs::read_dir(fixture(""))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    present.sort();
    assert_eq!(
        listed, present,
        "SHA256SUMS must cover exactly the fixture files"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_search_code_search_is_allowed() {
    let path = Scratch::database("session-search-code");
    let store = Arc::new(
        PlexusStore::open(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "session-search-code".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    let source =
        subc_jsonc::jsonc_to_json(include_str!("../../../../catalog/grep_app.jsonc")).unwrap();
    store
        .upsert_manifest(
            CATALOG_PRINCIPAL,
            &ingest_value(serde_json::from_str(&source).unwrap()).unwrap(),
        )
        .unwrap();
    store
        .insert_connection(
            "direct",
            "grep",
            "grep_app",
            "pending",
            &json!({"required":[],"optional":[],"write_enabling":[]}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket_with_role("direct", "grep", "none", b"")
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    let schema = json!({"type":"object"});
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: "direct".into(),
            connection_id: "grep".into(),
            name: "searchGitHub".into(),
            title: None,
            schema: schema.clone(),
            schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    // Mirror the built-in search grant the live daemon seeds for the runners:
    // an explicit invoke grant for the carrying module on this connection.
    store
        .insert_grant(&GrantInput {
            principal: "direct".into(),
            connection_id: "grep".into(),
            grant_id: "session-search-broca".into(),
            grantee_principal: "reserved:broca".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["searchGitHub".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let data = include_str!("../../../plexus-core/tests/fixtures/grep_app/search.sse")
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap();
    let transport = Arc::new(MockTransport::default());
    transport.set_response(MockResponse::Success(
        serde_json::from_str::<Value>(data).unwrap()["result"].clone(),
    ));
    let runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
        store,
        Arc::new(StubCredentialSource::default()),
        transport,
    );
    let scope = subc_protocol::scope::ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        SCOPE_REF,
        1,
        subc_protocol::scope::ScopeKind::Head,
    )
    .with_project_id(Some(PROJECT_ID.into()))
    .with_workdir(Some(workdir()))
    .with_root_key(Some(subc_protocol::scope::RootKey::new(
        subc_protocol::scope::RootKeyKind::Remote,
        ROOT_KEY,
    )));
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        41,
        1,
        7,
        serde_json::to_vec(
            &json!({"name":manifest::CODE_SEARCH_TOOL,"arguments":{"query":"session code search"}}),
        )
        .unwrap(),
    )
    .unwrap();
    let (writer, mut responses) = tokio::sync::mpsc::channel(1);
    plexus_module::handle_scoped_tool_request_for_test(
        frame,
        &writer,
        runtime,
        Principal::Reserved {
            module_id: "broca".into(),
        },
        Some(scope),
    )
    .await
    .unwrap();
    let reply: Value = serde_json::from_slice(
        &recv_within(
            responses.recv(),
            std::time::Duration::from_secs(5),
            "code search reply",
        )
        .await
        .body,
    )
    .unwrap();
    assert_eq!(reply["isError"], false, "{reply}");
    assert!(
        reply["structuredContent"]["matches"]
            .as_array()
            .is_some_and(|matches| !matches.is_empty()),
        "{reply}"
    );
    assert_pinned_bytes(
        &serde_json::to_vec(&reply).unwrap(),
        "03-code-search.reply.json",
    );
    check_sha256sums();
}
