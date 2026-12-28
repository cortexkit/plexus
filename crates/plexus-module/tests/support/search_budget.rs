//! Paid web search over the real supervisor, with supervised budget and routing peers.

use super::*;
use plexus_core::credentials::{CredentialError, CredentialSource, ResolvedCredential};
use plexus_core::storage::{plexus_store_descriptor, CatalogActionInput};
use plexus_core::web_search::{
    budget::CatalogBudgetPeer,
    routing::{fake::FakeRouter, CatalogRoutingPeer},
    WebSearchService,
};
use plexus_core::{GovernanceEngine, MockResponse, MockTransport, SubcPrefrontalRoutePeer};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use subc_protocol::manifest::{
    CapabilityDeclarations, ManagementOperation, ManagementOperationKind,
};
use tokio::sync::Notify;

#[path = "search_budget/usage_reports.rs"]
mod usage_reports;
#[path = "search_budget/wire.rs"]
mod wire;

const FIXTURES: &str = "tests/fixtures/web-search-spend-limit-v1";
const EXA_CREDENTIAL: &str = "test:search-budget";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(name)
}

fn sample(name: &str) -> Value {
    serde_json::from_slice(&fs::read(fixture(&format!("budget-vectors/{name}.json"))).unwrap())
        .unwrap()
}

async fn peer_registration(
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

struct Peer {
    task: JoinHandle<()>,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    answer: Arc<Mutex<Option<Value>>>,
    refusal: Arc<Mutex<Option<Value>>>,
    selection: Arc<Mutex<Option<Value>>>,
    bound: Arc<Notify>,
    usage_received: Arc<Notify>,
}

struct RecordedCall {
    envelope: Value,
    wire: Vec<u8>,
}

impl Peer {
    fn spawn(mut stream: TcpStream, answer: Value, caller: Principal) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let records = calls.clone();
        let answer = Arc::new(Mutex::new(Some(answer)));
        let scripted = answer.clone();
        let refusal = Arc::new(Mutex::new(None::<Value>));
        let refused = refusal.clone();
        let selection = Arc::new(Mutex::new(None::<Value>));
        let selected = selection.clone();
        let bound = Arc::new(Notify::new());
        let route_bound = bound.clone();
        let usage_received = Arc::new(Notify::new());
        let usage_recorded = usage_received.clone();
        let caller = serde_json::to_value(caller).unwrap();
        let task = tokio::spawn(async move {
            let mut ingested = HashMap::new();
            while let Some(frame) = read_frame(&mut stream).await.unwrap() {
                if frame.header.ty != FrameType::Request {
                    continue;
                }
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                let mut ty = FrameType::Response;
                let body = if frame.header.channel == 0 {
                    assert_eq!(request["op"], "route.bind");
                    assert_eq!(request["principal"], caller);
                    json!({"op":"route.bind"})
                } else {
                    records.lock().unwrap().push(RecordedCall {
                        envelope: request.clone(),
                        wire: frame.body.to_vec(),
                    });
                    match request["method"].as_str().unwrap() {
                        "role.describe" => json!({"result":FakeRouter::serving_search_describe()}),
                        "route.select" => {
                            let engine = selected
                                .lock()
                                .unwrap()
                                .clone()
                                .unwrap_or_else(|| json!({"provider":"exa","model":"search"}));
                            let mut result =
                                json!({"decision_id":"search-decision","engine":engine});
                            if let Some(price) = scripted.lock().unwrap().clone() {
                                result["price"] = price;
                            }
                            json!({"result":result})
                        }
                        "route.report" => json!({"result":{}}),
                        "budget.verdict" => {
                            if let Some(error) = refused.lock().unwrap().clone() {
                                ty = FrameType::Error;
                                error
                            } else if let Some(reply) = scripted.lock().unwrap().clone() {
                                json!({"result":reply})
                            } else {
                                continue;
                            }
                        }
                        "budget.release" => json!({"result":sample("release-released")}),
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
                    ty,
                    frame.header.flags,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response).await.unwrap();
                if frame.header.channel == 0 {
                    route_bound.notify_one();
                } else if request["method"] == "spend.event.ingest" {
                    usage_recorded.notify_one();
                }
            }
        });
        Self {
            task,
            calls,
            answer,
            refusal,
            selection,
            bound,
            usage_received,
        }
    }

    fn set_answer(&self, answer: Option<Value>) {
        *self.answer.lock().unwrap() = answer;
    }

    fn set_selection(&self, provider: &str, model: &str) {
        *self.selection.lock().unwrap() = Some(json!({"provider":provider,"model":model}));
    }

    fn set_refusal(&self, refusal: Option<Value>) {
        *self.refusal.lock().unwrap() = refusal;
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

    async fn search_until_verdict(
        &self,
        route: &mut (TcpStream, (u16, u32)),
        query: &str,
    ) -> (Value, usize) {
        timeout(crate::bounded::HANG_GUARD, async {
            // The daemon can list the Tracker before Service Connections gets
            // its own catalog update and finishes opening the budget route.
            self.bound.notified().await;
            let mut unchecked_probes = 0;
            loop {
                let body =
                    federated_body(search(route, &format!("{query} {unchecked_probes}")).await);
                if !self.calls("budget.verdict").is_empty() {
                    return (body, unchecked_probes);
                }
                assert_eq!(body["result"]["cached"], false, "{body}");
                unchecked_probes += 1;
            }
        })
        .await
        .expect("Service Connections did not ask the Tracker for a verdict")
    }

    fn capture_last(&self, method: &str, filename: &str) {
        let calls = self.calls.lock().unwrap();
        let call = calls
            .iter()
            .rev()
            .find(|call| call.envelope["method"] == method)
            .unwrap();
        capture(filename, &call.wire);
    }

    async fn wait_usage(&self, count: usize) {
        timeout(crate::bounded::HANG_GUARD, async {
            while self.calls("spend.event.ingest").len() < count {
                self.usage_received.notified().await;
            }
        })
        .await
        .expect("usage should drain to the running owner");
    }

    async fn assert_worker_probe_usage(&self, unchecked_probes: usize, verdicts: &[Value]) {
        self.wait_usage(unchecked_probes).await;
        let reports = self.calls("spend.event.ingest");
        assert_eq!(reports.len(), unchecked_probes);
        let mut references = HashSet::new();
        for call in &reports {
            let params = &call["params"];
            assert_eq!(
                params["owner"],
                json!({"agent_id":"example-alfonso","project_id":"example-project"})
            );
            assert!(params.get("budget_request_id").is_none());
            assert!(params.get("hold_id").is_none());
            let reference = params["producer_ref"].as_str().unwrap();
            assert!(
                references.insert(reference),
                "duplicate probe report: {reference}"
            );
            let budget_request_id = format!("plexus:ws:{reference}");
            for checked in verdicts {
                assert_ne!(checked["params"]["request_id"], budget_request_id);
            }
        }
    }

    fn assert_usage_frame(&self, reference: &str, mut expected: Value, capture_name: &str) {
        let calls = self.calls.lock().unwrap();
        let call = calls
            .iter()
            .find(|call| {
                call.envelope["method"] == "spend.event.ingest"
                    && call.envelope["params"]["producer_ref"] == reference
            })
            .expect("usage for this vendor attempt");
        assert!(call.envelope["params"]["occurred_at_ms"]
            .as_i64()
            .is_some_and(|at| at > 0));
        expected["params"]["occurred_at_ms"] = call.envelope["params"]["occurred_at_ms"].clone();
        assert!(
            call.envelope["params"].get("charge_basis").is_none(),
            "usage reports leave the charge basis to the vault"
        );
        assert_eq!(
            call.envelope["params"]["auth_selection"], EXA_CREDENTIAL,
            "usage reports name the paying vault credential"
        );
        assert_eq!(call.wire, serde_json::to_vec(&expected).unwrap());
        if let Some(dir) = std::env::var_os("PLEXUS_CAPTURE_USAGE_REPORTS") {
            fs::write(Path::new(&dir).join(capture_name), &call.wire).unwrap();
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn search_route(
    connection: &subc_transport::ConnectionInfo,
    nonce: &str,
    scope: &str,
    v1: bool,
) -> (TcpStream, (u16, u32)) {
    let mut stream = connect_client(connection).await;
    let capabilities = if v1 { vec!["tool-result/v1"] } else { vec![] };
    let opened = federated_control(&mut stream, 1, json!({
        "op":"route.open","target":{"kind":"tool_provider","module_id":MODULE_ID},
        "identity":{"harness":"budget-conformance","session":"test"},
        "consumer_identity":{"module_id":"prefrontal","launch_nonce":nonce},
        "consumer_capabilities":capabilities,
        "scope":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":scope,"scope_epoch":1}
    })).await;
    let ClientControlResponse::RouteOpen {
        route_channel,
        route_epoch,
        ..
    } = serde_json::from_value(opened).unwrap()
    else {
        panic!("scoped route.open")
    };
    (stream, (route_channel, route_epoch))
}

async fn search(route: &mut (TcpStream, (u16, u32)), query: &str) -> Frame {
    send_tool_request(
        &mut route.0,
        route.1,
        3,
        manifest::WEB_SEARCH_TOOL,
        json!({"query":query,"max_results":5}),
    )
    .await
}

/// After a "no", a search that can't ask goes on only once the Tracker has
/// allowed another one.
async fn allow_again(budget: &Peer, route: &mut (TcpStream, (u16, u32)), turn: usize) {
    budget.set_answer(Some(sample("verdict-allow")));
    let body = federated_body(search(route, &format!("allowed again {turn}")).await);
    assert!(body.get("result").is_some(), "{body}");
}

fn capture(name: &str, body: &[u8]) -> bool {
    let Some(dir) = std::env::var_os("PLEXUS_REGENERATE_SEARCH_BUDGET_CAPTURES") else {
        return false;
    };
    let mut bytes = body.to_vec();
    bytes.push(b'\n');
    fs::write(Path::new(&dir).join(name), bytes).unwrap();
    true
}

/// The question to the Spending Tracker, as the module sends it. Only its id
/// differs from call to call.
fn assert_verdict_request_sample(call: &Value) {
    let name = "verdict.request.json";
    let mut request = json!({"method": call["method"], "params": call["params"]});
    let id = request["params"]["request_id"].take();
    assert!(id.as_str().unwrap().starts_with("plexus:ws:"), "{id}");
    request["params"]["request_id"] = json!("plexus:ws:example-attempt");
    if !capture(name, request.to_string().as_bytes()) {
        let expected: Value = serde_json::from_slice(&fs::read(fixture(name)).unwrap()).unwrap();
        assert_eq!(request, expected);
    }
}

fn assert_reply_sample(frame: Frame, name: &str, v1: bool, detail: Value) {
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!(reply["isError"], true, "expected a refusal: {reply}");
    if !capture(name, &frame.body) {
        let expected = fs::read(fixture(name)).unwrap();
        assert_eq!(&frame.body[..], expected.strip_suffix(b"\n").unwrap());
    }
    let error = if v1 {
        assert!(reply.get("error").is_none());
        assert_eq!(reply["errorCode"], "spend_limit_reached");
        &reply["structuredContent"]
    } else {
        &reply["error"]
    };
    assert_eq!(error["code"], "spend_limit_reached");
    assert_eq!(error["transmission"], "not_sent");
    assert_eq!(error["detail"], detail);
    assert_eq!(
        error["retryable"].as_bool().unwrap_or(false),
        detail.get("card_id").is_some()
    );
}

const PRICE: &str = r#"{"basis":"metered","rates":{"request.per_request":{"rate":0.01}}}"#;
const PRICE_PER_RESULT: &str = r#"{"basis":"metered","rates":{"request.per_request":{"rate":0.01},"output.per_result":{"rate":0.001}}}"#;

async fn routing_peer(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    caller: Principal,
) -> Peer {
    let (stream, _) = peer_registration(
        connection,
        daemon,
        "striatum",
        &["routing/v1", "call-modes/v1", "scope-on-behalf-of/v1"],
        &["role.describe", "route.select", "route.report"],
    )
    .await;
    Peer::spawn(stream, serde_json::from_str(PRICE).unwrap(), caller)
}

async fn budget_peer(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    caller: Principal,
) -> Peer {
    budget_peer_with_capabilities(connection, daemon, caller, &["budget/v1"]).await
}

async fn budget_peer_with_capabilities(
    connection: &subc_transport::ConnectionInfo,
    daemon: &LiveDaemonGuard,
    caller: Principal,
    capabilities: &[&str],
) -> Peer {
    let (stream, _) = peer_registration(
        connection,
        daemon,
        "astrocyte",
        capabilities,
        &["budget.verdict", "budget.release", "spend.event.ingest"],
    )
    .await;
    Peer::spawn(stream, sample("verdict-refuse"), caller)
}

/// Puts the Tracker into the daemon's settings or takes it out, and applies
/// them. The daemon lists every installed module, running or not, so only
/// this makes the Tracker absent; closing its connection doesn't.
async fn set_tracker_installed(client: &mut TcpStream, daemon: &LiveDaemonGuard, installed: bool) {
    const ID: &str = "astrocyte";
    let path = daemon.directory.join("subc.jsonc");
    let nonce = daemon.directory.join(format!("{ID}.nonce"));
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let modules = config["modules"].as_object_mut().unwrap();
    if installed {
        let mut tracker = modules["prefrontal"].clone();
        tracker["args"] = json!(["nonce", nonce]);
        modules.insert(ID.into(), tracker);
    } else {
        modules.remove(ID).expect("the Tracker was installed");
    }
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let reply = federated_control(client, 51, json!({"op":"supervisor.rescan"})).await;
    let changed = if installed { "added" } else { "removed" };
    assert_eq!(reply[changed], json!([ID]), "{reply}");
    if !installed {
        // The next process gets a new nonce. Without the old file, its
        // stand-in waits for the new one.
        let _ = fs::remove_file(nonce);
    }
}

async fn connect_search_action(client: &mut TcpStream, app: &str) -> String {
    wait_for_module_catalog(client).await;
    let tools = open_live_route(client).await;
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

async fn enroll_exa(client: &mut TcpStream) -> String {
    let connection_id = connect_search_action(client, "exa_rest").await;
    let admin = open_management_route(client).await;
    let grant = federated_body(
        send_management_request(
            client,
            admin,
            42,
            "plexus.admin.grant",
            json!({"connection_id":connection_id,"grantee_principal":"reserved:prefrontal",
            "authority_kind":"invoke","risk_ceiling":"read","action_selectors":["search"]}),
        )
        .await,
    );
    assert!(grant.get("result").is_some(), "{grant}");
    connection_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_daemon_thalamus_can_search_without_grant_command() {
    let vendor = StubRestServer::start(
        vec![StubRestRoute::new(
            "POST",
            "/search",
            200,
            json!({"results":[{"url":"https://example.com","title":"Local fixture result"}]}),
        )],
        None,
    )
    .unwrap();
    let catalog = Scratch::directory("default-search-catalog");
    let exa = fs::read_to_string(shipped_catalog_dir().join("exa_rest.jsonc")).unwrap();
    let exa = exa.replace("https://api.exa.ai", vendor.endpoint());
    fs::write(catalog.join("exa_rest.jsonc"), &exa).unwrap();
    fs::write(
        catalog.join("not_search.jsonc"),
        exa.replace("\"exa_rest\"", "\"not_search\""),
    )
    .unwrap();
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["thalamus-harness", "striatum", "aft"],
    )
    .await;
    let _router = routing_peer(
        &connection,
        &daemon,
        Principal::Reserved {
            module_id: MODULE_ID.into(),
        },
    )
    .await;
    let (thalamus, nonce) =
        peer_registration(&connection, &daemon, "thalamus-harness", &[], &[]).await;
    let (aft, aft_nonce) = peer_registration(&connection, &daemon, "aft", &[], &[]).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    connect_search_action(&mut operator, "exa_rest").await;
    let non_search = connect_search_action(&mut operator, "not_search").await;

    let mut thalamus_route = open_search_as(&connection, Some(("thalamus-harness", &nonce))).await;
    let result = federated_body(search(&mut thalamus_route, "default granted search").await);
    assert!(
        result["result"]
            .to_string()
            .contains("Local fixture result"),
        "{result}"
    );
    let refused = federated_body(send_tool_request(&mut thalamus_route.0, thalamus_route.1, 4,
        manifest::INVOKE_TOOL, json!({"op":"call","connection":non_search,"action":"search","args":{"query":"outside grant"}})).await);
    assert_eq!(
        refused["error"]["code"], "connection_not_found",
        "{refused}"
    );
    for identity in [Some(("aft", aft_nonce.as_str())), None] {
        let mut route = open_search_as(&connection, identity).await;
        let result = federated_body(search(&mut route, "spoofed thalamus search").await);
        assert_eq!(
            result["error"]["code"], "web_search_not_granted",
            "{result}"
        );
    }
    drop((thalamus, aft));
}

async fn open_search_as(
    connection: &subc_transport::ConnectionInfo,
    admitted: Option<(&str, &str)>,
) -> (TcpStream, (u16, u32)) {
    let mut stream = connect_client(connection).await;
    // The free-form identity claims Third-Party Harnesses even when the daemon
    // authenticates the `aft` module or does not authenticate any module at all.
    let mut request = json!({
        "op":"route.open","target":{"kind":"tool_provider","module_id":MODULE_ID},
        "identity":{"harness":"thalamus-harness","session":"test"},
    });
    if let Some((id, nonce)) = admitted {
        request["consumer_identity"] = json!({"module_id":id,"launch_nonce":nonce});
    }
    let response = federated_control(&mut stream, 1, request).await;
    let ClientControlResponse::RouteOpen {
        route_channel,
        route_epoch,
        ..
    } = serde_json::from_value(response).unwrap()
    else {
        panic!("expected a search route")
    };
    (stream, (route_channel, route_epoch))
}

async fn wait_for_peer(client: &mut TcpStream, id: &str) {
    wait_for_peer_state(client, id, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpriced_search_checks_only_a_capable_tracker_and_reports_the_same_budget_id() {
    fn reply(bytes: &[u8]) -> Value {
        serde_json::from_slice::<Value>(bytes).unwrap()["reply"]["result"].clone()
    }
    let refused = reply(include_bytes!(
        "../../../plexus-core/tests/fixtures/budget-unpriced-v1/refuse-at-limit.json"
    ));
    let allowed = reply(include_bytes!(
        "../../../plexus-core/tests/fixtures/budget-unpriced-v1/allow-with-hold.json"
    ));
    let vendor = StubRestServer::start(
        vec![StubRestRoute::new(
            "POST",
            "/search",
            200,
            json!({"results":[{"url":"https://example.com","title":"Local fixture result"}]}),
        )],
        None,
    )
    .unwrap();
    let catalog = Scratch::directory("unpriced-search-budget-catalog");
    let exa = fs::read_to_string(shipped_catalog_dir().join("exa_rest.jsonc")).unwrap();
    fs::write(
        catalog.join("exa_rest.jsonc"),
        exa.replace("https://api.exa.ai", vendor.endpoint()),
    )
    .unwrap();
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["prefrontal", "striatum", "astrocyte"],
    )
    .await;
    let (_caller, nonce) = peer_registration(&connection, &daemon, "prefrontal", &[], &[]).await;
    let plexus = Principal::Reserved {
        module_id: MODULE_ID.into(),
    };
    let router = routing_peer(&connection, &daemon, plexus.clone()).await;
    let old_budget = budget_peer(&connection, &daemon, plexus.clone()).await;
    old_budget.set_answer(Some(refused.clone()));
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    wait_for_peer(&mut operator, "astrocyte").await;
    enroll_exa(&mut operator).await;
    let mut route = open_search_as(&connection, Some(("prefrontal", &nonce))).await;

    // A priced refusal establishes that the legacy owner is ready and at its limit.
    let (body, _) = old_budget
        .search_until_verdict(&mut route, "priced search")
        .await;
    assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
    assert_eq!(
        old_budget.calls("budget.verdict")[0]["params"]["est_cost_nanos"],
        10_000_000
    );
    router.set_answer(None);
    let body = federated_body(search(&mut route, "unpriced with old Tracker").await);
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(old_budget.calls("budget.verdict").len(), 1);
    drop(old_budget);
    wait_for_peer_state(&mut operator, "astrocyte", false).await;

    let budget = budget_peer_with_capabilities(
        &connection,
        &daemon,
        plexus,
        &["budget/v1", "budget-unpriced/v1"],
    )
    .await;
    budget.set_answer(Some(refused));
    let (body, _) = budget
        .search_until_verdict(&mut route, "unpriced at the limit")
        .await;
    assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
    assert_eq!(body["error"]["transmission"], "not_sent");
    assert!(!body["error"]["message"].as_str().unwrap().contains("$0"));

    budget.set_answer(Some(allowed));
    let body = federated_body(search(&mut route, "unpriced with room in the limit").await);
    assert!(body.get("result").is_some(), "{body}");
    let verdicts = budget.calls("budget.verdict");
    assert_eq!(verdicts.len(), 2);
    for verdict in &verdicts {
        let params = &verdict["params"];
        assert_eq!(params["kind"], "search");
        assert!(params.get("est_cost_nanos").is_none());
    }
    let request_id = verdicts[1]["params"]["request_id"].as_str().unwrap();
    let reference = request_id.strip_prefix("plexus:ws:").unwrap();
    timeout(crate::bounded::HANG_GUARD, async {
        while !budget
            .calls("spend.event.ingest")
            .iter()
            .any(|call| call["params"]["producer_ref"] == reference)
        {
            budget.usage_received.notified().await;
        }
    })
    .await
    .expect("usage for the sent unpriced search should reach the Tracker");
    let mut expected = expected_usage(
        reference,
        "exa",
        "search",
        Value::Null,
        Some(request_id),
        Some("observed"),
    );
    let params = expected["params"].as_object_mut().unwrap();
    params.remove("owner");
    params["measurements"][1]["quantity_units"] = json!(1);
    budget.assert_usage_frame(reference, expected, "unpriced-search.request.json");
    assert!(
        budget.calls("budget.release").is_empty(),
        "the sent search reports usage rather than releasing its hold"
    );
}

async fn wait_for_peer_state(client: &mut TcpStream, id: &str, running: bool) {
    timeout(crate::bounded::HANG_GUARD, async {
        loop {
            let reply = federated_control(client, 50, json!({"op":"catalog.list"})).await;
            let present = reply["modules"].as_array().unwrap().iter().any(|entry| {
                entry["module_id"] == id
                    && entry["nonce_verified"] == true
                    && entry.get("state").is_none_or(|state| state == "running")
            });
            if present == running {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("waiting for {id} (running: {running})"));
}

#[derive(Default)]
struct CountingCredentials(AtomicUsize);

impl CredentialSource for CountingCredentials {
    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        assert_eq!(id, EXA_CREDENTIAL);
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ResolvedCredential::new(
            b"test-search-key".to_vec(),
            None,
            1,
        ))
    }
}

fn search_store(path: &Path) -> PlexusStore {
    let store =
        plexus_core::test_scratch::open_store(&plexus_store_descriptor(path.to_string_lossy()))
            .unwrap();
    let exa = fs::read_to_string(shipped_catalog_dir().join("exa_rest.jsonc")).unwrap();
    let exa =
        ingest_value(serde_json::from_str(&subc_jsonc::jsonc_to_json(&exa).unwrap()).unwrap())
            .unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &exa).unwrap();
    store
        .insert_connection(
            "direct",
            "exa",
            "exa_rest",
            "pending",
            &json!({"required":[],"optional":[],"write_enabling":[]}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", "exa", EXA_CREDENTIAL.as_bytes())
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    let schema = exa
        .manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == "search")
        .unwrap()
        .http
        .as_ref()
        .unwrap()
        .args_schema
        .clone();
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: "direct".into(),
            connection_id: "exa".into(),
            name: "search".into(),
            title: None,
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
            principal: "direct".into(),
            connection_id: "exa".into(),
            grant_id: "search-budget-grant".into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    store
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn search_budget_verdict_controls_provider_key_reads() {
    let catalog = Scratch::directory("web-search-budget-peer-catalog");
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["striatum", "astrocyte"],
    )
    .await;
    let _router = routing_peer(&connection, &daemon, Principal::Direct).await;
    let budget = budget_peer(&connection, &daemon, Principal::Direct).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    wait_for_peer(&mut operator, "astrocyte").await;

    // The supervisor routes to the stand-ins, but only this in-process
    // search engine uses the counting source; no health probe can read it.
    let route = Arc::new(
        SubcPrefrontalRoutePeer::connect_unbound(
            &daemon.connection_file_path,
            BindIdentity::new("plexus", "search-budget-test"),
        )
        .unwrap(),
    );
    let wire = wire::BudgetWire::start(&daemon.directory, &connection).await;
    let db = Scratch::database("web-search-budget-reads");
    let store = Arc::new(search_store(db.path()));
    let service = || {
        let budget_route = SubcPrefrontalRoutePeer::connect_unbound(
            &wire.path,
            BindIdentity::new("plexus", "search-budget-probe"),
        )
        .unwrap();
        WebSearchService::exa()
            .with_router(Arc::new(CatalogRoutingPeer::new(route.clone())))
            .with_budget_peer(CatalogBudgetPeer::new(
                Arc::new(budget_route),
                store.clone(),
            ))
    };
    let ready_service = service();
    let capabilities = wire
        .first_open_capabilities()
        .expect("warmed spending route");
    let capabilities = capabilities.as_array().unwrap();
    assert!(capabilities.contains(&json!("limits-known/v1")));
    assert!(capabilities.contains(&json!("spending-unsettled/v1")));
    assert!(!capabilities.contains(&json!("open-spend-limit/v1")));
    let startup_controls = wire.counts();
    let credentials = Arc::new(CountingCredentials::default());
    let vendor = Arc::new(MockTransport::default());
    vendor.set_response(MockResponse::Success(json!({
        "results":[{"url":"https://example.com","title":"Local fixture result"}]
    })));
    let engine = GovernanceEngine::new(store.clone(), credentials.clone(), vendor.clone());
    let args = json!({"query":"spending limit test"});
    let search = || ready_service.search(&engine, "direct", args.as_object().unwrap());

    let mut unknown = sample("verdict-pending");
    unknown["limit"]["scope"] = json!("workspace");
    for (verdict, answer) in [
        ("refuse", sample("verdict-refuse")),
        ("pending", sample("verdict-pending")),
        ("unknown limit", unknown),
    ] {
        budget.set_answer(Some(answer));
        assert_eq!(
            search().unwrap_err().code(),
            "spend_limit_reached",
            "{verdict}"
        );
        assert_eq!(
            credentials.0.load(Ordering::SeqCst),
            0,
            "{verdict} must not read the provider key"
        );
    }
    assert!(vendor.requests().is_empty());

    budget.set_answer(Some(sample("verdict-allow")));
    assert!(!search().unwrap().cached);
    assert_eq!(credentials.0.load(Ordering::SeqCst), 1);
    assert_eq!(vendor.requests().len(), 1);
    assert_eq!(budget.calls("budget.verdict").len(), 4);
    assert_eq!(
        wire.counts(),
        startup_controls,
        "searches do not list the catalog or open the route"
    );
    assert_eq!(
        startup_controls,
        (1, 1, 1),
        "open the watch, snapshot and route at startup"
    );

    budget.set_answer(Some(sample("verdict-refuse")));
    wire.disconnect();
    timeout(crate::bounded::HANG_GUARD, async {
        while wire.counts().2 < 2 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the refreshed watch should warm a route after reconnect without another search");
    wait_for_verdict(&ready_service, &engine, "after reconnect").await;
    assert_eq!(wire.counts(), (2, 2, 2));

    // After a "no", a search that can't ask goes on only once the Tracker has
    // allowed another one.
    budget.set_answer(Some(sample("verdict-allow")));
    let allowed = json!({"query":"allowed again"});
    assert!(ready_service
        .search(&engine, "direct", allowed.as_object().unwrap())
        .is_ok());
    budget.set_answer(None);
    let before = budget.calls("budget.verdict").len();
    let slow = json!({"query":"a verdict that never settles"});
    assert!(ready_service
        .search(&engine, "direct", slow.as_object().unwrap())
        .is_ok());
    assert_eq!(budget.calls("budget.verdict").len(), before + 1);
    budget.set_answer(Some(sample("verdict-refuse")));
    wait_for_verdict(&ready_service, &engine, "after a timed-out verdict").await;
    assert_eq!(
        wire.counts(),
        (2, 2, 3),
        "rewarm using the cached owner without a catalog read"
    );

    drop(ready_service);
    wire.refuse_opens();
    let blocked_route = service();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_for_writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CapturedLog(log_for_writer.clone()))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        for query in ["open refused first", "open refused second"] {
            let args = json!({"query": query});
            assert!(blocked_route
                .search(&engine, "direct", args.as_object().unwrap())
                .is_ok());
        }
    });
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert_eq!(
        log.matches("Spending Tracker unavailable").count(),
        1,
        "{log}"
    );
    assert!(
        log.lines().any(|line| line.contains("WARN")
            && line.contains("route-open failure code=\"route_denied\"")),
        "{log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn search_budget_skips_only_a_known_absent_tracker() {
    let catalog = Scratch::directory("search-tracker-presence-catalog");
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["striatum", "astrocyte"],
    )
    .await;
    let _router = routing_peer(&connection, &daemon, Principal::Direct).await;
    let tracker = budget_peer(&connection, &daemon, Principal::Direct).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    wait_for_peer(&mut operator, "astrocyte").await;

    let route = Arc::new(
        SubcPrefrontalRoutePeer::connect_unbound(
            &daemon.connection_file_path,
            BindIdentity::new("plexus", "search-tracker-presence"),
        )
        .unwrap(),
    );
    let wire = wire::BudgetWire::start(&daemon.directory, &connection).await;
    let db = Scratch::database("search-tracker-presence-store");
    let store = Arc::new(search_store(db.path()));
    let service = || {
        let budget_route = SubcPrefrontalRoutePeer::connect_unbound(
            &wire.path,
            BindIdentity::new("plexus", "search-tracker-presence-budget"),
        )
        .unwrap();
        WebSearchService::exa()
            .with_router(Arc::new(CatalogRoutingPeer::new(route.clone())))
            .with_budget_peer(CatalogBudgetPeer::new(
                Arc::new(budget_route),
                store.clone(),
            ))
    };
    let vendor = Arc::new(MockTransport::default());
    vendor.set_response(MockResponse::Success(json!({
        "results":[{"url":"https://example.com","title":"Local fixture result"}]
    })));
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(CountingCredentials::default()),
        vendor.clone(),
    );

    let search = |service: &WebSearchService, query| {
        let args = json!({"query":query});
        let log = Arc::new(Mutex::new(Vec::new()));
        let output = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || CapturedLog(output.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert!(
                !service
                    .search(&engine, "direct", args.as_object().unwrap())
                    .unwrap()
                    .cached
            );
        });
        let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        log
    };
    let pending = || {
        let sql = rusqlite::Connection::open_with_flags(
            db.path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut query = sql
            .prepare("SELECT producer_ref FROM usage_outbox")
            .unwrap();
        let rows = query.query_map([], |row| row.get::<_, String>(0)).unwrap();
        rows.collect::<Result<Vec<_>, _>>().unwrap()
    };
    const OUTAGE: &str = "Spending Tracker unavailable; paid web searches";

    wire.catalog_reply(wire::CatalogReply::Empty);
    let searching = service();
    assert_eq!(wire.counts(), (1, 1, 0));
    let log = search(&searching, "no Tracker installed");
    assert!(!log.contains("WARN"), "{log}");
    assert!(
        pending().is_empty(),
        "usage from this search must never be reported"
    );
    assert!(tracker.calls("budget.verdict").is_empty());
    assert_eq!(wire.counts(), (1, 1, 0), "use the cached catalog snapshot");
    let request = vendor.requests().pop().unwrap();
    assert!(engine
        .store()
        .list_audit("direct")
        .unwrap()
        .iter()
        .any(|row| {
            row.request_id.as_deref() == Some(request.request_id.as_str())
                && row.gate.as_deref() == Some("dispatch")
                && row.reason_code == "dispatched"
                && row.decision == "allow"
                && row.outcome.as_deref() == Some("completed")
        }));

    // Let the same service see a fresh snapshot after reconnecting its watch.
    tracker.set_answer(Some(sample("verdict-refuse")));
    wire.catalog_reply(wire::CatalogReply::Forward);
    wire.disconnect();
    wait_for_verdict(&searching, &engine, "after Tracker installation").await;
    tracker.set_answer(Some(sample("verdict-allow-with-hold")));
    let before = pending().len();
    let verdicts = tracker.calls("budget.verdict").len();
    search(&searching, "Tracker now installed");
    assert_eq!(tracker.calls("budget.verdict").len(), verdicts + 1);
    assert_eq!(pending().len(), before + 1);
    assert!(!pending().contains(&request.request_id));

    tracker.set_answer(None);
    let before = pending().len();
    let log = search(&searching, "installed Tracker times out");
    assert!(
        log.lines()
            .any(|line| line.contains("WARN") && line.contains(OUTAGE)),
        "{log}"
    );
    assert!(log.contains("budget.verdict timeout"), "{log}");
    let log = search(&searching, "same Tracker outage");
    assert!(!log.contains(OUTAGE), "{log}");
    assert_eq!(pending().len(), before + 2);

    drop(searching);
    wire.catalog_reply(wire::CatalogReply::Unavailable);
    wire.disconnect();
    let unknown = service();
    let before = pending().len();
    let log = search(&unknown, "catalog state is unknown");
    assert!(
        log.lines()
            .any(|line| line.contains("WARN") && line.contains(OUTAGE)),
        "{log}"
    );
    assert!(log.contains("daemon catalog unavailable"), "{log}");
    assert_eq!(pending().len(), before + 1);
}

async fn wait_for_verdict(
    service: &WebSearchService,
    engine: &GovernanceEngine<CountingCredentials, MockTransport>,
    context: &str,
) {
    timeout(crate::bounded::HANG_GUARD, async {
        for n in 0.. {
            let args = json!({"query": format!("verdict {context} {n}")});
            if let Err(refusal) = service.search(engine, "direct", args.as_object().unwrap()) {
                assert_eq!(refusal.code(), "spend_limit_reached", "{context}");
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the warmed route should deliver verdicts {context}"));
}

struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_daemon_web_search_budget_verdicts_attribution_and_outages() {
    let vendor = StubRestServer::start(
        vec![StubRestRoute::new(
            "POST",
            "/search",
            200,
            json!({"results":[{"url":"https://example.com","title":"Local fixture result"},{"title":"Unusable result still returned by the vendor"}]}),
        )],
        None,
    )
    .unwrap();
    let catalog = Scratch::directory("web-search-budget-catalog");
    let exa = fs::read_to_string(shipped_catalog_dir().join("exa_rest.jsonc")).unwrap();
    fs::write(
        catalog.join("exa_rest.jsonc"),
        exa.replace("https://api.exa.ai", vendor.endpoint()),
    )
    .unwrap();
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["prefrontal", "striatum", "astrocyte"],
    )
    .await;
    let (mut owner, nonce) = peer_registration(&connection, &daemon, "prefrontal", &[], &[]).await;
    let plexus = Principal::Reserved {
        module_id: MODULE_ID.into(),
    };
    let router = routing_peer(&connection, &daemon, plexus.clone()).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    let exa = enroll_exa(&mut operator).await;

    let carriers =
        json!([{"principal":{"kind":"reserved","module_id":"plexus"},"targets":["striatum"]}]);
    let synced = federated_control(&mut owner, 2, json!({"op":"scope.sync","generation":1,"scopes":[
        {"ref":"budget-head","scope_epoch":1,"kind":"head","attributes":{"agent_id":"example-head"},"carriers":carriers},
        {"ref":"budget-worker","scope_epoch":1,"kind":"worker","attributes":{"on_behalf_of_agent":"example-alfonso"},
            "parent":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":"budget-head","scope_epoch":1},
            "project_id":"example-project","carriers":carriers},
        {"ref":"budget-side-chat","scope_epoch":1,"kind":"ephemeral","billed_to_parent":true,
            "parent":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":"budget-worker","scope_epoch":1},
            "carriers":carriers},
        {"ref":"budget-side-worker","scope_epoch":1,"kind":"worker","billed_to_parent":true,
            "parent":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":"budget-worker","scope_epoch":1},
            "carriers":carriers}
    ]})).await;
    let results = synced["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert!(
        results.iter().all(|result| result["outcome"] == "created"),
        "{synced}"
    );
    let mut head = search_route(&connection, &nonce, "budget-head", false).await;
    let mut worker = search_route(&connection, &nonce, "budget-worker", false).await;
    let mut v1 = search_route(&connection, &nonce, "budget-worker", true).await;

    let read_log = daemon.directory.join("vault-reads");
    let warning_count = |marker: &str| {
        fleet_log_files(&daemon.directory.join("home"))
            .iter()
            .map(|path| {
                fs::read_to_string(path)
                    .unwrap_or_default()
                    .lines()
                    .filter(|line| line.contains(marker))
                    .count()
            })
            .sum::<usize>()
    };
    const OUTAGE: &str = "Spending Tracker unavailable; paid web searches";
    const RECOVERY: &str = "Spending Tracker recovered; paid web searches";
    // Logged only by test-support builds, each time the budget route reads
    // a catalog snapshot.
    const TRACKER_ABSENT: &str = "is_tracker_installed=false";

    // Search only once the budget route has read a catalog without the Tracker.
    // Until then a search would rightly warn about an unavailable Tracker.
    let wait_for_absent_read = |earlier: usize| async move {
        timeout(crate::bounded::HANG_GUARD, async {
            while warning_count(TRACKER_ABSENT) == earlier {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Service Connections should read the catalog without the Tracker");
    };
    let absent_reads = warning_count(TRACKER_ABSENT);
    set_tracker_installed(&mut operator, &daemon, false).await;
    wait_for_absent_read(absent_reads).await;

    for query in ["no owner first", "no owner second"] {
        let body = federated_body(search(&mut head, query).await);
        assert!(body.get("result").is_some(), "{body}");
    }
    assert_eq!(warning_count(OUTAGE), 0, "no Tracker was installed");
    assert_eq!(warning_count("holding pending usage reports for retry"), 0);
    set_tracker_installed(&mut operator, &daemon, true).await;
    let budget = budget_peer(&connection, &daemon, plexus.clone()).await;
    let (body, initial_probes) = budget
        .search_until_verdict(&mut worker, "the owner was installed")
        .await;
    assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
    let initial_verdicts = budget.calls("budget.verdict");
    assert_eq!(initial_verdicts.len(), 1);
    budget
        .assert_worker_probe_usage(initial_probes, &initial_verdicts)
        .await;
    let initial_outages = usize::from(initial_probes > 0);
    assert_eq!(warning_count(OUTAGE), initial_outages);
    assert_eq!(warning_count(RECOVERY), initial_outages);

    let spoof = federated_body(send_tool_request(&mut worker.0, worker.1, 4, manifest::WEB_SEARCH_TOOL,
        json!({"query":"identity from arguments", "agent_id":"not-stamped", "project_id":"not-stamped"})).await);
    assert_eq!(spoof["error"]["code"], "invalid_query", "{spoof}");
    assert_eq!(
        budget.calls("budget.verdict").len(),
        1,
        "arguments must not reach the budget owner"
    );
    for (sample_name, format) in [
        ("refuse", "legacy"),
        ("refuse", "tool-result-v1"),
        ("pending", "legacy"),
        ("pending", "tool-result-v1"),
    ] {
        let is_v1 = format == "tool-result-v1";
        let answer = sample(&format!("verdict-{sample_name}"));
        budget.set_answer(Some(answer.clone()));
        let detail = if sample_name == "pending" {
            json!({"limit":answer["limit"],"card_id":answer["card_id"]})
        } else {
            json!({"limit":answer["limit"]})
        };
        assert_reply_sample(
            search(
                if is_v1 { &mut v1 } else { &mut worker },
                "spending limit test",
            )
            .await,
            &format!("{sample_name}.{format}.json"),
            is_v1,
            detail,
        );
    }
    assert_eq!(
        budget.calls("budget.verdict").len(),
        5,
        "neither refusal is cached"
    );
    let calls = budget.calls("budget.verdict");
    assert_verdict_request_sample(&calls[1]);

    for (field, value) in [
        ("scope", "workspace"),
        ("scope", "workspace"),
        ("scope", "fleet"),
        ("period", "week"),
        ("period", "week"),
    ] {
        let mut unknown = sample("verdict-pending");
        unknown["limit"][field] = json!(value);
        budget.set_answer(Some(unknown));
        let body = federated_body(search(&mut worker, "unreadable limit").await);
        assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
        assert_eq!(body["error"]["transmission"], "not_sent");
        assert!(body["error"].get("detail").is_none());
    }
    budget.set_answer(Some(sample("verdict-allow")));
    let allowed = federated_body(search(&mut head, "spending limit test").await);
    assert!(allowed.get("result").is_some(), "{allowed}");
    let calls = budget.calls("budget.verdict");
    assert_eq!(calls.last().unwrap()["params"]["agent_id"], "example-head");
    assert!(calls.last().unwrap()["params"].get("project_id").is_none());

    budget.set_answer(Some(sample("verdict-allow-with-hold")));
    for (price, query, kind, estimate, reports, capture_name) in [
        (
            PRICE,
            "paid and allowed",
            "observed",
            10_000_000,
            2,
            "search-held.request.json",
        ),
        (
            PRICE_PER_RESULT,
            "paid per result",
            "billed",
            15_000_000,
            3,
            "search-held-per-result.request.json",
        ),
    ] {
        router.set_answer(Some(serde_json::from_str(price).unwrap()));
        let body = federated_body(search(&mut worker, query).await);
        assert_eq!(body["result"]["cached"], false, "{body}");
        assert_eq!(body["result"]["results"].as_array().unwrap().len(), 1);
        budget.wait_usage(initial_probes + reports).await;
        assert_eq!(
            budget.calls("spend.event.ingest").len(),
            initial_probes + reports
        );
        let verdict = budget.calls("budget.verdict").pop().unwrap();
        assert_eq!(verdict["params"]["est_cost_nanos"], estimate);
        let request_id = verdict["params"]["request_id"].as_str().unwrap();
        let reference = request_id.strip_prefix("plexus:ws:").unwrap();
        budget.assert_usage_frame(
            reference,
            expected_usage(
                reference,
                "exa",
                "search",
                json!({"agent_id":"example-alfonso","project_id":"example-project"}),
                Some(request_id),
                Some(kind),
            ),
            capture_name,
        );
    }
    let count = budget.calls("budget.verdict").len();
    let body = federated_body(search(&mut worker, "paid and allowed").await);
    assert_eq!(body["result"]["cached"], true, "{body}");
    assert_eq!(budget.calls("budget.verdict").len(), count);
    assert!(
        budget.calls("budget.release").is_empty(),
        "a sent search keeps its hold"
    );

    router.set_answer(None);
    let body = federated_body(search(&mut head, "unpriced route").await);
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(budget.calls("budget.verdict").len(), count);
    // The older owner never gets an unpriced verdict request, but the vendor
    // call still used a key and must produce an ordinary usage report.
    budget.wait_usage(initial_probes + 4).await;
    let reports = budget.calls("spend.event.ingest");
    assert_eq!(reports.len(), initial_probes + 4);
    let reference = reports.last().unwrap()["params"]["producer_ref"]
        .as_str()
        .unwrap();
    budget.assert_usage_frame(
        reference,
        expected_usage(
            reference,
            "exa",
            "search",
            json!({"agent_id":"example-head"}),
            None,
            Some("observed"),
        ),
        "unpriced-legacy-owner.request.json",
    );
    router.set_answer(Some(serde_json::from_str(PRICE).unwrap()));

    assert_eq!(warning_count(OUTAGE), initial_outages);
    assert_eq!(warning_count(RECOVERY), initial_outages);
    budget.set_answer(None);
    for (index, query) in ["slow owner first", "slow owner second"]
        .into_iter()
        .enumerate()
    {
        let now = Instant::now();
        let body = federated_body(search(&mut head, query).await);
        assert!(body.get("result").is_some(), "{body}");
        if index == 0 {
            assert!(
                (Duration::from_millis(270)..Duration::from_secs(2)).contains(&now.elapsed()),
                "a slow owner should add only the verdict deadline, elapsed {:?}",
                now.elapsed()
            );
        }
    }
    // The second search may already have the new route or find it still warming.
    assert!((count + 1..=count + 2).contains(&budget.calls("budget.verdict").len()));
    assert_eq!(
        warning_count(OUTAGE),
        initial_outages + 1,
        "an installed Tracker that never replies warns once"
    );
    assert_eq!(warning_count("budget.verdict timeout"), 1);
    assert_eq!(
        warning_count("unrecognized limit; paid web search refused limit=scope value=workspace"),
        1
    );
    assert_eq!(
        warning_count("unrecognized limit; paid web search refused limit=scope value=fleet"),
        1
    );
    assert_eq!(
        warning_count("unrecognized limit; paid web search refused limit=period value=week"),
        1
    );

    // Web searches report the same catalog row, so pick the invoke's report
    // as the one that was not there before the call. Wait for every earlier
    // search to report first, so a late search report cannot be mistaken
    // for it.
    budget.wait_usage(initial_probes + 6).await;
    let earlier = budget
        .calls("spend.event.ingest")
        .iter()
        .map(|call| call["params"]["producer_ref"].clone())
        .collect::<Vec<_>>();
    let invoked = federated_body(send_tool_request(&mut worker.0, worker.1, 200,
        manifest::INVOKE_TOOL, json!({"op":"call","connection":exa,"action":"search","args":{"query":"invoke usage fixture"}})).await);
    assert!(invoked.get("result").is_some(), "{invoked}");
    budget.wait_usage(initial_probes + 7).await;
    let invokes = budget.calls("spend.event.ingest");
    assert_eq!(invokes.len(), earlier.len() + 1);
    let invoke = invokes
        .iter()
        .find(|call| !earlier.contains(&call["params"]["producer_ref"]))
        .unwrap();
    let reference = invoke["params"]["producer_ref"].as_str().unwrap();
    // The reviewed manifest bills Exa's search action as the catalog's
    // exa/search row, not the app key `exa_rest`.
    budget.assert_usage_frame(
        reference,
        expected_usage(
            reference,
            "exa",
            "search",
            json!({"agent_id":"example-alfonso","project_id":"example-project"}),
            None,
            None,
        ),
        "connector-invoke.request.json",
    );

    budget.set_answer(Some(sample("verdict-refuse")));
    let body =
        federated_body(search(&mut head, "the owner can enforce limits after a timeout").await);
    assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
    assert_eq!(warning_count(RECOVERY), initial_outages + 1);
    for (reason, error, answer, expected_outages) in [
        (
            // The log writer escapes the quotes inside a quoted field value.
            r#"budget.verdict refusal code=\"malformed\" field=\"est_cost_nanos\""#,
            Some(
                json!({"code":"malformed","message":"fixture refused verdict","detail":{"field":"est_cost_nanos"}}),
            ),
            None,
            2,
        ),
        (
            "budget.verdict reply decode failure",
            None,
            Some(json!({"wrong":"verdict response"})),
            3,
        ),
    ] {
        allow_again(&budget, &mut head, expected_outages).await;
        budget.set_refusal(error);
        budget.set_answer(answer);
        for n in 0..2 {
            let body = federated_body(
                search(&mut head, &format!("budget failure {expected_outages} {n}")).await,
            );
            assert!(body.get("result").is_some(), "{body}");
        }
        assert_eq!(warning_count(reason), 1, "{reason}");
        assert_eq!(warning_count(OUTAGE), initial_outages + expected_outages);
        budget.set_refusal(None);
        budget.set_answer(Some(sample("verdict-refuse")));
        let body = federated_body(search(&mut head, "the owner can enforce limits again").await);
        assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
        assert_eq!(warning_count(RECOVERY), initial_outages + expected_outages);
    }

    allow_again(&budget, &mut head, 4).await;

    // Let the four unchecked searches and the three allowed ones report before
    // replacing the stand-in.
    budget.wait_usage(initial_probes + 14).await;
    let mut verdicts = budget.calls("budget.verdict");
    let absent_reads = warning_count(TRACKER_ABSENT);
    drop(budget);
    set_tracker_installed(&mut operator, &daemon, false).await;
    wait_for_absent_read(absent_reads).await;
    let body = federated_body(search(&mut head, "running owner went away").await);
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(warning_count(OUTAGE), initial_outages + 3);
    set_tracker_installed(&mut operator, &daemon, true).await;
    let budget = budget_peer(&connection, &daemon, plexus).await;
    let (body, unchecked_probes) = budget
        .search_until_verdict(&mut worker, "the owner returned")
        .await;
    assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
    assert_eq!(budget.calls("budget.verdict").len(), 1);
    let expected_outages = initial_outages + 3 + usize::from(unchecked_probes > 0);
    assert_eq!(warning_count(OUTAGE), expected_outages);
    assert_eq!(warning_count(RECOVERY), expected_outages);

    // A side chat that is billed to the worker's session spends for its Fonso
    // and project, whatever its own kind. It doesn't read with the Fonso's bot.
    for scope in ["budget-side-chat", "budget-side-worker"] {
        let mut side_chat = search_route(&connection, &nonce, scope, false).await;
        let body = federated_body(search(&mut side_chat, scope).await);
        assert_eq!(body["error"]["code"], "spend_limit_reached", "{body}");
        let asked = budget.calls("budget.verdict").pop().unwrap();
        assert_eq!(asked["params"]["agent_id"], "example-alfonso", "{scope}");
        assert_eq!(asked["params"]["project_id"], "example-project", "{scope}");
        let read = federated_body(
            send_tool_request(
                &mut side_chat.0,
                side_chat.1,
                4,
                manifest::GITHUB_READ_TOOL,
                json!({"action":"github.repo.get","repository":"o/x","args":{"path":""}}),
            )
            .await,
        );
        assert_eq!(read["error"]["code"], "agent_identity_required", "{read}");
    }

    fs::write(read_log.with_extension("unavailable"), "").unwrap();
    budget.set_answer(Some(sample("verdict-allow-with-hold")));
    let body = federated_body(search(&mut worker, "paid but not sent").await);
    assert!(body.get("error").is_some(), "{body}");
    let release = budget.calls("budget.release");
    assert_eq!(release.len(), 1);
    assert_eq!(release[0]["params"], sample("release-request"));
    let returned_verdicts = budget.calls("budget.verdict");
    assert_eq!(returned_verdicts.len(), 4);
    budget
        .assert_worker_probe_usage(unchecked_probes, &returned_verdicts)
        .await;
    budget.capture_last("budget.verdict", "budget.verdict.request.json");
    budget.capture_last("budget.release", "budget.release.request.json");

    verdicts.extend(returned_verdicts);
    let mut ids = HashSet::new();
    for call in verdicts {
        let params = &call["params"];
        let id = params["request_id"].as_str().unwrap();
        assert!(
            id.starts_with("plexus:ws:")
                && id.len() <= 100
                && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
        );
        assert!(ids.insert(id.to_owned()), "reused attempt id: {id}");
        assert_eq!(params["kind"], "search");
        assert!(params.get("hold_id").is_none());
    }
}

fn expected_usage(
    reference: &str,
    provider: &str,
    model: &str,
    owner: Value,
    hold: Option<&str>,
    results_kind: Option<&str>,
) -> Value {
    // The pinned Spending Tracker fixture defines the ingest request layout.
    // Keep that layout and substitute the values specific to the Plexus call.
    let mut request: Value = serde_json::from_str(include_str!(
        "../fixtures/usage-reports/pushed-report.request.json"
    ))
    .unwrap();
    let params = request["params"].as_object_mut().unwrap();
    // The Tracker sample still shows the optional charge basis, but Plexus
    // leaves it out: the Tracker reads the basis from the vault instead.
    params.remove("charge_basis");
    // Without the basis, the Tracker prices the call by the vault credential
    // it was sent with, so every report names that credential.
    params.insert("auth_selection".into(), json!(EXA_CREDENTIAL));
    if let Some(hold) = hold {
        params.insert("budget_request_id".into(), json!(hold));
    } else {
        params.remove("budget_request_id");
    }
    params.insert("producer".into(), json!("plexus"));
    params.insert("producer_ref".into(), json!(reference));
    params.insert("provider".into(), json!(provider));
    params.insert("model".into(), json!(model));
    params.insert("owner".into(), owner);
    let measurement = |kind, role, unit, count| {
        json!({"kind":kind, "quantity_exponent":0,
        "quantity_units":count,"role":role,"source":"plexus","unit":unit})
    };
    let mut measurements = vec![measurement("billed", "request", "request", 1)];
    if let Some(kind) = results_kind {
        measurements.push(measurement(kind, "output", "result", 2));
    }
    params.insert("measurements".into(), json!(measurements));
    request
}
