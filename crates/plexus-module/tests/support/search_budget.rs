//! Paid web search over the real supervisor, with supervised budget and routing peers.

use super::*;
use plexus_core::web_search::routing::fake::FakeRouter;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Instant;
use subc_protocol::manifest::{
    CapabilityDeclarations, ManagementOperation, ManagementOperationKind,
};

const FIXTURES: &str = "tests/fixtures/web-search-spend-limit-v1";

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
}

struct RecordedCall {
    envelope: Value,
    wire: Vec<u8>,
}

impl Peer {
    fn spawn(mut stream: TcpStream, answer: Value) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let records = calls.clone();
        let answer = Arc::new(Mutex::new(Some(answer)));
        let scripted = answer.clone();
        let task = tokio::spawn(async move {
            while let Some(frame) = read_frame(&mut stream).await.unwrap() {
                if frame.header.ty != FrameType::Request {
                    continue;
                }
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                let body = if frame.header.channel == 0 {
                    assert_eq!(request["op"], "route.bind");
                    assert_eq!(
                        request["principal"],
                        json!({"kind":"reserved","module_id":"plexus"})
                    );
                    json!({"op":"route.bind"})
                } else {
                    records.lock().unwrap().push(RecordedCall {
                        envelope: request.clone(),
                        wire: frame.body.to_vec(),
                    });
                    match request["method"].as_str().unwrap() {
                        "role.describe" => json!({"result":FakeRouter::serving_search_describe()}),
                        "route.select" => {
                            let mut result = json!({"decision_id":"search-decision","engine":{"provider":"exa","model":"search"}});
                            if let Some(price) = scripted.lock().unwrap().clone() {
                                result["price"] = price;
                            }
                            json!({"result":result})
                        }
                        "route.report" => json!({"result":{}}),
                        "budget.verdict" => {
                            let Some(reply) = scripted.lock().unwrap().clone() else {
                                continue;
                            };
                            reply
                        }
                        "budget.release" => sample("release-released"),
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
        Self {
            task,
            calls,
            answer,
        }
    }

    fn set_answer(&self, answer: Option<Value>) {
        *self.answer.lock().unwrap() = answer;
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

    fn capture_last(&self, method: &str, filename: &str) {
        let calls = self.calls.lock().unwrap();
        let call = calls
            .iter()
            .rev()
            .find(|call| call.envelope["method"] == method)
            .unwrap();
        capture(filename, &call.wire);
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

fn capture(name: &str, body: &[u8]) -> bool {
    let Some(dir) = std::env::var_os("PLEXUS_REGENERATE_SEARCH_BUDGET_CAPTURES") else {
        return false;
    };
    let mut bytes = body.to_vec();
    bytes.push(b'\n');
    fs::write(Path::new(&dir).join(name), bytes).unwrap();
    true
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

const PRICE: &str = r#"{"basis":"metered","rates":{"request.per_request":{"rate":0.01},"output.per_result":{"rate":0.001}}}"#;

async fn enroll_exa(client: &mut TcpStream) {
    wait_for_module_catalog(client).await;
    let tools = open_live_route(client).await;
    wait_for_connector_home_held(client, tools).await;
    let admin = open_management_route(client).await;
    let issued = federated_body(send_management_request(client, admin, 40, "plexus.admin.issue_ticket",
        json!({"app_key":"exa_rest","credential_id":"test:search-budget","risk_ceiling":"read","action_selectors":["search"]})).await);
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
    let grant = federated_body(send_management_request(client, admin, 42, "plexus.admin.grant",
        json!({"connection_id":issued["result"]["connection_id"],"grantee_principal":"reserved:prefrontal",
            "authority_kind":"invoke","risk_ceiling":"read","action_selectors":["search"]})).await);
    assert!(grant.get("result").is_some(), "{grant}");
}

async fn wait_for_peer(client: &mut TcpStream, id: &str) {
    timeout(Duration::from_secs(5), async {
        loop {
            let reply = federated_control(client, 50, json!({"op":"catalog.list"})).await;
            if reply["modules"].as_array().unwrap().iter().any(|entry| {
                entry["module_id"] == id
                    && entry["nonce_verified"] == true
                    && entry.get("state").is_none_or(|state| state == "running")
            }) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("waiting for running {id}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_daemon_web_search_budget_verdicts_attribution_and_outages() {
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
    let (router, _) = peer_registration(
        &connection,
        &daemon,
        "striatum",
        &["routing/v1", "call-modes/v1", "scope-on-behalf-of/v1"],
        &["role.describe", "route.select", "route.report"],
    )
    .await;
    let router = Peer::spawn(router, serde_json::from_str(PRICE).unwrap());
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    enroll_exa(&mut operator).await;

    let carriers =
        json!([{"principal":{"kind":"reserved","module_id":"plexus"},"targets":["striatum"]}]);
    let synced = federated_control(&mut owner, 2, json!({"op":"scope.sync","generation":1,"scopes":[
        {"ref":"budget-head","scope_epoch":1,"kind":"head","attributes":{"agent_id":"example-head"},"carriers":carriers},
        {"ref":"budget-worker","scope_epoch":1,"kind":"worker","attributes":{"on_behalf_of_agent":"example-alfonso"},
            "parent":{"owner":{"kind":"reserved","module_id":"prefrontal"},"ref":"budget-head","scope_epoch":1},
            "project_id":"example-project","carriers":carriers}
    ]})).await;
    let results = synced["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(
        results.iter().all(|result| result["outcome"] == "created"),
        "{synced}"
    );
    let mut head = search_route(&connection, &nonce, "budget-head", false).await;
    let mut worker = search_route(&connection, &nonce, "budget-worker", false).await;
    let mut v1 = search_route(&connection, &nonce, "budget-worker", true).await;

    let read_log = daemon.directory.join("vault-reads");
    let vault_reads = || {
        fs::read_to_string(&read_log)
            .unwrap_or_default()
            .lines()
            .count()
    };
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

    for query in ["no owner first", "no owner second"] {
        let body = federated_body(search(&mut head, query).await);
        assert!(body.get("result").is_some(), "{body}");
    }
    let (budget, _) = peer_registration(
        &connection,
        &daemon,
        "astrocyte",
        &["budget/v1"],
        &["budget.verdict", "budget.release"],
    )
    .await;
    let budget = Peer::spawn(budget, sample("verdict-refuse"));
    wait_for_peer(&mut operator, "astrocyte").await;

    let before = vault_reads();
    assert!(
        before > 0,
        "allowed searches must exercise the vault fixture"
    );
    let spoof = federated_body(send_tool_request(&mut worker.0, worker.1, 4, manifest::WEB_SEARCH_TOOL,
        json!({"query":"identity from arguments", "agent_id":"not-stamped", "project_id":"not-stamped"})).await);
    assert_eq!(spoof["error"]["code"], "invalid_query", "{spoof}");
    assert!(
        budget.calls("budget.verdict").is_empty(),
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
        vault_reads(),
        before,
        "budget refusals must not read the key"
    );
    assert_eq!(
        budget.calls("budget.verdict").len(),
        4,
        "neither refusal is cached"
    );
    let calls = budget.calls("budget.verdict");
    assert_eq!(calls[0]["params"]["agent_id"], "example-alfonso");
    assert_eq!(calls[0]["params"]["project_id"], "example-project");
    assert_eq!(calls[0]["params"]["est_cost_nanos"], 15_000_000);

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
    assert_eq!(
        vault_reads(),
        before,
        "unknown limit refusals must not read the key"
    );

    budget.set_answer(Some(sample("verdict-allow")));
    let allowed = federated_body(search(&mut head, "spending limit test").await);
    assert!(allowed.get("result").is_some(), "{allowed}");
    assert_eq!(
        vault_reads(),
        before + 1,
        "the allowed attempt reads the vault"
    );
    let calls = budget.calls("budget.verdict");
    assert_eq!(calls.last().unwrap()["params"]["agent_id"], "example-head");
    assert!(calls.last().unwrap()["params"].get("project_id").is_none());

    budget.set_answer(Some(sample("verdict-allow-with-hold")));
    let body = federated_body(search(&mut worker, "paid and allowed").await);
    assert_eq!(body["result"]["cached"], false, "{body}");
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
    router.set_answer(Some(serde_json::from_str(PRICE).unwrap()));

    assert_eq!(
        warning_count(OUTAGE),
        1,
        "absent and repeated calls are one outage"
    );
    budget.set_answer(None);
    for query in ["slow owner first", "slow owner second"] {
        let now = Instant::now();
        let body = federated_body(search(&mut head, query).await);
        assert!(body.get("result").is_some(), "{body}");
        assert!(
            (Duration::from_millis(270)..Duration::from_secs(2)).contains(&now.elapsed()),
            "a slow owner should add only the verdict deadline, elapsed {:?}",
            now.elapsed()
        );
    }
    assert_eq!(budget.calls("budget.verdict").len(), count + 2);
    assert_eq!(
        warning_count(OUTAGE),
        2,
        "the next outage warns once after recovery"
    );
    assert_eq!(warning_count("unrecognized limit scope \"workspace\""), 1);
    assert_eq!(warning_count("unrecognized limit scope \"fleet\""), 1);
    assert_eq!(warning_count("unrecognized limit period \"week\""), 1);

    fs::write(read_log.with_extension("unavailable"), "").unwrap();
    budget.set_answer(Some(sample("verdict-allow-with-hold")));
    let body = federated_body(search(&mut worker, "paid but not sent").await);
    assert!(body.get("error").is_some(), "{body}");
    let release = budget.calls("budget.release");
    assert_eq!(release.len(), 1);
    assert_eq!(release[0]["params"], sample("release-request"));
    budget.capture_last("budget.verdict", "budget.verdict.request.json");
    budget.capture_last("budget.release", "budget.release.request.json");

    let mut ids = HashSet::new();
    for call in budget.calls("budget.verdict") {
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
