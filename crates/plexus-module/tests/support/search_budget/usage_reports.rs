//! Pinned Spending Tracker request bodies from live `web_search` tool calls.
//!
//! Regenerate with:
//! `PLEXUS_REGENERATE_SEARCH_USAGE_REPORTS=1 cargo test --locked -p plexus-module --features plexus-module/test-support --test conformance search_budget::usage_reports::`

use super::*;
use plexus_conformance::stub_server::{StubMcpServer, StubTool};
use plexus_core::manifest::{ActionBaseline, HttpMethod, IngestedManifest};
use plexus_core::web_search::providers::{
    provider_named, ProviderName, VaultCredential, SEARCH_ROUTES,
};
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &str = "tests/fixtures/search-usage-reports-v1";
const REGENERATE: &str = "PLEXUS_REGENERATE_SEARCH_USAGE_REPORTS";
const NOW: i64 = 1_750_000_000_000;

struct SearchCase {
    provider: &'static ProviderName,
    route_provider: &'static str,
    route_model: &'static str,
    credential_id: &'static str,
    filename: String,
    connection_id: String,
    _vendor: Vendor,
}

#[allow(dead_code)] // Held so that the server stays up.
enum Vendor {
    Rest(StubRestServer),
    Mcp(StubMcpServer),
}

/// The routes whose searches are reported. A search on the person's own
/// server costs nothing and reports nothing.
fn reported_routes() -> Vec<&'static (&'static str, &'static str, &'static str)> {
    SEARCH_ROUTES
        .iter()
        .filter(|(name, _, _)| *name != "searxng")
        .collect()
}

fn manifest(provider: &ProviderName) -> (String, String, IngestedManifest) {
    let filename = Path::new(provider.manifest)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let source = fs::read_to_string(shipped_catalog_dir().join(&filename)).unwrap();
    let manifest =
        ingest_value(serde_json::from_str(&subc_jsonc::jsonc_to_json(&source).unwrap()).unwrap())
            .unwrap();
    (filename, source, manifest)
}

fn search_reply(provider: &str) -> Value {
    let item = json!({
        "url":format!("https://example.com/{provider}"),
        "title":"Fixture result",
        "text":"Fixture excerpt",
        "content":"Fixture excerpt",
        "snippet":"Fixture excerpt",
        "description":"Fixture excerpt"
    });
    match provider {
        "brave" => json!({"web":{"results":[item]}}),
        "kimi" => json!({"search_results":[item]}),
        "kagi" => json!({"data":{"search":[item]}}),
        "firecrawl" => json!({"success":true,"data":{"web":[item]}}),
        "jina" => json!({"data":[item]}),
        _ => json!({"results":[item]}),
    }
}

fn stub_route(action: &ActionBaseline, body: Value) -> StubRestRoute {
    let http = action.http.as_ref().unwrap();
    let method = match http.method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
    };
    let path = if http.method == HttpMethod::Get {
        // The stub matches the raw request target, including its query string.
        // A final-segment placeholder accepts that target without pinning the
        // backend's encoded filters or changing the reviewed GET path.
        let (prefix, _) = http.path.rsplit_once('/').unwrap();
        format!("{prefix}/{{request_target}}")
    } else {
        http.path.clone()
    };
    StubRestRoute::new(method, path, 200, body)
}

fn rest_routes(
    name: &str,
    provider: &ProviderName,
    manifest: &IngestedManifest,
) -> Vec<StubRestRoute> {
    manifest
        .manifest
        .actions_baseline
        .iter()
        .filter(|action| action.name == provider.action || name == "exa")
        .map(|action| {
            let body = if action.name == provider.action {
                search_reply(name)
            } else {
                json!({"results":[]})
            };
            stub_route(action, body)
        })
        .collect()
}

fn prepare_cases(catalog: &Path) -> Vec<SearchCase> {
    reported_routes()
        .into_iter()
        .map(|(name, route_provider, route_model)| {
            let provider = provider_named(name).unwrap();
            let (filename, source, manifest) = manifest(provider);
            let vendor = if *name == "zai" {
                let schema = json!({
                    "type":"object",
                    "properties":{"search_query":{"type":"string"}},
                    "required":["search_query"]
                });
                let tool =
                    StubTool::new(provider.action, schema).replying(search_reply(name).to_string());
                Vendor::Mcp(StubMcpServer::start(vec![tool]).unwrap())
            } else {
                Vendor::Rest(
                    StubRestServer::start(rest_routes(name, provider, &manifest), None).unwrap(),
                )
            };
            let endpoint = match &vendor {
                Vendor::Rest(server) => server.endpoint().to_owned(),
                Vendor::Mcp(server) => server.endpoint().to_owned(),
            };
            fs::write(
                catalog.join(filename),
                source.replace(&manifest.manifest.transport.url, &endpoint),
            )
            .unwrap();
            let credential_id = match provider.credential {
                VaultCredential::Required(id) | VaultCredential::Optional(id) => id,
            };
            SearchCase {
                provider,
                route_provider,
                route_model,
                credential_id,
                filename: format!("{name}-search.request.json"),
                connection_id: String::new(),
                _vendor: vendor,
            }
        })
        .collect()
}

async fn enroll_provider(
    client: &mut TcpStream,
    provider: &ProviderName,
    credential_id: &str,
) -> String {
    let action_selectors = if provider.name == "exa" {
        vec!["search", "get_contents", "find_similar"]
    } else {
        vec![provider.action]
    };
    wait_for_module_catalog(client).await;
    let tools = open_live_route(client).await;
    let admin = open_management_route(client).await;
    let issued = federated_body(
        send_management_request(
            client,
            admin,
            40,
            "plexus.admin.issue_ticket",
            json!({
                "app_key":provider.app_key,
                "credential_id":credential_id,
                "risk_ceiling":"read",
                "action_selectors":action_selectors.clone()
            }),
        )
        .await,
    );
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
    let connection_id = issued["result"]["connection_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let grant = federated_body(
        send_management_request(
            client,
            admin,
            42,
            "plexus.admin.grant",
            json!({
                "connection_id":connection_id.clone(),
                "grantee_principal":"reserved:prefrontal",
                "authority_kind":"invoke",
                "risk_ceiling":"read",
                "action_selectors":action_selectors
            }),
        )
        .await,
    );
    assert!(grant.get("result").is_some(), "{grant}");
    connection_id
}

fn normalized_usage(
    tracker: &Peer,
    filename: &str,
    provider: &str,
    model: &str,
    credential_id: &str,
    web_search: bool,
) -> Vec<u8> {
    let wire = {
        let calls = tracker.calls.lock().unwrap();
        calls
            .iter()
            .rev()
            .find(|call| call.envelope["method"] == "spend.event.ingest")
            .unwrap()
            .wire
            .clone()
    };
    let mut envelope: Value = serde_json::from_slice(&wire).unwrap();
    let params = &mut envelope["params"];
    assert_eq!(params["provider"], provider, "{filename}: live provider id");
    assert_eq!(params["model"], model, "{filename}");
    assert_eq!(
        params["auth_selection"], credential_id,
        "{filename}: paying credential"
    );
    assert_eq!(params["producer"], "plexus", "{filename}");
    assert!(params["producer_ref"]
        .as_str()
        .is_some_and(|id| !id.is_empty()));
    assert!(params["occurred_at_ms"].as_i64().is_some_and(|at| at > 0));
    assert!(params.get("charge_basis").is_none(), "{filename}");
    let result_measurement = web_search.then(|| {
        json!({
            "kind":"observed",
            "quantity_exponent":0,
            "quantity_units":1,
            "role":"output",
            "source":"plexus",
            "unit":"result"
        })
    });
    let mut measurements = vec![json!({
        "kind":"billed",
        "quantity_exponent":0,
        "quantity_units":1,
        "role":"request",
        "source":"plexus",
        "unit":"request"
    })];
    measurements.extend(result_measurement);
    assert_eq!(params["measurements"], json!(measurements), "{filename}");
    if web_search {
        assert!(params.get("budget_request_id").is_none(), "{filename}");
    }

    // The request id and wall clock are the only dynamic fields. Normalize them
    // exactly as the existing session-search captures do; every billing field
    // above is checked on the literal frame received from the live daemon.
    let reference = format!(
        "search-usage-{}",
        filename.trim_end_matches(".request.json")
    );
    params["producer_ref"] = json!(reference);
    params["occurred_at_ms"] = json!(NOW);
    serde_json::to_vec(&envelope).unwrap()
}

fn write_or_compare(dir: &Path, name: &str, bytes: &[u8], regenerate: bool) {
    let path = dir.join(name);
    if regenerate {
        fs::write(&path, bytes).unwrap();
    } else {
        let pinned = fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(pinned, bytes, "{}", path.display());
    }
}

fn pin_samples(samples: Vec<(String, Vec<u8>)>) {
    let regenerate = std::env::var(REGENERATE).as_deref() == Ok("1");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    if regenerate {
        fs::create_dir_all(&dir).unwrap();
    }
    let readme = fs::read(dir.join("README.md")).unwrap();
    let mut hashes = BTreeMap::from([(
        "README.md".to_owned(),
        plexus_core::jcs::sha256_hex(&readme),
    )]);
    let mut expected_names = BTreeSet::from(["README.md".to_owned(), "SHA256SUMS".to_owned()]);
    for (name, wire) in samples {
        let mut bytes = wire;
        bytes.push(b'\n');
        hashes.insert(name.clone(), plexus_core::jcs::sha256_hex(&bytes));
        expected_names.insert(name.clone());
        write_or_compare(&dir, &name, &bytes, regenerate);
    }
    if !regenerate {
        let actual_names = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .into_string()
                    .expect("UTF-8 fixture filename")
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(actual_names, expected_names, "fixture folder contents");
    }
    let mut sums = String::new();
    for (name, hash) in hashes {
        sums.push_str(&format!("{hash}  {name}\n"));
    }
    write_or_compare(&dir, "SHA256SUMS", sums.as_bytes(), regenerate);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_report_samples_cover_every_reported_search_route() {
    let catalog = Scratch::directory("search-usage-report-catalog");
    let mut cases = prepare_cases(catalog.path());
    assert_eq!(cases.len(), SEARCH_ROUTES.len() - 1);
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["prefrontal", "striatum", "astrocyte"],
    )
    .await;
    let plexus = Principal::Reserved {
        module_id: MODULE_ID.into(),
    };
    let router = routing_peer(&connection, &daemon, plexus.clone()).await;
    let tracker = budget_peer(&connection, &daemon, plexus).await;
    tracker.set_answer(Some(sample("verdict-allow")));
    let (mut owner, nonce) = peer_registration(&connection, &daemon, "prefrontal", &[], &[]).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "striatum").await;
    wait_for_peer(&mut operator, "astrocyte").await;
    for case in &mut cases {
        case.connection_id =
            enroll_provider(&mut operator, case.provider, case.credential_id).await;
    }

    let carriers = json!([
        {"principal":{"kind":"reserved","module_id":"plexus"},"targets":["striatum"]}
    ]);
    let synced = federated_control(
        &mut owner,
        2,
        json!({
            "op":"scope.sync",
            "generation":1,
            "scopes":[{
                "ref":"search-usage-reports-v1",
                "scope_epoch":1,
                "kind":"head",
                "carriers":carriers
            }]
        }),
    )
    .await;
    assert_eq!(synced["results"][0]["outcome"], "created", "{synced}");
    let mut route = search_route(&connection, &nonce, "search-usage-reports-v1", false).await;

    let mut samples = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        router.set_selection(case.route_provider, case.route_model);
        let body = federated_body(
            search(
                &mut route,
                &format!("live usage report for {}", case.provider.name),
            )
            .await,
        );
        assert_eq!(body["result"]["backend"], case.provider.name, "{body}");
        assert_eq!(body["result"]["cached"], false, "{body}");
        assert_eq!(body["result"]["results"].as_array().unwrap().len(), 1);
        tracker.wait_usage(index + 1).await;
        let bytes = normalized_usage(
            &tracker,
            &case.filename,
            case.route_provider,
            case.route_model,
            case.credential_id,
            true,
        );
        samples.push((case.filename.clone(), bytes));
    }

    // These are live callers of raw `invoke`, not additional web_search
    // providers. The facade reports usage only on this raw-invoke branch;
    // plugin tool calls use invoke_held and do not emit these reports.
    let exa = cases
        .iter()
        .find(|case| case.provider.name == "exa")
        .unwrap();
    for (offset, action, args, model, filename) in [
        (
            1_usize,
            "get_contents",
            json!({"urls":["https://example.com"]}),
            "contents",
            "exa-contents.request.json",
        ),
        (
            2_usize,
            "find_similar",
            json!({"url":"https://example.com"}),
            "find-similar",
            "exa-find-similar.request.json",
        ),
    ] {
        let body = federated_body(
            send_tool_request(
                &mut route.0,
                route.1,
                200 + offset as u64,
                manifest::INVOKE_TOOL,
                json!({
                    "op":"call",
                    "connection":exa.connection_id.clone(),
                    "action":action,
                    "args":args
                }),
            )
            .await,
        );
        assert!(body.get("result").is_some(), "{body}");
        tracker.wait_usage(cases.len() + offset).await;
        let bytes = normalized_usage(&tracker, filename, "exa", model, exa.credential_id, false);
        samples.push((filename.to_owned(), bytes));
    }
    assert_eq!(samples.len(), cases.len() + 2);
    assert_eq!(tracker.calls("spend.event.ingest").len(), samples.len());
    pin_samples(samples);
}
