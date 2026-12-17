use super::*;
use crate::catalog_consumer::{dispatch, picks::Fleet, CHECK};
use plexus_core::now_ms;
use plexus_core::storage::catalog_plugins::{PluginAccessState, PluginPickOffer};
use std::sync::Mutex;

const A: &str = "agent_0000000000000001";
const B: &str = "agent_0000000000000002";
const REVIEW: &str = "install-review-1";
const NOTION: &str = "@cortexkit/plugin-notion";

struct Peer<'a> {
    signed: &'a [&'a Signed],
    generation: Value,
    number: Option<u64>,
    prior_active: Option<Value>,
    status: Result<Value, &'static str>,
    calls: Mutex<Vec<&'static str>>,
}

impl<'a> Peer<'a> {
    fn new(id: &str, signed: &'a [&'a Signed]) -> Self {
        Self {
            signed,
            generation: generation(
                id,
                "ready",
                100,
                signed.iter().map(|s| s.pin.clone()).collect(),
            ),
            number: None,
            prior_active: None,
            status: Err("card_not_found"),
            calls: Mutex::default(),
        }
    }

    fn active(mut self) -> Self {
        self.generation["state"] = json!("active");
        self
    }

    fn card(self, status: Result<Value, &'static str>) -> Self {
        self.review(REVIEW, status)
    }

    fn review(mut self, card_id: &str, status: Result<Value, &'static str>) -> Self {
        self.generation["card_id"] = json!(card_id);
        self.status = status;
        self
    }

    fn calls(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| **call == method)
            .count()
    }

    async fn apply(
        &self,
        activation: &mut Activation,
        store: &PlexusStore,
        events: &Events,
    ) -> Result<(), Refusal> {
        activation.reconcile(store, self, |_, _| {}, events).await
    }
}

impl CatalogPeer for Peer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        self.calls.lock().unwrap().push(method);
        let bytes = match method {
            INSTALL_GENERATION => {
                return Ok(if self.generation["state"] == "active" {
                    json!({"generation":self.number,"active":self.generation,"ready":[]})
                } else {
                    json!({"generation":self.number,"active":self.prior_active,"ready":[self.generation]})
                });
            }
            ACK_ACTIVATION => {
                assert_eq!(
                    params,
                    json!({"target":"install","generation":self.generation["generation_id"]})
                );
                return Ok(json!({"generation":self.generation}));
            }
            picks::CARD_STATUS => {
                assert_eq!(params, json!({"card_id":self.generation["card_id"]}));
                return self
                    .status
                    .clone()
                    .map_err(|code| Refusal::new(code, "test status refusal"));
            }
            "catalog.read_blob" => self
                .signed
                .iter()
                .find(|s| s.pin["manifest_sha256"] == params["sha256"])
                .map(|s| s.package.as_slice()),
            "catalog.read_member" => self
                .signed
                .iter()
                .find(|s| s.pin["archive_sha256"] == params["archive_sha256"])
                .map(|s| match params["path"].as_str() {
                    Some("connector.json") => s.connector.as_slice(),
                    Some("GUIDE.md") => GUIDE,
                    path => panic!("unexpected path: {path:?}"),
                }),
            _ => panic!("unexpected method: {method}"),
        }
        .ok_or_else(|| Refusal::new("catalog_read_failed", "test peer has no matching blob"))?;
        Ok(chunk(
            bytes,
            params["offset"].as_u64().unwrap_or(0) as usize,
            params["length"].as_u64().unwrap_or(1024 * 1024) as usize,
        ))
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<Value>>);

impl PluginAccessSink for Events {
    fn changed(&self, changes: &[PluginPairChange]) {
        assert!(!changes.is_empty());
        self.0.lock().unwrap().extend(changes.iter().map(|change| json!({
            "agent_id":change.agent_id, "package":change.package,
            "state":match change.state { PluginAccessState::Granted => "granted", PluginAccessState::None => "none" },
        })));
    }
}

impl Events {
    fn take(&self) -> Vec<Value> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct FleetReply(Result<Value, Refusal>);

impl Fleet for FleetReply {
    async fn identity(&self) -> Result<Value, Refusal> {
        match &self.0 {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(Refusal::new(error.code, &error.detail)),
        }
    }
}

struct NoFleetLookup;

impl Fleet for NoFleetLookup {
    async fn identity(&self) -> Result<Value, Refusal> {
        panic!("no fleet lookup without exactly one candidate");
    }
}

fn fleet() -> FleetReply {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json"
    ))
    .unwrap();
    let mut result = vectors[0]["reply"]["result"].clone();
    result["agents"][1]["displayName"] = json!("Ada");
    result["agents"].as_array_mut().unwrap().reverse();
    FleetReply(Ok(result))
}

async fn check(store: &PlexusStore, signed: &[&Signed], fleet: &impl Fleet) -> Value {
    let peer = Peer::new("check", signed);
    let packages: Vec<_> = signed.iter().map(|s| s.pin.clone()).collect();
    dispatch(
        CHECK,
        &json!({"plan_id":"plan-1","packages":packages}),
        &peer,
        store,
        fleet,
    )
    .await
}

fn approved(digest: &str, ids: &[&str]) -> Value {
    json!({"state":"approved","picks_digest":digest,"selections":{"plexus":{"alfonsos":ids}}})
}

fn event(agent: &str, state: &str) -> Value {
    json!({"agent_id":agent,"package":PACKAGE,"state":state})
}

fn assert_fixture(file: &str, actual: Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-access-v1")
        .join(file);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&actual).unwrap());
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(bytes, std::fs::read_to_string(path).unwrap());
    }
}

fn variant(signed: &Signed, version: &str, change: impl FnOnce(&mut Value)) -> Signed {
    let mut connector: Value = serde_json::from_slice(&signed.connector).unwrap();
    change(&mut connector);
    Signed::with_changes(
        signed.pin["name"].as_str().unwrap(),
        version,
        AuthMode::None,
        connector,
        |_| {},
    )
}

fn stored_offer(store: &PlexusStore, reply: &Value) -> PluginPickOffer {
    let digest = reply["result"]["picks_digest"]
        .as_str()
        .expect("check returned picks");
    store
        .catalog_plugin_pick_offer(digest)
        .unwrap()
        .expect("check stored picks")
}

#[tokio::test]
async fn check_pins_labels_sorting_and_candidate_counts() {
    let store = crate::test_support::open_memory_store("catalog-plugin-check-picks");
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let preserving = variant(&v1, "1.1.0", |connector| {
        connector["actions_baseline"].as_array_mut().unwrap().pop();
    });
    let breaking = Signed::new(PACKAGE, "2.0.0", AuthMode::None);
    let notion = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let install = check(&store, &[&v1], &fleet()).await;
    let offer = stored_offer(&store, &install);
    assert_eq!(offer.package, PACKAGE);
    assert_eq!(offer.manifest_sha256, v1.pin["manifest_sha256"]);
    assert_eq!(
        offer.option_ids,
        [A.into(), B.into(), "agent_0000000000000003".into()].into()
    );
    let empty = check(&store, &[&v1], &FleetReply(Ok(json!({"agents":[]})))).await;
    let many = check(&store, &[&v1, &notion], &NoFleetLookup).await;
    let unavailable = check(&store, &[&v1], &FleetReply(Err(picks::fleet_unavailable()))).await;
    let mut activation = Activation::default();
    let events = Events::default();
    Peer::new("first", &[&notion])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let one_with_unchanged = check(&store, &[&notion, &v1], &fleet()).await;
    assert_eq!(stored_offer(&store, &one_with_unchanged).package, PACKAGE);
    assert_eq!(
        one_with_unchanged["result"]["picks_digest"],
        install["result"]["picks_digest"]
    );
    Peer::new("second", &[&v1])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let unchanged = check(&store, &[&v1], &NoFleetLookup).await;
    assert_eq!(unchanged.to_string(), empty.to_string());
    assert!(events.take().is_empty());
    let preserve = check(&store, &[&preserving], &fleet()).await;
    assert_eq!(
        stored_offer(&store, &preserve).manifest_sha256,
        preserving.pin["manifest_sha256"]
    );
    let breaks = check(&store, &[&breaking], &fleet()).await;
    assert_eq!(
        stored_offer(&store, &breaks).manifest_sha256,
        breaking.pin["manifest_sha256"]
    );
    assert_fixture(
        "check.json",
        json!({
            "install":install, "upgrade_preserving":preserve, "upgrade_revoking":breaks,
            "unchanged_and_new":one_with_unchanged, "empty_fleet":empty,
            "two_candidates":many, "unchanged":unchanged, "fleet_unavailable":unavailable,
        }),
    );
}

#[tokio::test]
async fn first_governed_read_uses_the_transport_registered_after_sign_in() {
    use plexus_core::{
        scope::CallScope, AuthorizationRequest, McpRemoteTransport, StubCredentialSource,
        TransportOutcome,
    };

    crate::test_support::assert_loopback_is_not_proxied();
    let (url, vendor) = crate::test_http::FixedRequestServer::start(
        1,
        "signed-in plugin",
        |_, request| {
            assert!(request.starts_with("GET /find HTTP/1.1"), "{request}");
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer signed-in-token\r\n"),
                "{request}"
            );
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()
        },
    );
    let mut connector: Value = serde_json::from_str(&linear(KEY)).unwrap();
    connector["transport"] = json!({"kind":"rest_api","url":url});
    connector["reuse_path"] = json!("openapi_shim");
    connector["resource_filters"]["write_enabling"] = json!([]);
    connector["actions_baseline"] = json!([{
        "name":"find", "risk":"read",
        "http":{"method":"GET", "path":"/find", "args_schema":{"type":"object"}}
    }]);
    let signed = Signed::with_changes(PACKAGE, "1.0.0", AuthMode::Oauth, connector, |_| {});
    let (_scratch, store) = fixture();
    let runtime = crate::ModuleRuntime::with_stub_credentials_and_mcp_transport(
        Arc::clone(&store),
        Arc::new(StubCredentialSource::with_default_success(
            b"signed-in-token".to_vec(),
        )),
        Arc::new(McpRemoteTransport::default()),
        None,
    );
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    };
    let reply = check(&store, &[&signed], &fleet()).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let offer = stored_offer(&store, &reply);
    let pins = [&signed];
    let peer = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    Activation::default()
        .reconcile(
            &store,
            &peer,
            |ids, refresh| refresh_tools(&state, ids, refresh),
            &Events::default(),
        )
        .await
        .unwrap();
    assert_binding(&state, "auth_required", None, None);
    assert!(!state.runtime.rest_transport.has_connection(ID));

    let credential = "oauth:linear";
    vault::Reconcile::default()
        .reconcile(&state, Some(&vault(vec![oauth(credential, "active")])))
        .unwrap();
    assert_binding(&state, "active", Some(credential), Some(credential));

    tokio::task::spawn_blocking(move || {
        let caller = plexus_core::storage::catalog_plugins::PLUGIN_CARRIER;
        let scope = CallScope {
            owner: plexus_core::github::PREFRONTAL_PRINCIPAL.into(),
            scope_ref: "head-1".into(),
            scope_epoch: 1,
            kind: Some("head".into()),
            parent: None,
            parent_state: None,
            agent_id: Some(A.into()),
            delegates: true,
            owner_authorized: true,
            flow_id: None,
        };
        let request = AuthorizationRequest::new(caller, ID, "find", json!({}))
            .with_scope(scope)
            .with_attributed_agent(A);
        let reservation = state.runtime.engine.authorize(request).unwrap();
        let outcome = state.runtime.engine.revalidate_and_dispatch(&reservation);
        assert!(
            matches!(outcome.outcome, TransportOutcome::Completed { .. }),
            "{outcome:?}"
        );
        vendor.join().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_listed_install_discovers_labels_and_serves_only_its_pick() {
    use crate::facade::plugin_tests::{call, routes};
    use cortexkit_role_tool_provider::ops::TOOL_CATALOG;
    use plexus_core::storage::ToolChoice;
    use plexus_core::{McpRemoteTransport, StubCredentialSource};
    use subc_protocol::call_mode::CallMode;

    crate::test_support::assert_loopback_is_not_proxied();
    let (url, vendor) = crate::test_http::FixedRequestServer::start(
        6,
        "server-listed plugin",
        |index, request| {
            assert!(request.starts_with("POST /mcp HTTP/1.1"), "{request}");
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            let method = body["method"].as_str().unwrap();
            let result = match (index, method) {
             (0, "server/discover") => return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
             (1, "initialize") => json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}),
             (2, "notifications/initialized") => return "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
             (3 | 5, "tools/list") => {
                let tool = |name, annotations| json!({"name":name,"inputSchema":{"type":"object"},"annotations":annotations});
                let mut tools = vec![
                    tool("find-page", json!({"readOnlyHint":true})),
                    tool("edit", json!({"readOnlyHint":false})),
                    tool("remove", json!({"destructiveHint":true})),
                    tool("hidden", json!({"readOnlyHint":true})),
                ];
                 if index == 5 {
                    tools.push(tool("later", json!({"readOnlyHint":true})));
                }
                json!({"tools":tools})
            }
             (4, "tools/call") => {
                assert_eq!(body["params"]["name"], "find-page");
                json!({"content":[{"type":"text","text":"found"}]})
            }
            _ => panic!("unexpected MCP request {index}: {body}"),
        };
            let body = json!({"jsonrpc":"2.0","id":body["id"],"result":result}).to_string();
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        },
    );
    let signed = Signed::server_listed(PACKAGE, &format!("{url}/mcp"));
    let (_scratch, store) = fixture();
    let picked = routes(CallMode::Codemode, "ephemeral", Some(A), false, false);
    let unpicked = routes(CallMode::Codemode, "ephemeral", Some(B), false, false);
    let scope = picked.binding(17, 3).unwrap().unwrap().scope.unwrap();
    let credentials = Arc::new(StubCredentialSource::default());
    let mut runtime = crate::ModuleRuntime::with_stub_credentials_and_mcp_transport(
        Arc::clone(&store),
        Arc::clone(&credentials),
        Arc::new(McpRemoteTransport::default()),
        None,
    );
    runtime.engine = runtime
        .engine
        .with_consent_cards(crate::consent_test_support::pending_cards())
        .with_scope_reader(crate::consent_test_support::live_reader(scope));
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    });
    let pins = [&signed];
    let reply = check(&store, &pins, &fleet()).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let offer = stored_offer(&store, &reply);
    let peer = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    Activation::default()
        .reconcile(
            &store,
            &peer,
            |ids, refresh| refresh_tools(&state, ids, refresh),
            state.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);

    tokio::task::spawn_blocking(move || {
        let service_routes = routes(CallMode::Classic, "head", None, false, false);
        let catalog = || call(&state, &service_routes, TOOL_CATALOG,
            json!({"preset":"head","params":{"tools":["plugin:cortexkit.linear/v1"]}}));
        let refresh = || state.runtime.reconciler.discover_for_connection(OWNER, ID, credentials.as_ref(), None).unwrap();
        refresh();
        let initial_catalog = catalog();
        let labels: Vec<_> = store.server_tools(OWNER, ID).unwrap().unwrap().into_iter()
            .map(|row| (row.name, row.label, row.status, row.label_source)).collect();
        assert_eq!(labels, [
            ("edit".into(), "write".into(), "active", "server".into()),
            ("find-page".into(), "read".into(), "active", "server".into()),
            ("hidden".into(), "read".into(), "active", "server".into()),
            ("remove".into(), "destructive".into(), "active", "server".into()),
        ]);
        let read = call(&state, &picked, "linear_find-page", json!({}));
        assert_eq!(read["result"]["transmission"], "completed", "{read}");
        let write = call(&state, &picked, "linear_edit", json!({}));
        assert_eq!(write["error"]["code"], "access_pending", "{write}");
        assert!(write["error"]["elicitation_id"].is_string(), "{write}");
        let refused = call(&state, &unpicked, "linear_find-page", json!({}));
        assert_eq!(refused["error"]["code"], "agent_grant_absent", "{refused}");
        store.set_server_tool(OWNER, ID, ToolChoice {name: "hidden", off: Some(true), label: None, revision: None}, OWNER).unwrap().unwrap();
        refresh();
        let changed_catalog = catalog();
        assert_ne!(initial_catalog["generation"], changed_catalog["generation"]);
        let names: BTreeSet<_> = changed_catalog["tools"].as_array().unwrap().iter()
            .map(|tool| tool["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["linear_edit", "linear_find-page", "linear_remove"].into());

        let service = service_routes.binding(17, 3).unwrap().unwrap();
        let (writer, mut frames) = tokio::sync::mpsc::channel(1);
        let route = crate::operator_confirmation::ConfirmRoute {
            route: crate::RouteFrameContext { version: subc_protocol::PROTOCOL_VERSION, channel: 17, epoch: 3, correlation: 2 },
            writer: &writer,
            bindings: &service_routes,
        };
        let switch = |method, params: Value| {
            tokio::runtime::Handle::current().block_on(crate::plugin_access::run(
                &state, &service, method, json!({"params":params}).as_object().unwrap(), &route,
            )).unwrap()
        };
        let list = |agent| switch(crate::plugin_access::LIST, json!({"agent_id":agent}));
        let get = |agent| switch(crate::plugin_access::GET, json!({"agent_id":agent,"package":PACKAGE}));
        let row = |access, permission_id: Option<&Value>| {
            let mut reply = json!({"result":{"plugins":[{"package":PACKAGE,"state":access,"tag":"plugin:cortexkit.linear/v1"}]}});
            if let Some(id) = permission_id {
                reply["result"]["plugins"][0]["permission_id"] = id.clone();
            }
            reply
        };
        let granted = list(A);
        let permission_id = granted["result"]["plugins"][0]["permission_id"].clone();
        assert!(permission_id.as_str().is_some_and(|id| id.starts_with("plx_")), "{granted}");
        assert_eq!(granted, row("granted", Some(&permission_id)));
        assert_eq!(list(B), row("none", None));
        assert_eq!(get(A), json!({"result":{"state":"granted"}}));
        assert_eq!(get(B), json!({"result":{"state":"none"}}));
        let revoked = switch(crate::plugin_access::REVOKE, json!({"agent_id":A,"package":PACKAGE}));
        assert_eq!(revoked, json!({"result":{"state":"none"}}));
        assert!(frames.try_recv().is_err(), "service revokes must not ask for presence");
        assert_eq!(list(A), row("none", None));
        assert_eq!(catalog(), changed_catalog, "revoking an agent does not change global definitions");
        vendor.join().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn server_listed_offer_watch_notifies_each_pick_after_approval_but_not_noop() {
    use crate::tool_provider::offer_watch::OfferWatch;
    use plexus_core::storage::ToolRevision;
    use std::cell::RefCell;

    let signed = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = crate::facade::plugin_tests::mock_module();
    let store = state.store();
    let pins = [&signed];
    let offer = stored_offer(store, &check(store, &pins, &fleet()).await);
    Peer::new("install", &pins)
        .card(Ok(approved(&offer.picks_digest, &[A, B])))
        .apply(&mut Activation::default(), store, &Events::default())
        .await
        .unwrap();
    status::observe(&state, &signed, &["first"]);

    let notices = RefCell::new(Vec::new());
    let publish = |change: PluginPairChange| {
        notices
            .borrow_mut()
            .push(crate::plugin_access::event_body(&change));
        std::future::ready(Ok(()))
    };
    let mut watch = OfferWatch::default();
    assert_eq!(
        watch
            .refresh(&state, async |_| Err("route_fact_session_absent"))
            .await,
        Err("route_fact_session_absent")
    );
    watch.refresh(&state, publish).await.unwrap();
    let picked = [event(A, "granted"), event(B, "granted")];
    assert_eq!(
        notices.take(),
        picked,
        "startup retries until the bus is ready"
    );

    let tools = ["first", "new_one", "new_two"];
    let connection = status::observe(&state, &signed, &tools);
    watch.refresh(&state, publish).await.unwrap();
    assert!(
        notices.take().is_empty(),
        "newly held tools were never offered"
    );

    let approval: Vec<_> = store
        .server_tools(OWNER, &connection)
        .unwrap()
        .unwrap()
        .into_iter()
        .filter(|row| row.status == "held")
        .map(|row| ToolRevision {
            name: row.name,
            revision: row.revision,
        })
        .collect();
    assert_eq!(approval.len(), 2);
    store
        .approve_server_tools(OWNER, &connection, &approval)
        .unwrap()
        .unwrap();
    watch.refresh(&state, publish).await.unwrap();
    assert_eq!(
        notices.take(),
        picked,
        "one notice per picked pair, not per approved tool"
    );

    status::observe(&state, &signed, &tools);
    watch.refresh(&state, publish).await.unwrap();
    assert!(
        notices.take().is_empty(),
        "a no-op vendor refresh does not recompose plans"
    );
}

#[tokio::test]
async fn identical_picks_cannot_rebind_another_packages_approval() {
    let first = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let other = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let store = crate::test_support::open_memory_store("catalog-plugin-pick-collision");
    let separate = crate::test_support::open_memory_store("catalog-plugin-other-pick");

    let first_reply = check(&store, &[&first], &fleet()).await;
    let other_reply = check(&separate, &[&other], &fleet()).await;
    assert_eq!(
        first_reply["result"]["card_picks"],
        other_reply["result"]["card_picks"]
    );
    let digest = stored_offer(&store, &first_reply).picks_digest;
    assert_eq!(other_reply["result"]["picks_digest"], digest);

    let refused = check(&store, &[&other], &fleet()).await;
    assert_eq!(refused["result"]["ok"], false, "{refused}");
    assert_eq!(refused["result"]["refusals"][0]["reason"],
        "card_picks_digest_collision: these Fonso choices are already bound to another package or manifest");

    let status = approved(&digest, &[A]);
    let events = Events::default();
    let mut activation = Activation::default();
    Peer::new("first-package", &[&first])
        .card(Ok(status.clone()))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    assert!(store.catalog_plugin_pick_offer(&digest).unwrap().is_none());
    assert_eq!(check(&store, &[&other], &fleet()).await, refused);

    Peer::new("other-package", &[&other])
        .card(Ok(status))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        store.catalog_plugin_access_state(A, NOTION).unwrap(),
        PluginAccessState::None
    );
}

#[tokio::test]
async fn activation_pins_card_decisions_and_ordered_pair_changes() {
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let different_manifest = Signed::new(PACKAGE, "1.1.0", AuthMode::None);
    let mut fixture = serde_json::Map::new();
    for (case, expected) in [
        ("approved", vec![event(A, "granted"), event(B, "granted")]),
        ("duplicates", vec![event(A, "granted")]),
        ("outsider", vec![]),
        ("digest_mismatch", vec![]),
        ("unknown_digest", vec![]),
        ("expired", vec![]),
        ("declined", vec![]),
        ("card_not_found", vec![]),
        ("no_card_id", vec![]),
        ("unchanged_package", vec![]),
    ] {
        let store = crate::test_support::open_memory_store(case);
        let mut activation = Activation::default();
        let events = Events::default();
        let offered = if case == "digest_mismatch" {
            &different_manifest
        } else {
            &signed
        };
        let mut offer = stored_offer(&store, &check(&store, &[offered], &fleet()).await);
        if case == "expired" {
            offer.created_at_ms = now_ms() - 8 * 24 * 60 * 60 * 1000;
            store.save_catalog_plugin_pick_offer(&offer).unwrap();
        }
        if case == "unchanged_package" {
            Peer::new("prior", &[&signed])
                .apply(&mut activation, &store, &events)
                .await
                .unwrap();
            store.save_catalog_plugin_pick_offer(&offer).unwrap();
        }
        let digest = offer.picks_digest.as_str();
        let status = match case {
            "approved" => Ok(approved(digest, &[B, A])),
            "duplicates" => Ok(approved(digest, &[A, A])),
            "outsider" => Ok(approved(digest, &[A, "agent_not_offered"])),
            "unknown_digest" => Ok(approved(&"0".repeat(64), &[A])),
            "declined" => Ok(json!({"state":"declined","picks_digest":digest})),
            "card_not_found" => Err("card_not_found"),
            _ => Ok(approved(digest, &[A])),
        };
        let pins = [&signed];
        let peer = if case == "no_card_id" {
            Peer::new(case, &pins)
        } else {
            Peer::new(case, &pins).card(status.clone())
        };
        peer.apply(&mut activation, &store, &events).await.unwrap();
        let actual = events.take();
        assert_eq!(actual, expected, "{case}");
        let grants = store.list_all_grants(OWNER).unwrap();
        assert_eq!(
            grants.len(),
            expected.len() + usize::from(!expected.is_empty()),
            "{case}"
        );
        assert_eq!(
            store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
            if expected.is_empty() {
                PluginAccessState::None
            } else {
                PluginAccessState::Granted
            }
        );
        assert_eq!(peer.calls(ACK_ACTIVATION), 1, "{case}");
        assert_eq!(
            peer.calls(picks::CARD_STATUS),
            usize::from(case != "no_card_id")
        );
        let reply = match status {
            _ if case == "no_card_id" => Value::Null,
            Ok(result) => json!({"result":result}),
            Err(code) => json!({"error":{"code":code,"message":"Review not found"}}),
        };
        fixture.insert(case.into(), json!({"card_status":reply,"events":actual}));
    }
    assert_fixture("activation.json", Value::Object(fixture));
}

fn tagged_vectors(body: &str, case: &str) -> Value {
    let vectors: Vec<Value> = serde_json::from_str(body).unwrap();
    vectors
        .into_iter()
        .find(|vector| vector["case"] == case)
        .unwrap()
}

#[tokio::test]
async fn tagged_approved_install_review_grants_only_its_pick() {
    let review = tagged_vectors(
        include_str!("../../../../tests/fixtures/plugin-access-v1/entorhinal/reviews.json"),
        "review-changed",
    );
    let review = &review["error"]["detail"];
    let vector = tagged_vectors(
        include_str!(
            "../../../../tests/fixtures/plugin-access-v1/entorhinal/install-target-reviews.json"
        ),
        "approved",
    );
    let request: Value = serde_json::from_str(vector["request_bytes"].as_str().unwrap()).unwrap();
    let reply: Value = serde_json::from_str(vector["reply_bytes"].as_str().unwrap()).unwrap();
    let card_id = request["params"]["card_id"].as_str().unwrap();
    assert_eq!(request["method"], picks::CARD_STATUS);
    assert_eq!(review["review_id"], card_id);
    let package = review["subject"]["name"].as_str().unwrap();
    let signed = Signed::new(
        package,
        review["subject"]["version"].as_str().unwrap(),
        AuthMode::None,
    );
    let options = review["picks"]["sections"][0]["options"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = options
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect();
    let store = crate::test_support::open_memory_store("tagged-install-review");
    // The digest belongs to Entorhinal's tagged review, not our synthetic signed plugin.
    store
        .save_catalog_plugin_pick_offer(&PluginPickOffer {
            picks_digest: reply["result"]["picks_digest"].as_str().unwrap().into(),
            package: package.into(),
            manifest_sha256: signed.pin["manifest_sha256"].as_str().unwrap().into(),
            option_ids: ids.iter().map(|id| (*id).into()).collect(),
            created_at_ms: now_ms(),
        })
        .unwrap();
    let pins = [&signed];
    let peer = Peer::new("tagged-review", &pins).review(card_id, Ok(reply["result"].clone()));
    let events = Events::default();
    peer.apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert_eq!(
        events.take(),
        [json!({"agent_id":ids[0], "package":package, "state":"granted"})]
    );
    assert_eq!(
        store.catalog_plugin_access_state(ids[0], package).unwrap(),
        PluginAccessState::Granted
    );
    assert_eq!(
        store.catalog_plugin_access_state(ids[1], package).unwrap(),
        PluginAccessState::None
    );
}

#[tokio::test]
async fn malformed_card_status_leaves_the_generation_unapplied_and_unacked() {
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let pins = [&signed];
    let store = crate::test_support::open_memory_store("malformed-card-status");
    let offer = stored_offer(&store, &check(&store, &pins, &fleet()).await);
    let events = Events::default();
    let mut activation = Activation::default();
    for bad_reply in [
        json!({"status":"approved","picks_digest":offer.picks_digest,"selections":{"alfonsos":[A]}}),
        json!({"state":"approved","picks_digest":offer.picks_digest,"selections":{"alfonsos":[A]}}),
    ] {
        let peer = Peer::new("retry", &pins).card(Ok(bad_reply));
        assert_eq!(
            peer.apply(&mut activation, &store, &events)
                .await
                .unwrap_err()
                .code,
            "catalog_card_status_invalid"
        );
        assert_eq!(peer.calls(ACK_ACTIVATION), 0);
        assert!(store.catalog_plugin_installs().unwrap().is_empty());
        assert!(events.take().is_empty());
    }
    let peer = Peer::new("retry", &pins).card(Ok(approved(&offer.picks_digest, &[A])));
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert_eq!(events.take(), [event(A, "granted")]);
}

#[tokio::test]
async fn transient_card_read_retries_without_apply_and_revoked_picks_stay_revoked() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let signed = [&signed];
    let offer = stored_offer(&store, &check(&store, &signed, &fleet()).await);
    let backup = Scratch::database("catalog-checked-before-activation");
    rusqlite::Connection::open(scratch.as_ref())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
        .unwrap();
    let mut activation = Activation::default();
    let events = Events::default();
    let peer = Peer::new("install", &signed).card(Err("catalog_unavailable"));
    assert_eq!(
        peer.apply(&mut activation, &store, &events)
            .await
            .unwrap_err()
            .code,
        "catalog_unavailable"
    );
    assert_eq!(peer.calls("catalog.read_blob"), 0);
    assert_eq!(peer.calls(ACK_ACTIVATION), 0);
    assert!(events.take().is_empty());
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    assert!(store
        .catalog_plugin_pick_offer(&offer.picks_digest)
        .unwrap()
        .is_some());

    let peer = Peer::new("install", &signed).card(Ok(approved(&offer.picks_digest, &[A])));
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
    assert!(store
        .catalog_plugin_pick_offer(&offer.picks_digest)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .revoke_catalog_plugin_access(A, PACKAGE, OWNER)
            .unwrap()
            .len(),
        1
    );
    peer.apply(&mut Activation::default(), &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        store.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));

    let journal = "grant-revocations.jsonl";
    std::fs::copy(
        scratch.with_file_name(journal),
        backup.with_file_name(journal),
    )
    .unwrap();
    let restored = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
        backup.to_string_lossy().into_owned(),
    ))
    .unwrap();
    assert!(restored
        .catalog_plugin_pick_offer(&offer.picks_digest)
        .unwrap()
        .is_some());
    let mut activation = Activation::default();
    peer.apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
    assert_eq!(
        restored.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );

    Peer::new("remove", &[])
        .active()
        .apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    let fresh = stored_offer(&restored, &check(&restored, &signed, &fleet()).await);
    assert_eq!(fresh.picks_digest, offer.picks_digest);
    let mut new_review =
        Peer::new("fresh-install", &signed).card(Ok(approved(&fresh.picks_digest, &[A])));
    new_review.generation["card_id"] = json!("new-card");
    new_review
        .apply(&mut activation, &restored, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
}

#[tokio::test]
async fn upgrade_preserves_and_replaces_then_revokes_on_transport_change() {
    let (scratch, store) = fixture();
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let v2 = variant(&v1, "1.1.0", |connector| {
        connector["actions_baseline"].as_array_mut().unwrap().pop();
    });
    let v3 = variant(&v2, "1.2.0", |connector| {
        connector["transport"]["url"] = json!("https://other.example.test/mcp");
    });
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&v1], &fleet()).await);
    Peer::new("install", &[&v1])
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let v1_grants = store.list_all_grants(OWNER).unwrap();
    assert_eq!(events.take(), [event(A, "granted")]);
    let offer = stored_offer(&store, &check(&store, &[&v2], &fleet()).await);
    let pins = [&v2];
    let mut peer = Peer::new("preserving", &pins).card(Ok(approved(&offer.picks_digest, &[A, B])));
    peer.generation["card_id"] = json!("upgrade-review");
    peer.apply(&mut activation, &store, &events).await.unwrap();
    assert_eq!(events.take(), [event(B, "granted")]);
    let conn = rusqlite::Connection::open(scratch.as_ref()).unwrap();
    let rows = conn.prepare("SELECT g.grant_id, g.agent_id, s.source_id FROM grants g JOIN plugin_grant_sources s USING (grant_id) ORDER BY g.agent_id")
        .unwrap().query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?)))
        .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, (holder, source)) in rows.iter().zip([
        (None, REVIEW),
        (Some(A), REVIEW),
        (Some(B), "upgrade-review"),
    ]) {
        assert!(v1_grants.iter().all(|previous| previous.grant_id != row.0));
        assert_eq!((row.1.as_deref(), row.2.as_str()), (holder, source));
    }
    Peer::new("transport-changed", &[&v3])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));
}

#[tokio::test]
async fn ready_omission_preserves_access_until_the_same_generation_is_active() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let linear = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let offer = stored_offer(&store, &check(&store, &[&linear], &fleet()).await);
    let pins = [&linear];
    let installed = Peer::new("install", &pins).card(Ok(approved(&offer.picks_digest, &[A, B])));
    installed
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted"), event(B, "granted")]);
    let connection = store.connection(OWNER, ID).unwrap().unwrap();
    let installed = installed.active();
    installed
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();

    let notion = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let notion = Signed::with_changes(
        NOTION,
        "1.0.0",
        AuthMode::None,
        serde_json::from_slice(&notion.connector).unwrap(),
        |package| package["body"]["capability"]["title"] = json!("Notion pages"),
    );
    let pins = [&notion];
    let offer = stored_offer(&store, &check(&store, &pins, &fleet()).await);
    let mut proposal = Peer::new("replace", &pins).review(
        "replacement-review",
        Ok(approved(&offer.picks_digest, &[A])),
    );
    proposal.number = Some(8);
    proposal.prior_active = Some(installed.generation);
    proposal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(proposal.calls(ACK_ACTIVATION), 1);
    assert_eq!(
        store
            .connection(OWNER, ID)
            .unwrap()
            .map(|row| row.generation),
        Some(connection.generation),
        "a ready omission must leave the existing connection unchanged"
    );
    assert!(!store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [
            (PACKAGE.into(), A.into()),
            (PACKAGE.into(), B.into()),
            (NOTION.into(), A.into())
        ]
        .into()
    );
    assert_eq!(
        events.take(),
        [json!({"agent_id":A,"package":NOTION,"state":"granted"})]
    );

    let mut promoted = proposal.active();
    promoted.calls.get_mut().unwrap().clear();
    promoted
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(*promoted.calls.lock().unwrap(), [INSTALL_GENERATION]);
    assert!(store.connection(OWNER, ID).unwrap().is_none());
    assert!(store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [(NOTION.into(), A.into())].into()
    );
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    promoted
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(events.take().is_empty());
}

#[tokio::test]
async fn active_omission_without_plexus_keeps_the_installed_plugin() {
    replace_using_active_generation(Some(json!(["prefrontal", "zeta"])), true).await;
    replace_using_active_generation(Some(json!([])), true).await;
}

#[tokio::test]
async fn active_omission_with_plexus_retires_the_installed_plugin() {
    replace_using_active_generation(Some(json!(["plexus", "prefrontal"])), false).await;
}

#[tokio::test]
async fn active_omission_with_unrecorded_consumers_retires_the_installed_plugin() {
    replace_using_active_generation(None, false).await;
}

async fn replace_using_active_generation(consumers: Option<Value>, should_keep: bool) {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let linear = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    Peer::new("install", &[&linear])
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let original = store.connection(OWNER, ID).unwrap().unwrap();

    let notion = Signed::new(NOTION, "1.0.0", AuthMode::None);
    let pins = [&notion];
    let mut replacement = Peer::new("replace", &pins).active();
    if let Some(consumers) = consumers {
        replacement.generation["consumers"] = consumers;
    }
    replacement
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();

    assert_eq!(
        store
            .connection(OWNER, ID)
            .unwrap()
            .map(|row| row.generation),
        should_keep.then_some(original.generation),
        "unexpected retirement decision for the omitted plugin"
    );
    assert_eq!(store.manifest_is_retired(KEY).unwrap(), !should_keep);
    assert!(store
        .catalog_plugin_installs()
        .unwrap()
        .iter()
        .any(|row| row.package == NOTION));
}

#[tokio::test]
async fn ready_connectorless_update_retires_the_connection_only_on_promotion() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let events = Events::default();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    Peer::new("install", &[&signed])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let connectorless = Signed::with_changes(
        PACKAGE,
        "2.0.0",
        AuthMode::None,
        serde_json::from_slice(&signed.connector).unwrap(),
        |manifest| {
            let body = manifest["body"].as_object_mut().unwrap();
            body.remove("connector");
            body.remove("capability");
        },
    );
    let pins = [&connectorless];
    let proposal = Peer::new("connectorless", &pins);
    proposal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(proposal.calls(ACK_ACTIVATION), 1);
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert_eq!(store.catalog_plugin_installs().unwrap()[0].version, "1.0.0");

    proposal
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert!(store.connection(OWNER, ID).unwrap().is_none());
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
}

#[tokio::test]
async fn unreadable_install_state_never_retires_an_install() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&signed], &fleet()).await);
    Peer::new("install", &[&signed])
        .card(Ok(approved(&offer.picks_digest, &[A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    events.take();

    for (field, invalid) in [("closure", json!({})), ("state", json!("unknown"))] {
        let mut missing = Peer::new("remove", &[]).active();
        missing.generation.as_object_mut().unwrap().remove(field);
        for peer in [missing, {
            let mut peer = Peer::new("remove", &[]).active();
            peer.generation[field] = invalid;
            peer
        }] {
            assert_eq!(
                peer.apply(&mut activation, &store, &events)
                    .await
                    .unwrap_err()
                    .code,
                "catalog_generation_invalid"
            );
        }
    }
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert_eq!(
        store.granted_catalog_plugin_pairs().unwrap(),
        [(PACKAGE.into(), A.into())].into()
    );
    assert!(events.take().is_empty());
}

#[tokio::test]
async fn added_server_is_untouched_by_ready_and_active_omission() {
    use plexus_core::storage::catalog_plugins::{
        AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
    };

    let (_scratch, store) = fixture();
    let AddMcpOutcome::Added(applied) = store
        .add_mcp(
            AddedMcpManifest::new("Team docs", "https://example.test/mcp", McpAuth::None).unwrap(),
            None,
            InstallPicks {
                review_id: "added-test".into(),
                agent_ids: [A.into()].into(),
            },
            |name| cortexkit_role_tool_provider::plugin_capability_tag(name, 1),
        )
        .unwrap()
    else {
        panic!("expected a new server");
    };
    let id = &applied.changed_connections[0];
    let local = store.catalog_plugin_installs().unwrap();
    assert!(local[0].package.starts_with("@local/"));
    let connection = store.connection(OWNER, id).unwrap().unwrap();
    let pairs = store.granted_catalog_plugin_pairs().unwrap();
    assert_eq!(pairs, [(local[0].package.clone(), A.into())].into());

    let mut activation = Activation::default();
    let events = Events::default();
    for peer in [Peer::new("empty", &[]), Peer::new("empty", &[]).active()] {
        peer.apply(&mut activation, &store, &events).await.unwrap();
        assert_eq!(store.catalog_plugin_installs().unwrap(), local);
        assert_eq!(
            store.connection(OWNER, id).unwrap().unwrap().generation,
            connection.generation
        );
        assert_eq!(store.granted_catalog_plugin_pairs().unwrap(), pairs);
        assert!(events.take().is_empty());
    }
}

#[tokio::test]
async fn failed_active_removal_commit_recovers_and_publishes_once() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let mut activation = Activation::default();
    let events = Events::default();
    let offer = stored_offer(&store, &check(&store, &[&signed], &fleet()).await);
    Peer::new("install", &[&signed])
        .card(Ok(approved(&offer.picks_digest, &[B, A])))
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(events.take(), [event(A, "granted"), event(B, "granted")]);

    let conn = rusqlite::Connection::open(scratch.as_ref()).unwrap();
    conn.execute_batch("CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
            BEGIN INSERT INTO test_child VALUES (7); END;").unwrap();
    let removal = Peer::new("removal", &[]).active();
    let error = removal
        .apply(&mut activation, &store, &events)
        .await
        .unwrap_err();
    assert!(error.detail.contains("FOREIGN KEY"), "{error:?}");
    assert_eq!(removal.calls(ACK_ACTIVATION), 0);
    assert!(store.connection(OWNER, ID).unwrap().is_some());
    assert!(store
        .catalog_plugin_retired_tool_names()
        .unwrap()
        .is_empty());
    assert_eq!(events.take(), [event(A, "none"), event(B, "none")]);
    assert!(store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));

    conn.execute_batch("DROP TRIGGER fail_removal_commit")
        .unwrap();
    drop(conn);
    drop(store);
    let reopened = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
        scratch.to_string_lossy().into_owned(),
    ))
    .unwrap();
    assert_eq!(
        reopened.catalog_plugin_access_state(A, PACKAGE).unwrap(),
        PluginAccessState::None
    );
    removal
        .apply(&mut Activation::default(), &reopened, &events)
        .await
        .unwrap();
    assert_eq!(removal.calls(ACK_ACTIVATION), 0);
    assert!(events.take().is_empty());
    assert!(reopened.connection(OWNER, ID).unwrap().is_none());
    assert_eq!(
        reopened.catalog_plugin_retired_tool_names().unwrap()["linear_search_issues"],
        PACKAGE
    );
}

fn one_action(package: &str, action: &str, tag: Option<&str>) -> Signed {
    let key = super::super::super::connector_key(package).unwrap();
    let mut connector = parse_catalog_manifest(&linear(&key)).unwrap().json;
    connector["auth"] = json!({"mode":"none"});
    connector["credential_bindings"] = json!([]);
    connector["resource_filters"]["write_enabling"] = json!([]);
    connector["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    connector["actions_baseline"][0]["name"] = json!(action);
    Signed::with_changes(package, "1.0.0", AuthMode::None, connector, |package| {
        if let Some(tag) = tag {
            package["body"]["capability"]["tag"] = json!(tag);
        }
    })
}

#[tokio::test]
async fn review_refuses_invalid_and_colliding_tools_and_capabilities() {
    let store = crate::test_support::open_memory_store("catalog-review-refusals");
    let cases = [
        (
            one_action(NOTION, "search-pages", None),
            "plugin_tool_name_invalid",
        ),
        (
            one_action("@cortexkit/plugin-web", "search", None),
            "plugin_tool_name_taken",
        ),
        (
            one_action(NOTION, "search", Some("facade:search/v1")),
            "capability_tag_invalid",
        ),
        (
            one_action(NOTION, "search", Some("plugin:bad")),
            "capability_name_mismatch",
        ),
        (
            variant(&one_action(NOTION, "search", None), "1.1.0", |c| {
                c["actions_baseline"] = json!([]);
            }),
            "connector_manifest_invalid",
        ),
        (
            variant(&one_action(NOTION, "search", None), "1.1.0", |c| {
                c["actions_baseline"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("input_schema");
            }),
            "connector_manifest_invalid",
        ),
    ];
    let mut fixture = Vec::new();
    for (signed, code) in cases {
        let reply = check(&store, &[&signed], &FleetReply(Ok(json!({"agents":[]})))).await;
        assert!(
            reply["result"]["refusals"][0]["reason"]
                .as_str()
                .is_some_and(|reason| reason.starts_with(code)),
            "expected {code}: {reply}"
        );
        fixture.push(reply);
    }
    // The boot manifest uses the vendor's mixed-case spelling; plugin tool names forbid it.
    let legacy_grep = include_str!("../../../../../../catalog/grep_app.jsonc")
        .replace("\"key\": \"grep_app\"", "\"key\": \"cortexkit__grep_app\"");
    let grep = Signed::with_changes(
        "@cortexkit/plugin-grep-app",
        "1.0.0",
        AuthMode::None,
        parse_catalog_manifest(&legacy_grep).unwrap().json,
        |_| {},
    );
    let reply = check(&store, &[&grep], &NoFleetLookup).await;
    assert!(reply["result"]["refusals"][0]["reason"]
        .as_str()
        .unwrap()
        .starts_with("plugin_tool_name_invalid"));
    fixture.push(reply);

    let notion = one_action(NOTION, "search", None);
    let linear = one_action(PACKAGE, "query", Some("plugin:cortexkit.notion/v1"));
    let reply = check(&store, &[&notion, &linear], &NoFleetLookup).await;
    assert!(reply["result"]["refusals"][0]["reason"]
        .as_str()
        .unwrap()
        .starts_with("plugin_capability_taken"));
    let mut activation = Activation::default();
    let events = Events::default();
    Peer::new("install", &[&notion])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(check(&store, &[&linear], &NoFleetLookup).await, reply);
    // Capabilities are not retired when their owning package is removed.
    Peer::new("transfer-tag", &[&linear])
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    fixture.push(reply);
    assert_fixture("review-refusals.json", json!(fixture));
}

#[tokio::test]
async fn same_closure_cannot_reassign_live_or_retired_tool_names() {
    let store = crate::test_support::open_memory_store("catalog-tool-name-collisions");
    let p = one_action(NOTION, "search_pages", None);
    let p2 = variant(&p, "1.1.0", |c| {
        c["actions_baseline"][0]["name"] = json!("lookup")
    });
    let q = one_action("@cortexkit/plugin-notion-search", "pages", None);
    let events = Events::default();
    let mut activation = Activation::default();
    let both = [&p, &q];
    let check_reply = check(&store, &both, &NoFleetLookup).await;
    assert!(check_reply["result"]["refusals"][0]["reason"]
        .as_str()
        .unwrap()
        .starts_with("plugin_tool_name_taken"));
    let peer = Peer::new("colliding", &both);
    assert_eq!(
        peer.apply(&mut activation, &store, &events)
            .await
            .unwrap_err()
            .code,
        "plugin_tool_name_taken"
    );
    assert_eq!(peer.calls(ACK_ACTIVATION), 0);
    assert!(store.catalog_plugin_installs().unwrap().is_empty());

    Peer::new("p-only", &[&p])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let check_reply = check(&store, &[&q], &NoFleetLookup).await;
    assert!(check_reply["result"]["refusals"][0]["reason"]
        .as_str()
        .unwrap()
        .starts_with("plugin_tool_name_taken"));
    for pins in [vec![&p2, &q], vec![&q]] {
        let peer = Peer::new("attempt-takeover", &pins);
        assert_eq!(
            peer.apply(&mut activation, &store, &events)
                .await
                .unwrap_err()
                .code,
            "plugin_tool_name_taken"
        );
        assert_eq!(peer.calls(ACK_ACTIVATION), 0);
        assert_eq!(store.catalog_plugin_installs().unwrap()[0].package, NOTION);
        assert!(store
            .catalog_plugin_retired_tool_names()
            .unwrap()
            .is_empty());
    }
    Peer::new("remove-p", &[])
        .active()
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    assert_eq!(
        store.catalog_plugin_retired_tool_names().unwrap()["notion_search_pages"],
        NOTION
    );
    assert_eq!(check(&store, &[&q], &NoFleetLookup).await, check_reply);
    assert!(events.take().is_empty());
}

#[tokio::test]
async fn backfill_restores_the_summary_from_the_pinned_package_once() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let events = Events::default();
    let mut activation = Activation::default();
    Peer::new("install", &[&signed])
        .apply(&mut activation, &store, &events)
        .await
        .unwrap();
    let package: Value = serde_json::from_slice(&signed.package).unwrap();
    let summary = package["body"]["capability"]["summary"].as_str().unwrap();
    let installed = store.catalog_plugin_installs().unwrap();
    assert_eq!(installed[0].capability_summary.as_deref(), Some(summary));

    rusqlite::Connection::open(scratch.path())
        .unwrap()
        .execute(
            "UPDATE catalog_plugin_installs SET capability_summary=NULL",
            [],
        )
        .unwrap();
    let pins = [&signed];
    let peer = Peer::new("install", &pins).active();
    for refresh in [true, false] {
        activation
            .reconcile(
                &store,
                &peer,
                |ids, changed| {
                    assert!(ids.is_empty());
                    assert_eq!(changed, refresh);
                },
                &events,
            )
            .await
            .unwrap();
        assert_eq!(store.catalog_plugin_installs().unwrap(), installed);
        assert_eq!(peer.calls("catalog.read_blob"), 1);
    }
}

#[tokio::test]
async fn backfill_uses_signed_blobs_and_keeps_a_bad_legacy_install_out_of_tools() {
    let store = crate::test_support::open_memory_store("catalog-backfill");
    let old = one_action(NOTION, "search", None);
    let bad = one_action("@cortexkit/plugin-old", "old.action", None);
    let new = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let plugins: Vec<_> = [&old, &bad]
        .into_iter()
        .map(|signed| ReviewedPlugin {
            package: signed.pin["name"].as_str().unwrap().into(),
            version: "1.0.0".into(),
            manifest_sha256: signed.pin["manifest_sha256"].as_str().unwrap().into(),
            archive_sha256: signed.pin["archive_sha256"].as_str().unwrap().into(),
            key_provider: None,
            scopes: Default::default(),
            manifest: parse_catalog_manifest(std::str::from_utf8(&signed.connector).unwrap())
                .unwrap(),
        })
        .collect();
    store
        .apply_catalog_plugins("old-plexus", &plugins, &BTreeSet::new())
        .unwrap();
    assert!(store
        .catalog_plugin_installs()
        .unwrap()
        .iter()
        .all(|install| install.capability_tag.is_none()));
    let blobs = [&old, &bad, &new];
    let mut peer = Peer::new("next", &blobs);
    peer.generation["closure"] = json!([new.pin]);
    let mut activation = Activation::default();
    let events = Events::default();
    activation
        .reconcile(
            &store,
            &peer,
            |ids, refresh| {
                assert_eq!(ids, [ID]);
                assert!(refresh);
                assert_eq!(peer.calls(ACK_ACTIVATION), 0);
            },
            &events,
        )
        .await
        .unwrap();
    let installed = store.catalog_plugin_installs().unwrap();
    let backfilled = installed.iter().find(|row| row.package == NOTION).unwrap();
    assert_eq!(
        backfilled.capability_tag.as_deref(),
        Some("plugin:cortexkit.notion/v1")
    );
    let package: Value = serde_json::from_slice(&old.package).unwrap();
    assert_eq!(
        backfilled.capability_title.as_deref(),
        package["body"]["capability"]["title"].as_str()
    );
    assert_eq!(
        backfilled.capability_summary.as_deref(),
        package["body"]["capability"]["summary"].as_str()
    );
    assert_eq!(
        backfilled.capability_guide.as_deref(),
        Some(std::str::from_utf8(GUIDE).unwrap())
    );
    assert!(installed
        .iter()
        .find(|row| row.package == "@cortexkit/plugin-old")
        .unwrap()
        .capability_tag
        .is_none());
    assert!(installed
        .iter()
        .find(|row| row.package == PACKAGE)
        .unwrap()
        .capability_tag
        .is_some());
    assert!(store.list_all_grants(OWNER).unwrap().is_empty());
    assert!(events.take().is_empty());
    assert_eq!(peer.calls(ACK_ACTIVATION), 1);
}
