use super::*;
use crate::bounded::HANG_GUARD;
use crate::catalog::CatalogReconciler;
use crate::manifest::{ingest_value, IngestedManifest};
use crate::mcp_route::{
    McpManagementReply, McpRouteError, McpRouteFrame, McpRoutePeer, McpRouteServedFrom,
    McpRouteTransport,
};
use crate::storage::catalog_plugins::{AddLocalMcpOutcome, AddedLocalMcpManifest, InstallPicks};
use crate::test_http::KeepAliveServer;
use crate::test_scratch::Scratch;
use crate::transport::{DispatchConsent, TransmissionState};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use serde_json::{json, Value};
use std::sync::mpsc;

const OWNER: &str = "direct";
const ID: &str = "connection";

fn rig(
    local: Option<Arc<LocalMcpTransport>>,
) -> (Scratch, Arc<PlexusStore>, Arc<ConnectionRoutes>) {
    let scratch = Scratch::database("connection-routes");
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: scratch.path().file_stem().unwrap().to_string_lossy().into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: scratch.path().to_string_lossy().into(),
        },
    };
    let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let mut routes = ConnectionRoutes::new(Arc::default(), Arc::default(), local);
    Arc::get_mut(&mut routes.shared).unwrap().clock = TransportClock::manual();
    (scratch, store, Arc::new(routes))
}

fn reconciler(store: &Arc<PlexusStore>, routes: &Arc<ConnectionRoutes>) -> Arc<CatalogReconciler> {
    let reconciler = Arc::new(CatalogReconciler::with_routes(
        store.clone(),
        routes.clone(),
        Default::default(),
    ));
    reconciler.enable_loading_on_miss();
    reconciler
}

fn request(id: &str) -> TransportRequest {
    TransportRequest {
        request_id: "request".into(),
        connection_id: id.into(),
        action: "read".into(),
        args: json!({}),
        input_schema: None,
        credential_fingerprint: "anonymous".into(),
        consent: DispatchConsent::None,
        vendor_approval: Default::default(),
    }
}

fn insert(store: &PlexusStore, owner: &str, id: &str, app: &str, status: &str) {
    store
        .insert_connection(owner, id, app, status, &json!({}))
        .unwrap();
}

fn manifest(key: &str, kind: &str, address: String) -> IngestedManifest {
    let mut value = json!({
        "schema_version": 1,
        "key": key,
        "name": "Test route",
        "description": "A route to a test service",
        "reuse_path": "mcp_direct",
        "reuse_rationale": "test the selected transport",
        "tier": "S1",
        "transport": {"kind":kind,"url":address},
        "auth": {"mode":"none"},
        "credential_bindings": [],
        "resource_filters": {"required":[],"optional":[],"write_enabling":[]},
        "actions_baseline": [{"name":"read","risk":"read"}],
        "defaults": {"ask_first_risk":["write"],"rate_limit":{"calls_per_min":1}},
        "availability": "ga"
    });
    if kind == "rest_api" {
        value["reuse_path"] = json!("openapi_shim");
        value["actions_baseline"][0]["http"] =
            json!({"method":"GET","path":"/read","args_schema":{"type":"object"}});
    }
    ingest_value(value).unwrap()
}

fn json_response(body: Value) -> String {
    let body = body.to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn rest() -> KeepAliveServer {
    KeepAliveServer::start(HANG_GUARD, |wire| {
        assert!(wire.starts_with("GET /read "), "{wire}");
        json_response(json!({"way":"rest"}))
    })
}

fn mcp() -> KeepAliveServer {
    KeepAliveServer::start(HANG_GUARD, |wire| {
        let (_, body) = wire.split_once("\r\n\r\n").unwrap();
        let request: Value = serde_json::from_str(body).unwrap();
        let result = match request["method"].as_str().unwrap() {
            "server/discover" => {
                return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".into()
            }
            "initialize" => {
                json!({"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}})
            }
            "notifications/initialized" => {
                return "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n".into()
            }
            "tools/call" => json!({"content":[{"type":"text","text":"{\"way\":\"mcp\"}"}]}),
            other => panic!("unexpected MCP method {other}"),
        };
        json_response(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
    })
}

#[test]
fn next_call_loads_the_route_after_boot_registration_failed() {
    for kind in ["rest_api", "mcp_remote"] {
        let (_scratch, store, routes) = rig(None);
        let reconciler = reconciler(&store, &routes);
        let rest = rest();
        let mcp = mcp();
        let rest_way = kind == "rest_api";
        let (endpoint, expected) = if rest_way {
            (format!("http://{}", rest.address()), "rest")
        } else {
            (format!("http://{}/mcp", mcp.address()), "mcp")
        };
        let manifest = manifest("late", kind, endpoint);
        insert(&store, OWNER, ID, "late", "active");
        assert_eq!(reconciler.register_transports(OWNER), 0);
        assert!(!routes.knows(ID));
        store
            .upsert_manifest(crate::CATALOG_PRINCIPAL, &manifest)
            .unwrap();
        let result = routes.dispatch(request(ID), &ResolvedCredential::anonymous());
        assert_eq!(result.response, Some(json!({"way":expected})), "{result:?}");
        assert!(routes.knows(ID));
        assert_eq!(
            if rest_way {
                mcp.connections()
            } else {
                rest.connections()
            },
            0
        );
    }
}

const NOT_LOADED: &str =
    "Service Connections couldn't load this connection. Nothing was sent. Try again in a minute.";

fn assert_miss(result: TransportResponse, retryability: Retryability) {
    assert_eq!(
        result.error_code.as_deref(),
        Some("connection_not_registered"),
        "{result:?}"
    );
    assert_eq!(result.transmission, TransmissionState::NotSent);
    assert_eq!(result.retryability, retryability);
    if retryability == Retryability::AutoRetryable {
        assert_eq!(result.error_message.as_deref(), Some(NOT_LOADED));
    }
}

#[test]
fn replacement_changes_the_way_and_stops_a_call_that_had_the_old_route() {
    let (_scratch, store, routes) = rig(None);
    let reconciler = reconciler(&store, &routes);
    let rest = rest();
    let mcp = mcp();
    for (app, kind, url) in [
        ("old", "rest_api", format!("http://{}", rest.address())),
        ("new", "mcp_remote", format!("http://{}/mcp", mcp.address())),
    ] {
        store
            .upsert_manifest(crate::CATALOG_PRINCIPAL, &manifest(app, kind, url))
            .unwrap();
    }
    insert(&store, OWNER, ID, "old", "active");
    reconciler
        .register_connection_transport(OWNER, ID, None)
        .unwrap();
    assert!(routes.is_rest(ID));
    let overtaken = routes.dispatch_after_check(request(ID), &ResolvedCredential::anonymous(), false, &mut || {
        store.sql_for_test(|conn| conn.execute(
            "UPDATE connections SET app_key='new', generation=generation+1 WHERE connection_id=?1", [ID],
        ));
        reconciler.register_connection_transport(OWNER, ID, None).unwrap();
        true
    });
    assert_eq!(overtaken.transmission, TransmissionState::NotSent);
    assert_eq!(overtaken.retryability, Retryability::AutoRetryable);
    assert_eq!(
        overtaken.error_message.as_deref(),
        Some("This connection changed while the call waited. Nothing was sent. Try again.")
    );
    assert!(!routes.rest.has_connection(ID));
    assert!(!routes.is_rest(ID));
    assert_miss(
        routes.dispatch_github_facade(request(ID), &ResolvedCredential::anonymous()),
        Retryability::Terminal,
    );
    assert_eq!(mcp.connections(), 0);
    assert_eq!(rest.connections(), 0);
    assert_eq!(
        routes
            .dispatch(request(ID), &ResolvedCredential::anonymous())
            .response,
        Some(json!({"way":"mcp"}))
    );
}

const LOCAL: &str = "plugin-added__acme_files";
const SERVER: &str = "acme-files";

struct Adapter {
    entry: Value,
    available: AtomicBool,
    reads: std::sync::atomic::AtomicUsize,
    gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    calls: Mutex<Vec<Value>>,
}

impl Adapter {
    fn new() -> Arc<Self> {
        let entry = json!({"command":"npx","args":[]});
        let digest = crate::jcs::sha256_hex(&crate::jcs::canonicalize(&entry).unwrap());
        Arc::new(Self {
            entry: json!({"server":SERVER,"entry":entry,"server_digest":digest}),
            available: AtomicBool::new(true),
            reads: Default::default(),
            gate: Mutex::default(),
            calls: Mutex::default(),
        })
    }

    fn add(&self, store: &PlexusStore) {
        let settings = crate::mcp_route::parse_server_entry(SERVER, &self.entry).unwrap();
        assert!(matches!(
            store
                .add_local_mcp(
                    AddedLocalMcpManifest::new("Files", SERVER).unwrap(),
                    &settings,
                    &settings.entry().server_digest,
                    InstallPicks {
                        review_id: "route-test".into(),
                        agent_ids: Default::default()
                    },
                    |_| Some("plugin:local.acme_files/v1".into()),
                )
                .unwrap(),
            AddLocalMcpOutcome::Added(_)
        ));
    }

    fn hold_entry_read(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, wait) = mpsc::channel();
        let (release, held) = mpsc::channel();
        *self.gate.lock().unwrap() = Some((entered, held));
        (wait, release)
    }
}

impl McpRoutePeer for Adapter {
    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
        self.calls.lock().unwrap().push(request);
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Live,
            observed_at_ms: 1,
            spawn_elapsed_ms: None,
            payload: json!({"content":[{"type":"text","text":"{\"way\":\"local\"}"}]}),
        })
    }

    fn management(&self, request: Value) -> Result<McpManagementReply, McpRouteError> {
        assert_eq!(request, json!({"op":"mcp.server_entry","server":SERVER}));
        self.reads.fetch_add(1, Ordering::SeqCst);
        let gate = self.gate.lock().unwrap().take();
        if let Some((entered, held)) = gate {
            entered.send(()).unwrap();
            held.recv_timeout(HANG_GUARD)
                .map_err(|_| McpRouteError::NotSent)?;
        }
        if self.available.load(Ordering::SeqCst) {
            Ok(McpManagementReply::Response(self.entry.clone()))
        } else {
            Err(McpRouteError::NotSent)
        }
    }
}

fn local_rig(adapter: &Arc<Adapter>) -> (Scratch, Arc<PlexusStore>, Arc<ConnectionRoutes>) {
    let (scratch, store, routes) = rig(Some(Arc::new(McpRouteTransport::new(
        adapter.clone() as Arc<dyn McpRoutePeer>
    ))));
    adapter.add(&store);
    (scratch, store, routes)
}

fn advance(routes: &ConnectionRoutes, duration: Duration) {
    let _table = routes.shared.table.lock().unwrap();
    routes.shared.clock.sleep(duration);
    routes.shared.changed.notify_all();
}

#[test]
fn local_load_requires_the_adapter_entry_and_cools_down_after_failure() {
    let adapter = Adapter::new();
    let (_scratch, store, routes) = local_rig(&adapter);
    let reconciler = reconciler(&store, &routes);
    adapter.available.store(false, Ordering::SeqCst);
    assert_eq!(reconciler.register_transports(OWNER), 0);
    let dispatch = || routes.dispatch(request(LOCAL), &ResolvedCredential::anonymous());
    assert_miss(dispatch(), Retryability::AutoRetryable);
    assert!(!routes.knows(LOCAL));
    assert!(adapter.calls.lock().unwrap().is_empty());
    adapter.available.store(true, Ordering::SeqCst);
    advance(&routes, FAILED_LOAD_PAUSE - Duration::from_secs(1));
    assert_miss(dispatch(), Retryability::AutoRetryable);
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 2);
    advance(&routes, Duration::from_secs(1));
    assert_eq!(dispatch().response, Some(json!({"way":"local"})));
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 3);
    let calls = adapter.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["server"], SERVER);
    assert_eq!(calls[0]["op"], "tools/call");
}

fn dispatch_in_thread(
    routes: &Arc<ConnectionRoutes>,
    id: &'static str,
) -> mpsc::Receiver<TransportResponse> {
    let (done, result) = mpsc::channel();
    let routes = routes.clone();
    std::thread::spawn(move || {
        let response = routes.dispatch(request(id), &ResolvedCredential::anonymous());
        let _ = done.send(response);
    });
    result
}

fn until(mut ready: impl FnMut() -> bool) {
    let limit = Instant::now() + HANG_GUARD;
    while !ready() {
        assert!(Instant::now() < limit, "test thread did not reach its gate");
        std::thread::yield_now();
    }
}

#[test]
fn callers_share_a_hanging_load_but_another_connection_can_send() {
    let adapter = Adapter::new();
    let (_scratch, store, routes) = local_rig(&adapter);
    let _reconciler = reconciler(&store, &routes);
    let rest = rest();
    let manifest = manifest("rest", "rest_api", format!("http://{}", rest.address()));
    store
        .upsert_manifest(crate::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    insert(&store, OWNER, ID, "rest", "active");

    let (entered, release) = adapter.hold_entry_read();
    let first = dispatch_in_thread(&routes, LOCAL);
    entered.recv_timeout(HANG_GUARD).unwrap();
    let joined = dispatch_in_thread(&routes, LOCAL);
    until(|| {
        let table = routes.shared.table.lock().unwrap();
        // The table, the worker and both callers each hold the load.
        table
            .loading
            .get(LOCAL)
            .is_some_and(|load| Arc::strong_count(load) == 4)
    });
    let unrelated = dispatch_in_thread(&routes, ID)
        .recv_timeout(HANG_GUARD)
        .expect("REST load and send while the adapter still waits");
    assert_eq!(unrelated.response, Some(json!({"way":"rest"})));
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 1);

    advance(&routes, LOAD_WAIT);
    for result in [first, joined] {
        assert_miss(
            result.recv_timeout(HANG_GUARD).unwrap(),
            Retryability::AutoRetryable,
        );
    }
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 1);
    assert!(routes
        .shared
        .table
        .lock()
        .unwrap()
        .loading
        .contains_key(LOCAL));
    release.send(()).unwrap();
    until(|| routes.knows(LOCAL));
    assert_eq!(
        routes
            .dispatch(request(LOCAL), &ResolvedCredential::anonymous())
            .response,
        Some(json!({"way":"local"}))
    );
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 1);
}

#[test]
fn a_load_overtaken_by_revocation_cannot_publish_or_send() {
    let adapter = Adapter::new();
    let (_scratch, store, routes) = local_rig(&adapter);
    let _reconciler = reconciler(&store, &routes);
    let (entered, release) = adapter.hold_entry_read();
    let waiting = dispatch_in_thread(&routes, LOCAL);
    entered.recv_timeout(HANG_GUARD).unwrap();
    assert!(store.revoke_connection(OWNER, LOCAL).unwrap());
    routes.remove(LOCAL);
    release.send(()).unwrap();
    assert_miss(
        waiting.recv_timeout(HANG_GUARD).unwrap(),
        Retryability::Terminal,
    );
    assert!(!routes.knows(LOCAL));
    assert!(adapter.calls.lock().unwrap().is_empty());
    advance(&routes, FAILED_LOAD_PAUSE);
    assert_miss(
        routes.dispatch(request(LOCAL), &ResolvedCredential::anonymous()),
        Retryability::Terminal,
    );
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 1);
}

#[test]
fn a_changed_manifest_discards_the_load_without_a_cooldown() {
    let adapter = Adapter::new();
    let (_scratch, store, routes) = local_rig(&adapter);
    let _reconciler = reconciler(&store, &routes);
    let (entered, release) = adapter.hold_entry_read();
    let waiting = dispatch_in_thread(&routes, LOCAL);
    entered.recv_timeout(HANG_GUARD).unwrap();

    let row = store.connection(OWNER, LOCAL).unwrap().unwrap();
    let principal = crate::CATALOG_PRINCIPAL;
    let mut document = store
        .manifest_json(principal, &row.app_key)
        .unwrap()
        .unwrap();
    document["name"] = json!("A different reviewed manifest");
    let hash = crate::jcs::jcs_sha256(&document).unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
        "UPDATE app_manifests SET content_hash=?1, manifest_json=?2 WHERE principal=?3 AND key=?4",
        (hash, document.to_string(), principal, row.app_key),
    )
    });
    release.send(()).unwrap();
    assert_miss(
        waiting.recv_timeout(HANG_GUARD).unwrap(),
        Retryability::AutoRetryable,
    );
    assert!(!routes.knows(LOCAL));
    assert!(adapter.calls.lock().unwrap().is_empty());

    let response = routes.dispatch(request(LOCAL), &ResolvedCredential::anonymous());
    assert_eq!(
        response.response,
        Some(json!({"way":"local"})),
        "{response:?}"
    );
    assert_eq!(adapter.reads.load(Ordering::SeqCst), 2);
}

#[test]
fn shutdown_wakes_the_first_caller_and_prevents_late_registration() {
    let adapter = Adapter::new();
    let (_scratch, store, routes) = local_rig(&adapter);
    let _reconciler = reconciler(&store, &routes);
    let (entered, release) = adapter.hold_entry_read();
    let waiting = dispatch_in_thread(&routes, LOCAL);
    entered.recv_timeout(HANG_GUARD).unwrap();
    routes.stop();
    assert_miss(
        waiting
            .recv_timeout(HANG_GUARD)
            .expect("waiter stops before the adapter returns"),
        Retryability::Terminal,
    );
    release.send(()).unwrap();
    until(|| routes.shared.table.lock().unwrap().loading.is_empty());
    assert!(!routes.knows(LOCAL));
    assert!(adapter.calls.lock().unwrap().is_empty());
}

#[test]
fn ambiguous_ids_never_dispatch_after_a_miss() {
    let (_scratch, store, routes) = rig(None);
    let _reconciler = reconciler(&store, &routes);
    let rest = rest();
    store
        .upsert_manifest(
            crate::CATALOG_PRINCIPAL,
            &manifest("rest", "rest_api", format!("http://{}", rest.address())),
        )
        .unwrap();
    for owner in [OWNER, "second-owner"] {
        insert(&store, owner, ID, "rest", "active");
    }
    assert_miss(
        routes.dispatch(request(ID), &ResolvedCredential::anonymous()),
        Retryability::AutoRetryable,
    );
    assert!(!routes.knows(ID));
    assert_eq!(rest.connections(), 0);
}
