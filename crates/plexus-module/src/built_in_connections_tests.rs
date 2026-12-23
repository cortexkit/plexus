use super::*;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};

use plexus_conformance::stub_server::{StubMcpServer, StubTool};
use plexus_core::storage::plexus_store_descriptor;
use plexus_core::test_scratch::Scratch;
use plexus_core::{McpRemoteTransport, PlexusStore, StubCredentialSource};
use serde_json::Value;
use subc_protocol::Principal;

use crate::composition::ModuleRuntime;
use crate::test_support::{closed_loopback_url, install_catalog_manifest, send_tool_call};

const GREP: &BuiltInConnection = &BUILT_IN_CONNECTIONS[0];

fn stub() -> StubMcpServer {
    StubMcpServer::start(vec![StubTool::new(
        GREP.action,
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "useRegexp": {"type": "boolean"},
                "matchCase": {"type": "boolean"},
                "matchWholeWords": {"type": "boolean"}
            },
            "required": ["query"]
        }),
    )])
    .unwrap()
}

/// One start of the module on the database at `path`: catalog and built-in
/// permissions first, as in production, and the vendor at `endpoint`.
fn start(path: &std::path::Path, endpoint: &str) -> Arc<ModuleState> {
    let store =
        Arc::new(PlexusStore::open(&plexus_store_descriptor(path.to_string_lossy())).unwrap());
    install_catalog_manifest(&store, "grep_app.jsonc");
    store.ensure_default_grants().unwrap();
    let mut runtime = ModuleRuntime::with_stub_credentials_and_mcp_transport(
        store,
        Arc::new(StubCredentialSource::default()),
        Arc::new(McpRemoteTransport::default()),
        Some(endpoint.to_owned()),
    );
    runtime.connect_built_ins = true;
    Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime,
    })
}

/// For a run that must settle in its first try: waiting for a second one would
/// outlast the guard in [`run`].
const ONE_TRY: fn(Option<i64>) -> i64 = |_| 3_600_000;

/// Run the background task until it has nothing left to do.
async fn run(state: &Arc<ModuleState>, delay: fn(Option<i64>) -> i64) {
    let (_running, stop) = mpsc::channel(1);
    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        spawn_with_retry_delay(Arc::clone(state), stop, delay),
    )
    .await
    .expect("the built-in connection settles")
    .unwrap();
}

async fn search(state: &Arc<ModuleState>, module_id: &str) -> Value {
    send_tool_call(
        state,
        Principal::Reserved {
            module_id: module_id.into(),
        },
        None,
        None,
        crate::manifest::CODE_SEARCH_TOOL,
        json!({"query": "fn main"}),
    )
    .await
}

fn assert_search_reached(vendor: &StubMcpServer) {
    vendor
        .verify_last_call(
            GREP.action,
            &json!({"query": "fn main", "useRegexp": false,
                    "matchCase": false, "matchWholeWords": false}),
        )
        .unwrap();
}

fn status(state: &Arc<ModuleState>) -> Option<String> {
    state
        .store()
        .connection(OWNER, GREP.connection_id)
        .unwrap()
        .map(|connection| connection.status)
}

fn audited(state: &Arc<ModuleState>, action: &str) -> usize {
    state
        .store()
        .list_audit(OWNER)
        .unwrap()
        .iter()
        .filter(|row| row.action.as_deref() == Some(action))
        .count()
}

fn all_rows(path: &std::path::Path, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
    let columns = statement.column_count();
    let rows = statement
        .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_store_serves_code_search_without_an_operator_call() {
    let db = Scratch::database("built-in-first-start");
    let vendor = stub();
    let state = start(db.path(), vendor.endpoint());
    let confirmations = crate::operator_confirmation::test_confirmation_calls();
    run(&state, ONE_TRY).await;

    assert_eq!(status(&state).as_deref(), Some("active"));
    let action = state
        .store()
        .catalog_action(OWNER, GREP.connection_id, GREP.action)
        .unwrap()
        .unwrap();
    assert_eq!(action.schema["required"], json!(["query"]), "pinned schema");
    search(&state, "prefrontal").await;
    assert_search_reached(&vendor);

    assert_eq!(audited(&state, "auto_connected"), 1);
    assert_eq!(
        crate::operator_confirmation::test_confirmation_calls(),
        confirmations
    );
    assert_eq!(state.store().web_search_order().unwrap(), None);
    assert!(all_rows(db.path(), "web_search_allowance_counts").is_empty());
}

/// Refuses every connection while `refusals` lasts, then forwards to `target`.
fn flaky_proxy(target: &str, refusals: usize) -> (String, Arc<AtomicUsize>) {
    let upstream = target
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .map(|(address, _)| address.to_owned())
        .expect("a stub endpoint");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let refused = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&refused);
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            if count.load(Ordering::SeqCst) < refusals {
                count.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            let Ok(server) = TcpStream::connect(&upstream) else {
                return;
            };
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                });
            }
        }
    });
    (url, refused)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vendor_that_fails_first_is_tried_again_until_it_connects() {
    static WAITS: AtomicUsize = AtomicUsize::new(0);
    let db = Scratch::database("built-in-retry");
    let vendor = stub();
    let (url, refused) = flaky_proxy(vendor.endpoint(), 4);
    let state = start(db.path(), &url);
    run(&state, |_| {
        WAITS.fetch_add(1, Ordering::SeqCst);
        1
    })
    .await;
    assert_eq!(refused.load(Ordering::SeqCst), 4);
    assert!(WAITS.load(Ordering::SeqCst) > 1, "more than one try");
    assert_eq!(status(&state).as_deref(), Some("active"));
    assert_eq!(audited(&state, "auto_connected"), 1);
    assert_eq!(audited(&state, "issue_ticket"), 1, "a retry only discovers");
    search(&state, "prefrontal").await;
    assert_search_reached(&vendor);
}

#[test]
fn the_waits_are_those_of_the_stored_search_keys() {
    let mut previous = None;
    let waits: Vec<_> = (0..8)
        .map(|_| {
            let delay = retry_delay_ms(previous);
            previous = Some(delay);
            delay / 60_000
        })
        .collect();
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_connection_asks_the_caller_to_retry_and_a_restart_finishes_it() {
    let db = Scratch::database("built-in-unfinished");
    {
        let state = start(db.path(), &closed_loopback_url("/mcp"));
        // Both before the first try and after a failed one.
        for tried in [false, true] {
            if tried {
                assert!(!settle(&state, GREP, 60_000));
                assert_eq!(audited(&state, "auto_connected"), 0);
            }
            let reply = search(&state, "prefrontal").await;
            assert_eq!(reply["errorCode"], "backend_unavailable", "{reply}");
            let text = reply["content"][0]["text"].as_str().unwrap();
            assert!(
                text.contains("isn't connected yet") && text.contains("try again in 60 seconds"),
                "{reply}"
            );
            // A module without search permission is still told so.
            let reply = search(&state, "example").await;
            assert_eq!(reply["errorCode"], "code_search_not_granted", "{reply}");
        }
    }
    let vendor = stub();
    let state = start(db.path(), vendor.endpoint());
    run(&state, ONE_TRY).await;
    assert_eq!(status(&state).as_deref(), Some("active"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_connection_keeps_its_whole_row_and_generation() {
    let db = Scratch::database("built-in-hand-made");
    let vendor = stub();
    let state = start(db.path(), vendor.endpoint());
    let discovery = composite_admin::issue_and_connect(
        &state,
        OWNER,
        &json!({"app_key": GREP.app_key, "connection_id": "conn-grep-app",
                "risk_ceiling": "read", "action_selectors": [GREP.action]}),
        None,
    )
    .map_err(|(stage, reply)| format!("{stage}: {reply}"))
    .unwrap();
    assert_eq!(discovery.outcome, "complete");
    let tables = [
        "connections",
        "catalog_actions",
        "connection_labels",
        "audit_journal",
    ];
    let before = tables.map(|table| all_rows(db.path(), table));
    assert_eq!(before[0].len(), 1);
    run(&state, ONE_TRY).await;
    assert_eq!(tables.map(|table| all_rows(db.path(), table)), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_connection_stays_removed_over_a_restart() {
    let vendor = stub();
    for removal in ["revoked", "disabled", "deleted"] {
        let db = Scratch::database("built-in-removed");
        {
            let state = start(db.path(), vendor.endpoint());
            run(&state, ONE_TRY).await;
            let store = state.store();
            match removal {
                "revoked" => assert!(store.revoke_connection(OWNER, GREP.connection_id).unwrap()),
                "disabled" => assert!(store
                    .set_connection_health(OWNER, GREP.connection_id, "disabled", &json!({}))
                    .unwrap()),
                _ => {
                    store
                        .delete_connection(OWNER, GREP.connection_id, true)
                        .unwrap();
                }
            }
        }
        let state = start(db.path(), vendor.endpoint());
        run(&state, ONE_TRY).await;
        let expected = (removal != "deleted").then_some(removal);
        assert_eq!(status(&state).as_deref(), expected);
        assert_eq!(audited(&state, "issue_ticket"), 1, "{removal}");
        let reply = search(&state, "prefrontal").await;
        assert_eq!(reply["errorCode"], "code_search_not_granted", "{reply}");
    }
}
