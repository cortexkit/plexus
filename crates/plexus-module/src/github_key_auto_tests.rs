use super::*;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer, CkcredWatch};
use plexus_core::github_identity::{PrefrontalRouteError, PrefrontalRoutePeer};
use plexus_core::repository_ownership::EntorhinalRepositoryRegistry;
use plexus_core::storage::github_key_auto::plan;
use plexus_core::storage::{now_ms, plexus_store_descriptor};
use plexus_core::test_scratch::Scratch;
use plexus_core::{McpRemoteTransport, PlexusStore, StubCredentialSource};
use serde_json::json;
use tokio::sync::mpsc;

use crate::composition::ModuleRuntime;
use crate::test_support::{
    catalog_manifest_value, eventually, scheduler_passes, spawn_test_scheduler,
};

const IDS: [&str; 6] = [
    "conn-github",
    "conn-github-actions",
    "conn-github-comments",
    "conn-github-pr-comments",
    "conn-github-prs",
    "conn-github-releases",
];
const PRS: &str = "conn-github-prs";
const LONG_AGO: &str = "2020-01-02T03:04:05Z";

/// Stands in for GitHub's MCP server and its REST API on one address.
struct GitHub {
    address: String,
    seen: Arc<Mutex<Seen>>,
}

#[derive(Default)]
struct Seen {
    /// The key GitHub accepts; everything else gets 401.
    key: String,
    /// Close every connection without an answer.
    down: bool,
    /// Whether the key may read the repository.
    unreadable: bool,
    /// Whether GitHub fails to answer which repository it is.
    nameless: bool,
    issues: Vec<Value>,
    release: Option<Value>,
    /// How often each tool or path was asked for with the accepted key.
    calls: BTreeMap<String, usize>,
    refused: usize,
}

impl GitHub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Seen {
            key: "first-key".into(),
            issues: vec![item(1, LONG_AGO)],
            ..Seen::default()
        }));
        let shared = Arc::clone(&seen);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let _ = serve(client, &shared);
                });
            }
        });
        Self { address, seen }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap()
    }

    fn calls(&self, name: &str) -> usize {
        self.seen().calls.get(name).copied().unwrap_or(0)
    }
}

fn item(number: i64, updated_at: &str) -> Value {
    json!({"number":number,"title":"An item","updated_at":updated_at,"created_at":updated_at,
           "state":"open","user":{"login":"author"}})
}

/// Answer one request and close the connection.
fn serve(client: TcpStream, seen: &Mutex<Seen>) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or("").to_owned();
    let (mut length, mut key) = (0, String::new());
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap_or(("", ""));
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().unwrap_or(0),
            "authorization" => key = value.trim().trim_start_matches("Bearer ").to_owned(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let message: Value = serde_json::from_slice(&body).unwrap_or_default();
    let answer = {
        let mut seen = seen.lock().unwrap();
        if seen.down {
            return Ok(());
        }
        if key != seen.key {
            seen.refused += 1;
            Some((401, json!({"message":"Bad credentials"})))
        } else if path.starts_with("/mcp") {
            mcp_answer(&mut seen, &message)
        } else {
            Some(rest_answer(&mut seen, &path))
        }
    };
    let (status, body) = answer.map_or((202, String::new()), |(status, body)| {
        (status, body.to_string())
    });
    let mut client = reader.into_inner();
    write!(
        client,
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// `None` for a notification, which is only accepted.
fn mcp_answer(seen: &mut Seen, message: &Value) -> Option<(u16, Value)> {
    let result = match message["method"].as_str()? {
        "initialize" => json!({"protocolVersion":"2025-03-26","capabilities":{},
            "serverInfo":{"name":"github-stub","version":"1"}}),
        "tools/list" => {
            *seen.calls.entry("tools/list".into()).or_default() += 1;
            let schema = json!({"type":"object","properties":{
                "owner":{"type":"string"},"repo":{"type":"string"},"since":{"type":"string"},
                "orderBy":{"type":"string"},"direction":{"type":"string"},
                "perPage":{"type":"integer"},"page":{"type":"integer"},"after":{"type":"string"},
                "sort":{"type":"string"},"state":{"type":"string"},"method":{"type":"string"},
                "issue_number":{"type":"integer"},"pullNumber":{"type":"integer"}},
                "required":["owner","repo"]});
            let tools: Vec<_> = [
                "issue_read",
                "list_issues",
                "pull_request_read",
                "list_pull_requests",
                "get_latest_release",
            ]
            .iter()
            .map(|name| json!({"name":name,"description":name,"inputSchema":schema}))
            .collect();
            json!({"tools":tools})
        }
        "tools/call" => {
            let name = message["params"]["name"].as_str().unwrap().to_owned();
            *seen.calls.entry(name.clone()).or_default() += 1;
            if name == "get_latest_release" && !seen.unreadable && seen.release.is_none() {
                let text = "failed to get latest release: GET \
                            https://api.github.com/repos/owner/repo/releases/latest: \
                            404 Not Found []";
                return Some((
                    200,
                    json!({"jsonrpc":"2.0","id":message["id"],
                        "result":{"content":[{"type":"text","text":text}],"isError":true}}),
                ));
            }
            let answer = match name.as_str() {
                "list_issues" => {
                    // GitHub itself leaves out what is older than `since`. Its
                    // timestamps compare as text.
                    let since = message["params"]["arguments"]["since"]
                        .as_str()
                        .expect("an issue poll names a start");
                    let issues: Vec<_> = seen
                        .issues
                        .iter()
                        .filter(|issue| issue["updated_at"].as_str() >= Some(since))
                        .collect();
                    json!({"issues":issues,"pageInfo":{"hasNextPage":false}})
                }
                "list_pull_requests" => json!(seen.issues),
                "get_latest_release" => json!(seen.release),
                _ => json!([]),
            };
            json!({"content":[{"type":"text","text":if seen.unreadable {
                "Could not resolve to a Repository".into()
            } else {
                answer.to_string()
            }}],"isError":seen.unreadable})
        }
        "notifications/initialized" => return None,
        // The client first asks whether the server speaks a newer protocol.
        _ => {
            return Some((
                400,
                json!({"jsonrpc":"2.0","id":message["id"],
                    "error":{"code":-32601,"message":"method not found"}}),
            ))
        }
    };
    Some((
        200,
        json!({"jsonrpc":"2.0","id":message["id"],"result":result}),
    ))
}

fn rest_answer(seen: &mut Seen, path: &str) -> (u16, Value) {
    let path = path.split('?').next().unwrap();
    *seen.calls.entry(path.into()).or_default() += 1;
    if seen.unreadable && path.ends_with("/actions/runs") {
        return (
            403,
            json!({"message":"Resource not accessible by personal access token"}),
        );
    }
    if seen.unreadable {
        return (404, json!({"message":"Not Found"}));
    }
    if seen.nameless && !path.ends_with("/actions/runs") {
        return (502, json!({"message":"Bad Gateway"}));
    }
    if path.ends_with("/actions/runs") {
        // A run that failed long before the watch began.
        let run = json!({"id":7,"run_attempt":1,"created_at":LONG_AGO,"run_started_at":LONG_AGO,
            "updated_at":LONG_AGO,"status":"completed","conclusion":"failure","event":"push",
            "head_branch":"main","pull_requests":[],"repository":{"id":101}});
        return (200, json!({"total_count":1,"workflow_runs":[run]}));
    }
    (200, json!({"id":101,"full_name":"owner/repo"}))
}

/// The vault: the scoped list it answers with, and the notices it sends.
struct Vault {
    reply: Mutex<Value>,
    watches: Mutex<Vec<mpsc::Sender<Value>>>,
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, _params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        Ok(self.reply.lock().unwrap().clone())
    }
    fn watch_scoped(&self) -> Result<CkcredWatch, CkcredRouteError> {
        let (sender, receiver) = mpsc::channel(16);
        // A new watch starts with the current view.
        sender.try_send(json!({"kind":"changed"})).unwrap();
        self.watches.lock().unwrap().push(sender);
        Ok(CkcredWatch::from_events(receiver))
    }
}

/// The scoped list with `rows`, made with the permission on the category.
fn list(rows: Vec<Value>) -> Value {
    json!({"result":{"credentials":rows,"view":"v","grants":2,"grant_tuples":[
        {"operation":"list","selector":"connector","selector_kind":"category"},
        {"operation":"read","selector":"connector","selector_kind":"category"}]}})
}

fn row(id: &str, incarnation: &str, record_version: u64, state: &str) -> Value {
    json!({"id":id,"provider":"github","type":"apikey","state":state,"categories":["connector"],
           "incarnation":incarnation,"record_version":record_version,"operations":["list","read"]})
}

fn key(incarnation: &str, record_version: u64) -> Value {
    list(vec![row(
        CREDENTIAL_ID,
        incarnation,
        record_version,
        "active",
    )])
}

/// Agents and Projects with one project, whose folder belongs to `owner/repo`.
struct Projects;

impl PrefrontalRoutePeer for Projects {
    fn call(&self, op: &str, _params: Value) -> Result<Value, PrefrontalRouteError> {
        Ok(match op {
            "resolve_remote" => json!({"result":{"status":"found","projectId":"project",
                "root":"/test","generation":1,"incarnation":"one"}}),
            _ => json!({"result":{"projects":[{"projectId":"project","name":"test",
                "roots":["/test"],"implicit":false,"refKind":"local","rootRecords":[{
                "root":"/test","identity":"unbound","approval":{"state":"unapproved"},
                "remotes":[{"name":"origin","owner":"owner","repo":"repo","owned":true}]}]}],
                "workspaces":[],"generation":1,"incarnation":"one"}}),
        })
    }
}

/// One start of the module on the database at `path`.
struct Module {
    state: Arc<ModuleState>,
    credentials: Arc<StubCredentialSource>,
    vault: Arc<Vault>,
}

fn start(path: &std::path::Path, github: &GitHub) -> Module {
    start_with_role(
        path,
        github,
        Arc::new(crate::role_lease::RoleLease::test_admitted()),
    )
}

fn start_with_role(
    path: &std::path::Path,
    github: &GitHub,
    role: Arc<crate::role_lease::RoleLease>,
) -> Module {
    let credentials = Arc::new(StubCredentialSource::default());
    credentials.set_success(CREDENTIAL_ID.as_bytes(), b"first-key".to_vec(), None, 1);
    compose(open_store(path, github), credentials, role, None)
}

fn open_store(path: &std::path::Path, github: &GitHub) -> Arc<PlexusStore> {
    let store =
        Arc::new(PlexusStore::open(&plexus_store_descriptor(path.to_string_lossy())).unwrap());
    for (file, url) in [
        ("github.jsonc", format!("{}/mcp", github.address)),
        ("github_actions.jsonc", github.address.clone()),
    ] {
        let mut manifest = catalog_manifest_value(file);
        manifest["transport"]["url"] = json!(url);
        store
            .upsert_manifest(
                plexus_core::storage::CATALOG_PRINCIPAL,
                &plexus_core::ingest_value(manifest).unwrap(),
            )
            .unwrap();
    }
    store.ensure_default_grants().unwrap();
    store
}

/// `shared` says whether the watches are shared through the hub, as they are in
/// production.
fn compose(
    store: Arc<PlexusStore>,
    credentials: Arc<StubCredentialSource>,
    role: Arc<crate::role_lease::RoleLease>,
    shared: Option<tokio::sync::watch::Sender<bool>>,
) -> Module {
    let vault = Arc::new(Vault {
        reply: Mutex::new(list(Vec::new())),
        watches: Mutex::default(),
    });
    let mut runtime = ModuleRuntime::with_stub_credentials_and_mcp_transport(
        store,
        Arc::clone(&credentials),
        Arc::new(McpRemoteTransport::default()),
        None,
    );
    runtime.watch_github = role;
    runtime.fleet_watch_ready = shared;
    runtime.vault_peer = Some(Arc::clone(&vault) as Arc<dyn CkcredRoutePeer>);
    runtime.repository_registry = Some(Arc::new(EntorhinalRepositoryRegistry::new(Arc::new(
        Projects,
    ))));
    // As a start does for the connections already stored.
    runtime.reconciler.register_transports(OWNER);
    Module {
        state: Arc::new(ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime,
        }),
        credentials,
        vault,
    }
}

impl Module {
    fn store(&self) -> &Arc<PlexusStore> {
        self.state.store()
    }

    fn statuses(&self) -> Vec<Option<String>> {
        IDS.iter()
            .map(|id| {
                self.store()
                    .connection(OWNER, id)
                    .unwrap()
                    .map(|row| row.status)
            })
            .collect()
    }

    fn all(&self, status: &str) -> bool {
        self.statuses()
            .iter()
            .all(|found| found.as_deref() == Some(status))
    }

    fn pinned(&self) -> usize {
        self.store()
            .github_key_connections()
            .unwrap()
            .iter()
            .filter(|(_, _, pinned)| *pinned)
            .count()
    }

    fn watches(&self, status: &str) -> usize {
        self.store()
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .iter()
            .filter(|watch| watch.status == status)
            .count()
    }

    fn overview(&self) -> Vec<Value> {
        let overview = self.store().connections_overview(now_ms(), false).unwrap();
        serde_json::to_value(overview).unwrap()["connections"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn polled(&self) {
        // Cadences are minutes long; make every watch due again.
        for watch in self.store().list_subscriptions(OWNER, None, None).unwrap() {
            self.store()
                .record_poll_attempt(OWNER, &watch.subscription_id, 1)
                .unwrap();
        }
    }
}

/// One look at the vault's list, as after a notice.
fn look(module: &Module, reconciler: &mut Reconciler, reply: &Value) {
    reconciler.reconcile(&module.state, reply, now_ms(), true);
}

fn rows(path: &std::path::Path, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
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

const WAIT: Duration = crate::bounded::HANG_GUARD;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_key_brings_github_watching_without_an_operator() {
    let db = Scratch::database("github-key-first");
    let github = GitHub::start();
    let module = start(db.path(), &github);
    let confirmations = crate::operator_confirmation::test_confirmation_calls();
    let (_vault_stop, stop) = mpsc::channel(1);
    let vault_watch = crate::web_search_auto::spawn(Arc::clone(&module.state), stop);
    let (_scheduler_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    // The hourly ownership pass is over before the key arrives, so the watches
    // below can only come from a wake.
    assert!(scheduler_passes(&module.state.health, 3).await);
    assert!(eventually(WAIT, || !module.vault.watches.lock().unwrap().is_empty()).await);
    assert_eq!(module.statuses(), vec![None; 6]);
    *module.vault.reply.lock().unwrap() = key("one", 1);
    let notices = module.vault.watches.lock().unwrap()[0].clone();
    notices.send(json!({"kind":"changed"})).await.unwrap();

    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    assert!(module.all("active"));
    let store = module.store();
    for spec in plan().connections {
        let id = &spec.connection_id;
        assert_eq!(
            store.connection_labels(OWNER, id).unwrap(),
            BTreeSet::from(["github".to_owned()]),
            "{id}"
        );
        assert_eq!(
            store
                .connection_credential_reference(OWNER, id)
                .unwrap()
                .as_deref(),
            Some(CREDENTIAL_ID)
        );
    }
    let grants = store.list_all_grants(OWNER).unwrap();
    assert_eq!(grants.len(), 9);
    assert!(grants
        .iter()
        .all(|grant| grant.grantee_principal == OWNER && grant.expires_at.is_none()));
    // The stored setup is exactly the reviewed plan.
    let check = store.preview_github_watch_plan(&plan()).unwrap().unwrap();
    assert!(check.connections.iter().all(|status| *status
        == plexus_core::storage::github_watch_provision::ProvisionStatus::AlreadyIdentical));
    assert_eq!(
        crate::operator_confirmation::test_confirmation_calls(),
        confirmations
    );

    // Each watch carries the project, and none reports what was there before.
    let watches = store.list_subscriptions(OWNER, None, None).unwrap();
    let mut actions: Vec<_> = watches.iter().map(|watch| watch.action.as_str()).collect();
    actions.sort_unstable();
    assert_eq!(
        actions,
        [
            "get_latest_release",
            "list_issues",
            "list_pull_requests",
            "list_workflow_runs"
        ]
    );
    for watch in &watches {
        assert_eq!(watch.project_id.as_deref(), Some("project"));
    }
    let answered = || {
        store
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .iter()
            .all(|watch| watch.last_success_at_ms.is_some())
    };
    assert!(eventually(WAIT, answered).await);
    assert!(github.calls("list_issues") > 0);
    assert!(github.calls("/repos/owner/repo/actions/runs") > 0);
    let events = store.list_events(OWNER, None, None).unwrap();
    assert!(events.is_empty(), "{events:?}");

    // What happens from now on is reported.
    github.seen().issues.push(item(2, "2099-01-02T03:04:05Z"));
    module.polled();
    assert!(
        eventually(WAIT, || store.list_events(OWNER, None, None).unwrap().len()
            == 2)
        .await,
        "one issue and one pull request"
    );
    vault_watch.abort();
    scheduler.abort();
}

/// The state of the operator's own computers: watching was made by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hand_made_setup_keeps_every_row() {
    let github = GitHub::start();
    for by_hand in [6, 1] {
        let db = Scratch::database("github-key-hand-made");
        {
            let module = start(db.path(), &github);
            let mut plan = plan();
            plan.connections.truncate(by_hand);
            let store = module.store();
            let check = store.preview_github_watch_plan(&plan).unwrap().unwrap();
            store
                .apply_github_watch_plan(&plan, &check)
                .unwrap()
                .unwrap();
        }
        let tables = [
            "connections",
            "call_grants",
            "connection_labels",
            "catalog_actions",
            "trigger_subscriptions",
        ];
        let module = start(db.path(), &github);
        let before = tables.map(|table| rows(db.path(), table));
        assert_eq!(before[0].len(), by_hand);
        assert!(before[2].is_empty(), "the command installs no labels");
        let mut reconciler = Reconciler::default();
        for reply in [
            key("one", 1),
            key("one", 2),
            list(vec![row(CREDENTIAL_ID, "one", 2, "needs_reauth")]),
            list(Vec::new()),
            key("two", 1),
        ] {
            look(&module, &mut reconciler, &reply);
            reconciler.follow_up(&module.state, now_ms());
            assert_eq!(
                tables.map(|table| rows(db.path(), table)),
                before,
                "{reply}"
            );
        }
        // Each key counts as handled.
        assert_eq!(rows(db.path(), "github_key_setups").len(), 2);
        assert_eq!(github.calls("tools/list"), 0);
    }
}

/// Stands in for the hub: takes every change to the shared watches.
async fn accept_shared_watches(store: Arc<PlexusStore>) {
    let mut revision = 0;
    loop {
        for edit in store.pending_fleet_watch_edits(16).unwrap() {
            revision += 1;
            store
                .finish_fleet_watch_edit(&edit, Some((revision, &edit.body)))
                .unwrap();
        }
        for edit in store.pending_fleet_watch_cursors(16).unwrap() {
            revision += 1;
            store
                .finish_fleet_watch_cursor(&edit, Some(revision))
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A customer's first day: an empty store, one project with a GitHub `origin`
/// and a key in the vault. There is no bot, no webhook relay key and no
/// operator. The computer qualifies for the watching role by its own checks and
/// gets it from a stand-in for Agents and Projects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_customers_key_alone_leads_to_a_stored_event() {
    let db = Scratch::database("github-key-first-day");
    let github = GitHub::start();
    let store = open_store(db.path(), &github);
    let credentials = Arc::new(StubCredentialSource::default());
    let asking = crate::role_lease::client::tests::Pending::spawn(
        100_000,
        Some(Arc::clone(&store)),
        Arc::clone(&credentials) as Arc<dyn plexus_core::CredentialSource>,
    )
    .await;
    let module = compose(
        Arc::clone(&store),
        Arc::clone(&credentials),
        Arc::clone(&asking.role),
        Some(tokio::sync::watch::channel(true).0),
    );
    let watching = || {
        let report = serde_json::to_value(crate::background::health_report(&module.state)).unwrap();
        (
            report["status"].clone(),
            report["metrics"]["watchGithub"].clone(),
        )
    };
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_url = format!("ws://{}", relay.local_addr().unwrap());
    let (_vault_stop, stop) = mpsc::channel(1);
    let vault_watch = crate::web_search_auto::spawn(Arc::clone(&module.state), stop);
    let (_scheduler_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    let (_relay_stop, stop) = mpsc::channel(1);
    let relays = crate::relay::spawn_with_urls(
        Arc::clone(&module.state),
        stop,
        relay_url.clone(),
        relay_url,
    );
    let hub = tokio::spawn(accept_shared_watches(Arc::clone(&store)));
    assert!(
        eventually(WAIT, || watching().1["candidateReason"]
            == "github_keys_unavailable")
        .await
    );
    assert_eq!(watching().1["candidate"], false);
    assert!(eventually(WAIT, || !module.vault.watches.lock().unwrap().is_empty()).await);

    // The person stores the key.
    credentials.set_success(CREDENTIAL_ID.as_bytes(), b"first-key".to_vec(), None, 1);
    *module.vault.reply.lock().unwrap() = key("one", 1);
    let notices = module.vault.watches.lock().unwrap()[0].clone();
    notices.send(json!({"kind":"changed"})).await.unwrap();
    let mut role = asking.open().await;
    assert_eq!(watching().1["candidate"], true);
    role.hold().await;

    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    // The hub gives each position back, and with it the time of its poll. That has
    // to be over before the watches are made due again.
    let polled = || {
        let watches = store.list_subscriptions(OWNER, None, None).unwrap();
        watches
            .iter()
            .all(|watch| watch.last_success_at_ms.is_some())
            && store.pending_fleet_watch_edits(1).unwrap().is_empty()
            && store.pending_fleet_watch_cursors(1).unwrap().is_empty()
    };
    assert!(eventually(WAIT, polled).await);
    assert!(store.list_events(OWNER, None, None).unwrap().is_empty());
    github.seen().issues.push(item(2, "2099-01-02T03:04:05Z"));
    module.polled();
    let projects = || rows(db.path(), "event_outbox").len();
    assert!(eventually(WAIT, || projects() == 2).await);
    let conn = rusqlite::Connection::open(db.path()).unwrap();
    let stored: (String, String, i64) = conn
        .query_row(
            "SELECT o.repo, o.project, count(*) OVER () FROM event_outbox o
             WHERE o.event_name='github_issue_changed'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(stored, ("owner/repo".into(), "project".into(), 1));

    // Polling alone is a healthy state.
    let relay_state = || module.state.health.relay.status()["sources"][0]["state"].clone();
    assert!(eventually(WAIT, || relay_state() == "no_credential").await);
    let (status, watch) = watching();
    assert_eq!(status, "ok", "{watch}");
    assert_eq!(watch["state"], "held");
    assert_eq!(watch["candidateReason"], Value::Null);
    // A relay key that comes later is used without a restart.
    relay.set_nonblocking(true).unwrap();
    credentials.set_success(b"relay:github", b"relay-key".to_vec(), None, 1);
    assert!(eventually(WAIT, || relay.accept().is_ok()).await);

    for task in [vault_watch, scheduler, relays, hub] {
        task.abort();
    }
    role.finish().await;
}

/// `removal` as the person's own operations do it.
fn remove(store: &PlexusStore, id: &str, removal: &str) {
    match removal {
        "revoked" => assert!(store.revoke_connection(OWNER, id).unwrap()),
        "disabled" => assert!(store
            .set_connection_health(OWNER, id, "disabled", &json!({}))
            .unwrap()),
        _ => {
            for grant in store.list_all_grants(OWNER).unwrap() {
                if grant.connection_id == id {
                    store.revoke_grant(OWNER, &grant.grant_id).unwrap();
                }
            }
            store.delete_connection(OWNER, id, true).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_the_person_removed_stays_removed() {
    let github = GitHub::start();
    for removal in ["revoked", "disabled", "deleted"] {
        let db = Scratch::database("github-key-removed");
        let older = |name: &str| db.path().with_file_name(name);
        drop(start(db.path(), &github));
        std::fs::copy(db.path(), older("before-key.db")).unwrap();
        {
            let module = start(db.path(), &github);
            look(&module, &mut Reconciler::default(), &key("one", 1));
            assert!(module.all("active"));
        }
        std::fs::copy(db.path(), older("before-removal.db")).unwrap();
        let expected: Vec<_> = IDS
            .iter()
            .map(|id| match (*id == PRS, removal) {
                (false, _) => Some("active".to_owned()),
                (true, "deleted") => None,
                (true, _) => Some(removal.to_owned()),
            })
            .collect();
        {
            let module = start(db.path(), &github);
            remove(module.store(), PRS, removal);
            look(&module, &mut Reconciler::default(), &key("one", 1));
            assert_eq!(module.statuses(), expected);
        }
        // After a restart, and for a replaced key.
        for reply in [key("one", 1), key("one", 2)] {
            let module = start(db.path(), &github);
            look(&module, &mut Reconciler::default(), &reply);
            assert_eq!(module.statuses(), expected, "{removal}: {reply}");
        }
        // In a restored store. One from before the setup never gets the
        // connection; one that still has it loses it again. A key that was
        // removed and stored again since then sets up everything.
        for (backup, stored, left) in [
            ("before-key.db", key("one", 1), None),
            ("before-removal.db", key("one", 1), Some("revoked")),
            ("before-key.db", key("two", 1), Some("active")),
            ("before-removal.db", key("two", 1), Some("active")),
        ] {
            for sidecar in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{sidecar}", db.path().display()));
            }
            std::fs::copy(older(backup), db.path()).unwrap();
            let module = start(db.path(), &github);
            look(&module, &mut Reconciler::default(), &stored);
            let statuses = module.statuses();
            for (id, status) in IDS.iter().zip(statuses) {
                let expected = if *id == PRS { left } else { Some("active") };
                assert_eq!(
                    status.as_deref(),
                    expected,
                    "{removal}, {backup}, {stored}: {id}"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_key_gone_ends_its_connections_and_a_new_one_brings_them_back() {
    let db = Scratch::database("github-key-gone");
    let github = GitHub::start();
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    let mut reconciler = Reconciler::default();

    // What the vault can answer right after a start, before it knows this
    // module, or while only another category is permitted.
    let unknown = [
        json!({"result":{"error":{"class":"permanent","code":"not_found"}}}),
        json!({"result":{"credentials":[],"grants":0,"grant_tuples":[]}}),
        json!({"result":{"credentials":[],"grants":1,"grant_tuples":[
            {"operation":"read","selector":"web-search","selector_kind":"category"}]}}),
    ];
    for reply in &unknown {
        look(&module, &mut reconciler, reply);
        assert!(rows(db.path(), "github_key_setups").is_empty());
    }
    look(&module, &mut reconciler, &key("one", 1));
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    for reply in &unknown {
        for mut reconciler in [Reconciler::default(), std::mem::take(&mut reconciler)] {
            look(&module, &mut reconciler, reply);
            assert!(module.all("active"), "{reply}");
        }
    }

    look(&module, &mut reconciler, &list(Vec::new()));
    assert!(module.all("revoked"));
    assert_eq!(
        (module.watches("active"), module.watches("retired")),
        (0, 4)
    );
    let ids = |table: &str| rows(db.path(), table).len();
    let (grants, labels) = (ids("grants"), ids("connection_labels"));

    // Also what the person deletes while the key is away: storing a key again is
    // how they get everything back.
    remove(module.store(), PRS, "deleted");
    assert_eq!(ids("grants"), grants - 1);
    look(&module, &mut reconciler, &key("two", 1));
    assert!(module.all("active"));
    assert_eq!((ids("grants"), ids("connection_labels")), (grants, labels));
    // New watches for all of them.
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    // The deleted connection took its own ended watch with it.
    assert_eq!(module.watches("retired"), 3);
    scheduler.abort();
}

/// Most repositories have no release. GitHub answers that with an error, which
/// is no failure, and the first release after it is news.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repository_without_a_release_is_fine_and_its_first_one_is_reported_once() {
    let db = Scratch::database("github-key-first-release");
    let github = GitHub::start();
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    look(&module, &mut Reconciler::default(), &key("one", 1));
    let watch = || {
        let watches = module.store().list_subscriptions(OWNER, None, None);
        watches
            .unwrap()
            .into_iter()
            .find(|watch| watch.action == "get_latest_release")
    };
    let polled = async || {
        let asked = github.calls("get_latest_release");
        module.polled();
        let done = || {
            github.calls("get_latest_release") > asked
                && watch().is_some_and(|watch| watch.last_success_at_ms.is_some())
        };
        assert!(eventually(WAIT, done).await);
        assert!(scheduler_passes(&module.state.health, 2).await);
    };
    assert!(eventually(WAIT, || watch().is_some()).await);
    let releases = || {
        let events = module.store().list_events(OWNER, None, None).unwrap();
        events
            .iter()
            .filter(|event| event.item_kind.as_deref() == Some("release"))
            .count()
    };
    // More often than a watch may fail.
    for _ in 0..6 {
        polled().await;
        let watch = watch().unwrap();
        assert_eq!(watch.status, "active");
        assert_eq!(watch.consecutive_vendor_failures, 0);
    }
    assert_eq!(releases(), 0);

    github.seen().release = Some(json!({"id":9,"tag_name":"v1","name":"First",
        "created_at":LONG_AGO,"published_at":LONG_AGO,"author":{"login":"author"}}));
    for _ in 0..2 {
        polled().await;
        assert_eq!(releases(), 1);
    }
    let conn = rusqlite::Connection::open(db.path()).unwrap();
    let notices: i64 = conn
        .query_row(
            "SELECT count(*) FROM event_outbox WHERE event_name='github_release_published'
             AND repo='owner/repo' AND project='project'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(notices, 1);
    scheduler.abort();
}

/// Without its repository's number an event could be stored but never
/// announced, and later it wouldn't be new any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_stored_before_the_repositorys_number_is_known() {
    let db = Scratch::database("github-key-number");
    let github = GitHub::start();
    github.seen().nameless = true;
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    look(&module, &mut Reconciler::default(), &key("one", 1));
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    github.seen().issues.push(item(2, "2099-01-02T03:04:05Z"));
    let asked = || github.calls("/repos/owner/repo");
    assert!(eventually(WAIT, || asked() > 0).await);
    module.polled();
    assert!(scheduler_passes(&module.state.health, 3).await);
    let store = module.store();
    assert!(store.list_events(OWNER, None, None).unwrap().is_empty());
    assert_eq!(github.calls("list_issues"), 0);
    for watch in store.list_subscriptions(OWNER, None, None).unwrap() {
        assert_eq!(watch.status, "active", "{}", watch.action);
        assert_eq!(watch.consecutive_vendor_failures, 0, "{}", watch.action);
    }

    // A minute later GitHub answers, and the issue is announced once.
    github.seen().nameless = false;
    rusqlite::Connection::open(db.path())
        .unwrap()
        .execute(
            "UPDATE github_repo_id_cache SET last_attempt_at_ms=last_attempt_at_ms-60000",
            [],
        )
        .unwrap();
    module.polled();
    let announced = || rows(db.path(), "event_outbox").len();
    assert!(
        eventually(WAIT, || announced() == 2).await,
        "the issue and the pull request"
    );
    module.polled();
    assert!(scheduler_passes(&module.state.health, 3).await);
    assert_eq!(announced(), 2);
    scheduler.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_key_asks_for_a_new_one_and_a_replaced_key_is_used_at_once() {
    let db = Scratch::database("github-key-refused");
    let github = GitHub::start();
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    let mut reconciler = Reconciler::default();
    look(&module, &mut reconciler, &key("one", 1));
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    let purposes: Vec<_> = module
        .overview()
        .iter()
        .map(|row| {
            assert_eq!(row["credential"], CREDENTIAL_ID);
            assert_eq!(row["state"], "active");
            (
                row["name"].as_str().unwrap().to_owned(),
                row["purpose"].as_str().map(str::to_owned),
            )
        })
        .collect();
    let named = |name: &str, purpose: Option<&str>| (name.to_owned(), purpose.map(str::to_owned));
    assert_eq!(
        purposes,
        [
            named("GitHub", Some("Issues")),
            named("GitHub Actions", None),
            named("GitHub", Some("Issue comments")),
            named("GitHub", Some("Pull request comments")),
            named("GitHub", Some("Pull requests")),
            named("GitHub", Some("Releases")),
        ]
    );

    // The year is over: GitHub answers 401. The poll reports it to the vault,
    // which then lists the key as one that needs the person.
    github.seen().key = "second-key".into();
    module.polled();
    assert!(
        eventually(WAIT, || module
            .credentials
            .auth_failure_reports()
            .iter()
            .any(|(_, status, _)| *status == 401))
        .await
    );
    look(
        &module,
        &mut reconciler,
        &list(vec![row(CREDENTIAL_ID, "one", 1, "needs_reauth")]),
    );
    let overview = module.overview();
    assert_eq!(overview.len(), 6);
    for row in &overview {
        assert_eq!(row["state"], "auth_required", "{row}");
    }
    // The pass that reported the key may still be polling the other watches.
    assert!(scheduler_passes(&module.state.health, 1).await);
    // Polls in the meantime wait. They neither reach GitHub nor suspend.
    let refused = github.seen().refused;
    module.polled();
    assert!(scheduler_passes(&module.state.health, 3).await);
    assert_eq!(github.seen().refused, refused);
    assert_eq!(module.watches("active"), 4);
    assert_eq!(module.watches("suspended"), 0);

    // `ck auth login --replace`: the same record, one version higher.
    module
        .credentials
        .set_success(CREDENTIAL_ID.as_bytes(), b"second-key".to_vec(), None, 2);
    let issues = github.calls("list_issues");
    look(&module, &mut reconciler, &key("one", 2));
    assert!(module.all("active"));
    assert!(
        eventually(WAIT, || github.calls("list_issues") > issues).await,
        "polled again without waiting for the hourly retry"
    );
    scheduler.abort();
}

/// Discovery is often what meets a refused key first, because a key can be
/// wrong from the beginning.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_never_worked_is_reported_to_the_vault() {
    let db = Scratch::database("github-key-wrong");
    let github = GitHub::start();
    github.seen().key = "another-key".into();
    let module = start(db.path(), &github);
    look(&module, &mut Reconciler::default(), &key("one", 1));
    let reports = module.credentials.auth_failure_reports();
    assert!(!reports.is_empty());
    assert!(reports.iter().all(|(_, status, _)| *status == 401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_finishes_a_setup_that_stopped_before_discovery() {
    let db = Scratch::database("github-key-crash");
    let github = GitHub::start();
    {
        let module = start(db.path(), &github);
        // The transaction commits, and the module stops before it asks GitHub.
        module
            .store()
            .apply_github_key(&GithubKey {
                incarnation: "one".into(),
                record_version: 1,
            })
            .unwrap()
            .map_err(|refusal| refusal.message)
            .unwrap();
        assert!(module.all("active"));
    }
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    // GitHub can't be reached at first. That is only a wait.
    github.seen().down = true;
    let mut reconciler = Reconciler::default();
    look(&module, &mut reconciler, &key("one", 1));
    let now = now_ms();
    assert!(!reconciler.due(now));
    assert!(reconciler.due(now + 61_000));
    assert!(module.pinned() < 6);
    github.seen().down = false;
    reconciler.reconcile(&module.state, &key("one", 1), now + 61_000, false);
    assert_eq!(module.pinned(), 6);
    assert!(!reconciler.due(i64::MAX));
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    assert!(module.all("active"), "a failed discovery leaves no trace");
    assert_eq!(
        module
            .store()
            .list_audit(OWNER)
            .unwrap()
            .iter()
            .filter(|row| row.action.as_deref() == Some("auto_connected"))
            .count(),
        6,
        "made once"
    );
    scheduler.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_labelled_key_and_a_key_of_another_category_are_ignored() {
    let db = Scratch::database("github-key-labelled");
    let github = GitHub::start();
    let module = start(db.path(), &github);
    let mut other = row(CREDENTIAL_ID, "one", 1, "active");
    other["categories"] = json!(["llm"]);
    for ignored in [
        row("apikey:github:work", "one", 1, "active"),
        row("oauth:github", "one", 1, "active"),
        row(CREDENTIAL_ID, "one", 1, "needs_reauth"),
        other,
    ] {
        look(
            &module,
            &mut Reconciler::default(),
            &list(vec![ignored.clone()]),
        );
        assert_eq!(module.statuses(), vec![None; 6], "{ignored}");
        assert!(rows(db.path(), "github_key_setups").is_empty());
    }
    // Beside the plain key, the labelled one changes nothing either.
    let mut reply = key("one", 1);
    reply["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .insert(0, row("apikey:github:work", "other", 9, "active"));
    look(&module, &mut Reconciler::default(), &reply);
    assert!(module.all("active"));
}

/// Keys sync, so each computer sets up its own connections. Only the one with
/// the watching role reconciles and polls; the others start when they get it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_without_the_role_sets_up_and_stands_by() {
    let db = Scratch::database("github-key-standby");
    let github = GitHub::start();
    let holds = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let clock = Arc::clone(&holds);
    let role = crate::role_lease::RoleLease::test_leased(
        move || {
            Some(if clock.load(std::sync::atomic::Ordering::SeqCst) {
                0
            } else {
                1_000_000_000
            })
        },
        900_000_000,
    );
    let module = start_with_role(db.path(), &github, Arc::new(role));
    assert!(!module.state.runtime.watch_github.held());
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    look(&module, &mut Reconciler::default(), &key("one", 1));
    assert!(module.all("active"));
    assert_eq!(module.pinned(), 6);
    assert!(scheduler_passes(&module.state.health, 5).await);
    assert_eq!(module.watches("active"), 0);
    assert_eq!(github.calls("list_issues"), 0);

    holds.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(module.state.runtime.watch_github.held());
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    scheduler.abort();
}

/// GitHub lets the key read some repositories and not others. That is the
/// person's choice, not a fault of the service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_repository_is_named_without_a_degraded_service() {
    let db = Scratch::database("github-key-unreadable");
    let github = GitHub::start();
    github.seen().unreadable = true;
    let module = start(db.path(), &github);
    let (_stop, stop) = mpsc::channel(1);
    let scheduler = spawn_test_scheduler(Arc::clone(&module.state), stop);
    look(&module, &mut Reconciler::default(), &key("one", 1));
    assert!(eventually(WAIT, || module.watches("active") == 4).await);
    // The only repository there is fails for longer than a working scheduler
    // may go without a finished poll.
    let failed = || {
        let watches = module.store().list_subscriptions(OWNER, None, None);
        watches
            .unwrap()
            .iter()
            .all(|watch| watch.consecutive_vendor_failures > 0)
    };
    assert!(eventually(WAIT, failed).await);
    assert!(scheduler_passes(&module.state.health, 2).await);
    module.state.health.backdate_scheduler_success(86_400_000);
    assert_service_is_fine(&module);
    // Each watch is asked five times, ever longer apart, and then no more.
    assert!(
        eventually(WAIT, || {
            module.polled();
            module.watches("suspended") == 4
        })
        .await
    );
    let asked = github.calls("list_issues");
    assert_eq!(asked, 5);
    module.polled();
    assert!(scheduler_passes(&module.state.health, 3).await);
    assert_eq!(github.calls("list_issues"), asked);
    assert_service_is_fine(&module);
    // The key and the connections are not at fault.
    assert!(module.all("active"));
    assert!(module.credentials.auth_failure_reports().is_empty());

    // The person can add the repository to the same key at any time, so it is
    // looked at once an hour.
    let mut reconciler = Reconciler::default();
    let listed = || github.calls("list_issues") + github.calls("list_pull_requests");
    let runs = github.calls("/repos/owner/repo/actions/runs");
    for _ in 0..3 {
        an_hour_passes(db.path());
        let (named, lists) = (github.calls("/repos/owner/repo"), listed());
        // A computer without the role leaves that to the one that has it.
        let standby = compose(
            Arc::clone(module.store()),
            Arc::clone(&module.credentials),
            Arc::new(crate::role_lease::RoleLease::test_leased(
                || Some(1_000_000_000),
                900_000_000,
            )),
            None,
        );
        reconciler.follow_up(&standby.state, now_ms());
        assert_eq!(module.watches("suspended"), 4);

        reconciler.follow_up(&module.state, now_ms());
        assert_service_is_fine(&module);
        assert!(eventually(WAIT, || listed() > lists).await);
        assert_service_is_fine(&module);
        // The next time it is due, the breaker suspends it without a question.
        let suspended = || {
            module.polled();
            module.watches("suspended") == 4
        };
        assert!(eventually(WAIT, suspended).await);
        // A second look within the hour asks nothing.
        reconciler.follow_up(&module.state, now_ms());
        assert!(scheduler_passes(&module.state.health, 3).await);
        assert_eq!(github.calls("/repos/owner/repo"), named + 1);
        assert_eq!(listed(), lists + 1);
        assert_service_is_fine(&module);
    }
    assert_eq!(github.calls("/repos/owner/repo/actions/runs"), runs);
    let gaps = || {
        let events = module.store().list_events(OWNER, None, None).unwrap();
        events.iter().filter(|event| event.kind == "gap").count()
    };
    assert_eq!(
        gaps(),
        5,
        "one per watch, and the latest of the one retried"
    );

    // The person adds it. All watches go on from where they had begun, so what
    // happened since then is reported and what is older isn't.
    github.seen().issues.push(item(2, "2099-01-02T03:04:05Z"));
    github.seen().unreadable = false;
    an_hour_passes(db.path());
    reconciler.follow_up(&module.state, now_ms());
    assert!(
        eventually(WAIT, || module.watches("active") == 4
            && module
                .store()
                .list_subscriptions(OWNER, None, None)
                .unwrap()
                .iter()
                .all(|watch| watch.last_success_at_ms.is_some()))
        .await
    );
    let events = module.store().list_events(OWNER, None, None).unwrap();
    let reported: Vec<_> = events
        .iter()
        .filter(|event| event.kind != "gap")
        .map(|event| event.vendor_event_id.as_deref())
        .collect();
    assert_eq!(
        reported,
        [Some("2"), Some("2")],
        "one issue, one pull request"
    );
    assert!(module.store().unreadable_repositories().unwrap().is_empty());
    scheduler.abort();
}

/// Move what is known about refused repositories an hour into the past.
fn an_hour_passes(path: &std::path::Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    conn.execute(
        "UPDATE github_repo_id_cache SET refused_at_ms=refused_at_ms-3600001,
            last_attempt_at_ms=last_attempt_at_ms-3600001",
        [],
    )
    .unwrap();
}

fn assert_service_is_fine(module: &Module) {
    crate::background::refresh_store_health(&module.state, &[OWNER.to_owned()]);
    let answer = crate::background::health_report(&module.state);
    let report = answer.report();
    assert_eq!(
        (report.status, report.detail.as_deref()),
        (
            subc_protocol::session::HealthStatus::Ok,
            Some("the GitHub key can't read owner/repo, so nothing there is watched")
        )
    );
    assert_eq!(
        report.metrics.as_ref().unwrap()["unreadableRepositories"],
        json!(["owner/repo"])
    );
}
