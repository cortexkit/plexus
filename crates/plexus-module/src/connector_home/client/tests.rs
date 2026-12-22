use super::*;
use crate::test_fixtures::entorhinal_wire::{accept_route, recv, send, EPOCH, LIMIT};
use crate::{
    connector_home::{RolePeer, GITHUB_WATCH_ROLE},
    github_read_frame_tests::github_watch_tests::{ensure, Fixture},
};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use plexus_core::credentials::{
    CkcredRouteError, ResolvedCredential, StubCredentialSource, TransientCredentialError,
};
use plexus_core::rest_api::RestConfig;
use plexus_core::storage::github_store::GithubHandle;
use plexus_core::test_scratch::Scratch;
use plexus_core::{
    CredentialSource, McpRemoteTransport, RestTransport, TransmissionState, Transport,
    TransportRequest,
};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use subc_protocol::{Frame, FrameType};
use subc_transport::{
    connection_file, generate_daemon_id, generate_key, read_frame, ConnectionInfo, Endpoint,
    SCHEMA_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const CHANNEL: u16 = 33;
const WAITING: &str = "Waiting for Agents and Projects to allow GitHub watching.";

fn health(state: &crate::ModuleState) -> Value {
    serde_json::to_value(crate::background::connector_home_health(state)).unwrap()
}

async fn wait_until(message: &str, mut condition: impl FnMut() -> bool) {
    timeout(LIMIT, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(message);
}

async fn refuse_watch(rig: &mut Rig) {
    rig.terminal(
        FrameType::Error,
        serde_json::to_vec(&json!({
            "code":"caller_forbidden","message":"this caller may not open the lease"
        }))
        .unwrap(),
    )
    .await;
    rig.expect_route_close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_refusal_is_healthy_and_retry_starts_polling_and_both_relays() {
    let mut watching = outside_watch_fixture().await;
    let mut rig = Rig::for_role(100_000, GITHUB_WATCH_ROLE, Some(watching.store.clone())).await;
    let runtime = &mut Arc::get_mut(&mut watching.runtime).unwrap().runtime;
    runtime.connector_home = Arc::new(ConnectorHome::unavailable());
    runtime.watch_github = rig.home.clone();
    runtime.fleet_watch_ready = Some(tokio::sync::watch::channel(true).0);
    let state = watching.runtime.clone();
    let github = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let apps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (schedule_stop, schedule_rx) = mpsc::channel(1);
    let scheduler = crate::test_support::spawn_test_scheduler(state.clone(), schedule_rx);
    let (relay_stop, relay_rx) = mpsc::channel(1);
    let relays = crate::relay::spawn_with_urls(
        state.clone(),
        relay_rx,
        format!("ws://{}", github.local_addr().unwrap()),
        format!("ws://{}", apps.local_addr().unwrap()),
    );

    refuse_watch(&mut rig).await;
    wait_until("health records the refusal", || {
        health(&state)["metrics"]["watchGithub"]["code"] == "caller_forbidden"
    })
    .await;
    wait_until("scheduler and relays start in standby", || {
        let relays = state.health.relay.status();
        let sources = relays["sources"].as_array().unwrap();
        sources.len() == 2
            && sources.iter().all(|source| source["state"] == "not_home")
            && health(&state)["metrics"]["schedulerPassAgeMs"].is_number()
    })
    .await;
    let report = health(&state);
    assert_eq!(report["status"], "ok", "{report}");
    assert!(report["detail"].is_null());
    assert_eq!(report["summary"], WAITING);
    assert_eq!(report["metrics"]["watchGithub"]["candidate"], true);
    assert_eq!(report["metrics"]["watchGithub"]["state"], "not_held");
    assert!(rig.home.begin_act().is_err());
    assert!(!watching
        .mock
        .requests()
        .iter()
        .any(|request| request.action == "list_issues"));

    // The lease client opens the second watch on its normal retry path; only
    // the Entorhinal double changes its answer.
    (rig.socket, rig.stream_corr) =
        accept_role_watch(&rig.listener, &rig.connection, GITHUB_WATCH_ROLE).await;
    assert_eq!(health(&state)["summary"], WAITING);
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    let report = health(&state);
    assert_eq!(report["status"], "ok", "{report}");
    assert!(report["summary"].is_null());
    assert_eq!(report["metrics"]["watchGithub"]["state"], "held");
    assert!(report["metrics"]["watchGithub"]["code"].is_null());
    wait_until("scheduler polls after the lease grant", || {
        watching
            .mock
            .requests()
            .iter()
            .any(|request| request.action == "list_issues")
    })
    .await;
    let (_github_live, _apps_live) = timeout(LIMIT, async {
        async fn accept_websocket(
            listener: TcpListener,
        ) -> tokio_tungstenite::WebSocketStream<TcpStream> {
            let (socket, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(socket).await.unwrap()
        }
        tokio::join!(accept_websocket(github), accept_websocket(apps))
    })
    .await
    .expect("both relay sources should dial automatically after the grant");

    drop(schedule_stop);
    drop(relay_stop);
    timeout(LIMIT, scheduler).await.unwrap().unwrap();
    timeout(LIMIT, relays).await.unwrap().unwrap();
    rig.finish().await;
}

async fn outside_watch_fixture() -> Fixture {
    let watching = Fixture::new();
    let expires = plexus_core::now_ms() + 86_400_000;
    let response = watching
        .watch(
            ensure("outside/repo", 7, expires),
            "flow-lease",
            Some("agent-lease"),
        )
        .await;
    assert_eq!(response["result"]["watch"], "outside", "{response}");
    // Catch up the local mirror before starting either background worker.
    for (offset, edit) in watching
        .store
        .pending_fleet_watch_edits(10)
        .unwrap()
        .iter()
        .enumerate()
    {
        watching
            .store
            .finish_fleet_watch_edit(edit, Some((1 + offset as u64, &edit.body)))
            .unwrap();
    }
    watching.mock.set_response_for_method(
        "list_issues",
        "",
        plexus_core::MockResponse::Success(json!({"issues":[]})),
    );
    watching
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_without_a_reply_is_degraded_even_after_a_refusal() {
    let mut rig = Rig::for_role(100_000, GITHUB_WATCH_ROLE, None).await;
    let mut runtime = crate::runtime_for_test(rig.store.clone());
    runtime.watch_github = rig.home.clone();
    let state = crate::ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    };
    refuse_watch(&mut rig).await;
    wait_until("target refusal is visible", || {
        health(&state)["summary"] == WAITING
    })
    .await;
    (rig.socket, rig.stream_corr) =
        accept_role_watch(&rig.listener, &rig.connection, GITHUB_WATCH_ROLE).await;
    rig.socket.shutdown().await.unwrap();
    wait_until("lost route degrades health", || {
        health(&state)["status"] == "degraded"
    })
    .await;
    let report = health(&state);
    assert_eq!(report["detail"], "connector_home_not_held");
    assert!(report["metrics"]["watchGithub"]["code"].is_null());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_keeps_polls_admitted_through_two_failed_vault_reads() {
    let mut watching = outside_watch_fixture().await;
    let (credentials, mut reads) = WatchCredentials::new();
    let mut rig = Pending::for_github_watch(credentials.clone(), Some(watching.store.clone()))
        .await
        .open()
        .await;
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    rig.hold().await;
    let decisions = rig.home.decisions();
    let runtime = &mut Arc::get_mut(&mut watching.runtime).unwrap().runtime;
    runtime.watch_github = rig.home.clone();
    let engine = runtime.engine.clone();

    credentials.lock_vault();
    rig.ready.send_replace(true);
    // Two retries without a trigger prove the first two failures were handled.
    for _ in 0..3 {
        credential_read(&mut reads, OPERATOR_GITHUB).await;
        assert!(
            !decisions.has_changed().unwrap(),
            "a failed vault read moved the role"
        );
    }
    let report = health(&watching.runtime);
    let watch = &report["metrics"]["watchGithub"];
    assert_eq!(report["status"], "ok", "{report}");
    assert!(report["summary"].is_null());
    assert_eq!(watch["candidate"], true);
    assert!(watch["candidateReason"].is_null());
    assert_eq!(watch["lease"]["holding"], true);
    assert_eq!(watch["state"], "held");

    let role = rig.home.clone();
    let scheduler = plexus_core::Scheduler::new(engine, 86_400_000)
        .with_connector_home_check(|| false)
        .with_github_watch_check(move || role.held())
        .with_fleet_watches();
    let polls = blocking_section(|| scheduler.run_pass(&["direct".into()], plexus_core::now_ms()));
    assert_eq!(polls.len(), 1, "{polls:?}");
    assert!(watching
        .mock
        .requests()
        .iter()
        .any(|request| request.action == "list_issues"));
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_gives_up_on_definite_credential_loss_even_when_another_key_is_unread() {
    let (credentials, mut reads) = WatchCredentials::new();
    let mut rig = Pending::for_github_watch(credentials.clone(), None)
        .await
        .open()
        .await;
    credential_read(&mut reads, "relay:github").await;
    rig.hold().await;

    credentials.lock_vault();
    credentials
        .source
        .set_error(b"relay:github", CredentialError::AuthRequired);
    rig.ready.send_replace(true);
    // The operator key gave no answer, but the relay key needs a new sign-in.
    credential_read(&mut reads, "relay:github").await;
    rig.decision(false).await;
    assert!(rig.home.begin_act().is_err());
    assert_eq!(
        rig.home.health_status()["candidateReason"],
        "github_keys_unavailable"
    );
    timeout(LIMIT, async {
        while let Ok(Some(_)) = read_frame(&mut rig.socket).await {}
    })
    .await
    .expect("the lease route closes");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_retries_an_initial_failed_read_without_opening_a_route() {
    let (credentials, mut reads) = WatchCredentials::new();
    credentials.lock_vault();
    let pending = Pending::for_github_watch(credentials.clone(), None).await;
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    tokio::select! {
        biased;
        _ = pending.listener.accept() => panic!("a failed read opened the lease route"),
        _ = credential_read(&mut reads, OPERATOR_GITHUB) => {},
    }
    let watch = pending.home.health_status();
    assert_eq!(watch["candidate"], false);
    assert_eq!(watch["candidateReason"], "github_keys_unreadable");
    assert_eq!(watch["lease"]["holding"], false);

    credentials.unlock_vault();
    // With no readiness or store change, only the quick retry can open the route.
    let rig = pending.open().await;
    assert_eq!(rig.home.health_status()["candidate"], true);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_keeps_its_lease_through_a_failed_store_read() {
    let (credentials, mut reads) = WatchCredentials::new();
    let mut rig = Pending::for_github_watch(credentials, None)
        .await
        .open()
        .await;
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    rig.hold().await;
    let decisions = rig.home.decisions();

    rusqlite::Connection::open(rig._scratch.join("store.db"))
        .unwrap()
        .execute_batch("DROP TABLE fleet_watch_seen")
        .unwrap();
    assert!(rig
        .store
        .github_watch_authority(plexus_core::now_ms())
        .is_err());
    rig.ready.send_replace(true);
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    // The next check proves the failed store read has been processed.
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    assert!(
        !decisions.has_changed().unwrap(),
        "a failed store read moved the role"
    );
    assert!(rig.home.begin_act().is_ok());
    assert_eq!(rig.home.health_status()["candidate"], true);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_role_watch_requires_mirror_keys_connections_and_grants() {
    let rig = Rig::new(1_000).await;
    let path = rig._scratch.join("connection.json");
    let creds = Arc::new(StubCredentialSource::with_default_success(
        b"fixture".to_vec(),
    ));
    creds.set_error(
        b"relay:github-apps",
        CredentialError::Permanent(PermanentCredentialError::NotFound),
    );
    let store = rig.store.clone();
    let (stop, rx) = mpsc::channel(1);
    let (ready, watch_ready) = tokio::sync::watch::channel(false);
    let role = Arc::new(ConnectorHome::github_watch(&path));
    let task = tokio::spawn({
        let creds = creds.clone();
        let path = path.clone();
        let store = store.clone();
        let role = role.clone();
        async move { run_github_watch(role, store, &path, rx, creds, watch_ready).await }
    });
    let refuses = |reason: &'static str| {
        let role = &role;
        let listener = &rig.listener;
        async move {
            timeout(LIMIT, async {
                loop {
                    if role.health_status()["candidateReason"] == reason {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(role.health_status()["candidate"], false);
            assert!(timeout(Duration::from_millis(75), listener.accept())
                .await
                .is_err());
        }
    };
    refuses("watch_state_unavailable").await;
    ready.send_replace(true);
    refuses("github_keys_unavailable").await;

    creds.set_success(b"relay:github-apps", b"fixture".to_vec(), None, 1);
    ready.send_replace(true);
    refuses("github_connection_unavailable").await;
    for (connection, _) in GITHUB_POLL_CONNECTIONS {
        rig.store
            .insert_connection("direct", connection, "github", "active", &json!({}))
            .unwrap();
    }
    ready.send_replace(true);
    refuses("github_poll_grant_missing").await;
    grant_github_polls(&rig.store);
    ready.send_replace(true);
    let mut socket = accept_route(&rig.listener, &rig.connection, CHANNEL).await;
    let watch = recv(&mut socket).await;
    assert_eq!(
        watch.body,
        br#"{"method":"role.lease","params":{"role":"watch.github"}}"#
    );
    assert_eq!(role.health_status()["candidate"], true);
    drop(stop);
    drop(socket);
    task.await.unwrap();
    drop(rig.stop);
    drop(rig.socket);
    rig.task.await.unwrap();
}

const GITHUB_POLL_CONNECTIONS: [(&str, &[&str]); 4] = [
    ("conn-github", &["list_issues"]),
    ("conn-github-prs", &["list_pull_requests"]),
    ("conn-github-releases", &["get_latest_release"]),
    (
        "conn-github-actions",
        &["list_workflow_runs", "get_repository"],
    ),
];

fn grant_github_polls(store: &PlexusStore) {
    for (connection, actions) in GITHUB_POLL_CONNECTIONS {
        store
            .insert_grant(&plexus_core::GrantInput {
                grant_id: format!("poll-{connection}"),
                principal: "direct".into(),
                connection_id: connection.into(),
                grantee_principal: "direct".into(),
                authority_kind: "poll".into(),
                risk_ceiling: "read".into(),
                action_selectors: actions.iter().map(|action| (*action).into()).collect(),
                expires_at: None,
            })
            .unwrap();
    }
}

fn samples(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/role-lease-v1")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[derive(Default)]
struct OldReader(AtomicUsize);
impl RolePeer for OldReader {
    fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        assert_eq!(method, "role.read");
        assert_eq!(params, json!({"role": ROLE}));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(
            json!({"role":ROLE,"epoch":1,"known":true,"held_here":true,"stale":false,
            "holder":"local","holder_name":"Here","source":"engram"}),
        )
    }
}

/// The vault's credential listing, as the eligibility check reads it.
struct Vault {
    /// `None` stands for a vault that can't be reached.
    listing: std::sync::Mutex<Option<Value>>,
    calls: AtomicUsize,
}

impl Vault {
    fn new(rows: Value) -> Arc<Self> {
        Arc::new(Self {
            listing: std::sync::Mutex::new(Some(rows)),
            calls: AtomicUsize::new(0),
        })
    }

    fn set(&self, rows: Option<Value>) {
        *self.listing.lock().unwrap() = rows;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        self.calls.fetch_add(1, Ordering::SeqCst);
        let rows = self.listing.lock().unwrap().clone();
        rows.map(|rows| json!({"result":{"credentials":rows}}))
            .ok_or(CkcredRouteError::Transport)
    }
}

struct WatchCredentials {
    source: StubCredentialSource,
    reads: mpsc::UnboundedSender<String>,
}

impl WatchCredentials {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<String>) {
        let (reads, events) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                source: StubCredentialSource::with_default_success(b"fixture".to_vec()),
                reads,
            }),
            events,
        )
    }

    fn lock_vault(&self) {
        self.source.set_error(
            OPERATOR_GITHUB.as_bytes(),
            CredentialError::Transient(TransientCredentialError::VaultLocked),
        );
    }

    fn unlock_vault(&self) {
        self.source
            .set_success(OPERATOR_GITHUB.as_bytes(), b"fixture".to_vec(), None, 1);
    }
}

impl CredentialSource for WatchCredentials {
    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        let result = self.source.get_by_id(id);
        let _ = self.reads.send(id.into());
        result
    }
}

async fn credential_read(reads: &mut mpsc::UnboundedReceiver<String>, expected: &str) {
    timeout(LIMIT, async {
        while reads.recv().await.expect("credential source is live") != expected {}
    })
    .await
    .unwrap_or_else(|_| panic!("expected a read of {expected} before the 30-second check"));
}

/// A source that holds no credential and answers so.
pub(crate) fn no_credentials() -> Arc<StubCredentialSource> {
    let source = StubCredentialSource::default();
    source.set_default_response(plexus_core::credentials::StubCredentialResponse::Error(
        CredentialError::Permanent(PermanentCredentialError::NotFound),
    ));
    Arc::new(source)
}

enum LeaseClient {
    Home {
        credentials: Arc<StubCredentialSource>,
        vault: Option<Arc<dyn CkcredRoutePeer>>,
    },
    GithubWatch(Arc<WatchCredentials>),
}

/// A running lease client whose route the test hasn't accepted yet.
pub(crate) struct Pending {
    scratch: Scratch,
    now: Arc<AtomicU64>,
    pub(crate) home: Arc<ConnectorHome>,
    store: Arc<PlexusStore>,
    reader: Arc<OldReader>,
    listener: TcpListener,
    connection: ConnectionInfo,
    ready: tokio::sync::watch::Sender<bool>,
    stop: mpsc::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) struct Rig {
    _scratch: Scratch,
    now: Arc<AtomicU64>,
    pub(crate) home: Arc<ConnectorHome>,
    store: Arc<PlexusStore>,
    reader: Arc<OldReader>,
    listener: TcpListener,
    connection: ConnectionInfo,
    socket: TcpStream,
    stream_corr: u64,
    /// A trigger that makes the client check its eligibility again.
    ready: tokio::sync::watch::Sender<bool>,
    stop: mpsc::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

async fn accept_watch(listener: &TcpListener, connection: &ConnectionInfo) -> (TcpStream, u64) {
    accept_role_watch(listener, connection, ROLE).await
}

async fn accept_role_watch(
    listener: &TcpListener,
    connection: &ConnectionInfo,
    role: &str,
) -> (TcpStream, u64) {
    let mut socket = accept_route(listener, connection, CHANNEL).await;
    let watch = recv(&mut socket).await;
    assert_eq!(watch.header.ty, FrameType::Request);
    assert_eq!((watch.header.channel, watch.header.epoch), (CHANNEL, EPOCH));
    assert_eq!(
        watch.body,
        request_bytes("role.lease", json!({"role":role}))
    );
    (socket, watch.header.corr)
}

impl Pending {
    pub(crate) async fn new(
        now: u64,
        role: &'static str,
        store: Option<Arc<PlexusStore>>,
        credentials: Arc<StubCredentialSource>,
        vault: Option<Arc<dyn CkcredRoutePeer>>,
    ) -> Self {
        Self::spawn(now, role, store, LeaseClient::Home { credentials, vault }).await
    }

    async fn for_github_watch(
        credentials: Arc<WatchCredentials>,
        store: Option<Arc<PlexusStore>>,
    ) -> Self {
        Self::spawn(
            100_000,
            GITHUB_WATCH_ROLE,
            store,
            LeaseClient::GithubWatch(credentials),
        )
        .await
    }

    async fn spawn(
        now: u64,
        role: &'static str,
        store: Option<Arc<PlexusStore>>,
        client: LeaseClient,
    ) -> Self {
        let scratch = Scratch::directory("connector-home-lease");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connection = ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: generate_key().unwrap(),
            daemon_id: generate_daemon_id().unwrap(),
            pid: std::process::id(),
            daemon_ver: "0.41.0".into(),
        };
        let path = scratch.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let watching = matches!(client, LeaseClient::GithubWatch(_));
        let store = store.unwrap_or_else(|| {
            let store = PlexusStore::open(&StorageDescriptor {
                module_id: "plexus".into(),
                storage_namespace: "lease-test".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: scratch.join("store.db").to_string_lossy().into(),
                },
            })
            .unwrap();
            if watching {
                for (id, _) in GITHUB_POLL_CONNECTIONS {
                    store
                        .insert_connection("direct", id, "github", "active", &json!({}))
                        .unwrap();
                }
                grant_github_polls(&store);
            }
            Arc::new(store)
        });
        let now = Arc::new(AtomicU64::new(now));
        let clock = now.clone();
        let reader = Arc::new(OldReader::default());
        let home = Arc::new(ConnectorHome {
            role,
            ..ConnectorHome::with_gate(reader.clone(), false, move || {
                Some(clock.load(Ordering::SeqCst))
            })
        });
        let (stop, rx) = mpsc::channel(1);
        let task_home = home.clone();
        let task_store = store.clone();
        let (ready, ready_changes) = tokio::sync::watch::channel(watching);
        let task = tokio::spawn(async move {
            match client {
                LeaseClient::Home { credentials, vault } => {
                    run_connector_home(
                        task_home,
                        task_store,
                        &path,
                        rx,
                        credentials,
                        vault,
                        Some(ready_changes),
                    )
                    .await;
                }
                LeaseClient::GithubWatch(credentials) => {
                    run_github_watch(task_home, task_store, &path, rx, credentials, ready_changes)
                        .await;
                }
            }
        });
        Self {
            scratch,
            now,
            home,
            store,
            reader,
            listener,
            connection,
            ready,
            stop,
            task,
        }
    }

    pub(crate) async fn open(self) -> Rig {
        let (socket, stream_corr) =
            accept_role_watch(&self.listener, &self.connection, self.home.role).await;
        Rig {
            _scratch: self.scratch,
            now: self.now,
            home: self.home,
            store: self.store,
            reader: self.reader,
            listener: self.listener,
            connection: self.connection,
            socket,
            stream_corr,
            ready: self.ready,
            stop: self.stop,
            task: self.task,
        }
    }

    /// Require this reason and no attempt to open the lease route.
    async fn refuses(&self, reason: &str) {
        wait_until(reason, || {
            self.home.health_status()["candidateReason"] == reason
        })
        .await;
        assert_eq!(self.home.health_status()["candidate"], false);
        assert!(timeout(Duration::from_millis(75), self.listener.accept())
            .await
            .is_err());
    }
}

impl Rig {
    async fn new(now: u64) -> Self {
        Self::for_role(now, ROLE, None).await
    }

    async fn for_role(now: u64, role: &'static str, store: Option<Arc<PlexusStore>>) -> Self {
        // This source resolves every credential, so the computer stays eligible.
        let credentials = Arc::new(StubCredentialSource::with_default_success(
            b"fixture".to_vec(),
        ));
        Pending::new(now, role, store, credentials, None)
            .await
            .open()
            .await
    }

    /// Give this computer the role.
    pub(crate) async fn hold(&mut self) {
        self.notice(body(&samples("holding")[0], 0)).await;
        self.decision(true).await;
    }

    async fn notice(&mut self, body: &Value) {
        let ack = self.send_notice_awaiting_ack(body).await;
        let response = samples("ack")[0]["frames"][0]["body"].clone();
        self.reply(&ack, FrameType::Response, &response).await;
    }

    async fn send_notice_awaiting_ack(&mut self, body: &Value) -> Frame {
        send(
            &mut self.socket,
            FrameType::StreamData,
            CHANNEL,
            EPOCH,
            self.stream_corr,
            serde_json::to_vec(body).unwrap(),
        )
        .await;
        let seq = body["seq"].as_u64().unwrap();
        self.unary(&request_bytes(
            "role.lease.ack",
            json!({"role":self.home.role,"seq":seq}),
        ))
        .await
    }

    async fn unary(&mut self, body: &[u8]) -> Frame {
        let request = recv(&mut self.socket).await;
        assert_eq!(request.header.ty, FrameType::Request);
        assert_eq!(
            (request.header.channel, request.header.epoch),
            (CHANNEL, EPOCH)
        );
        assert_ne!(request.header.corr, self.stream_corr);
        assert_eq!(request.body, body);
        request
    }

    async fn reply(&mut self, request: &Frame, kind: FrameType, body: &Value) {
        send(
            &mut self.socket,
            kind,
            CHANNEL,
            EPOCH,
            request.header.corr,
            serde_json::to_vec(body).unwrap(),
        )
        .await;
    }

    async fn terminal(&mut self, kind: FrameType, body: Vec<u8>) {
        send(
            &mut self.socket,
            kind,
            CHANNEL,
            EPOCH,
            self.stream_corr,
            body,
        )
        .await;
    }

    async fn expect_route_close(&mut self) {
        let goodbye = timeout(LIMIT, async {
            loop {
                let frame = read_frame(&mut self.socket)
                    .await
                    .unwrap()
                    .expect("transport closed before route Goodbye");
                if frame.header.ty != FrameType::Cancel {
                    break frame;
                }
                assert_eq!(frame.header.corr, self.stream_corr);
            }
        })
        .await
        .expect("late ack refusal must close the route without waiting for StreamEnd");
        assert_eq!(goodbye.header.ty, FrameType::Goodbye);
        assert_eq!(
            (goodbye.header.channel, goodbye.header.epoch),
            (CHANNEL, EPOCH)
        );
    }

    async fn refuse_ack_on_other_route(&self, record: &Value) {
        assert_eq!(record["principal"]["differentRoute"], true);
        assert_eq!(record["op"], "role.lease.ack");
        assert_eq!(record["frames"][0]["type"], "Error");

        // Open a different route with the same caller identity as the watch.
        let channel = CHANNEL + 1;
        let ack_body = request_bytes(
            "role.lease.ack",
            json!({"role": ROLE, "seq": record["request"]["seq"]}),
        );
        let target = RouteTarget::ManagementSurface {
            module_id: "entorhinal".into(),
        };
        let path = self._scratch.join("connection.json");
        tokio::join!(
            async {
                let consumer = SubcConsumer::connect(&path, Default::default())
                    .await
                    .unwrap();
                let route = consumer
                    .open_route(
                        target,
                        BindIdentity::new("plexus", "module"),
                        Default::default(),
                    )
                    .await
                    .unwrap();
                let result = consumer
                    .request(&route, ack_body.clone(), Default::default())
                    .await;
                let Err(CallError::Module(error)) = result else {
                    panic!("expected a module refusal for the wrong-route ack");
                };
                assert_eq!(error.code, "caller_forbidden");
            },
            async {
                let mut other = accept_route(&self.listener, &self.connection, channel).await;
                let ack = recv(&mut other).await;
                assert_eq!(ack.header.ty, FrameType::Request);
                assert_eq!((ack.header.channel, ack.header.epoch), (channel, EPOCH));
                assert_eq!(ack.body, ack_body);
                send(
                    &mut other,
                    FrameType::Error,
                    channel,
                    EPOCH,
                    ack.header.corr,
                    serde_json::to_vec(body(record, 0)).unwrap(),
                )
                .await;
                // Keep the socket open until the other consumer reads the refusal.
                other
            }
        );
    }

    async fn decision(&self, held: bool) {
        let mut updates = self.home.decisions();
        timeout(LIMIT, updates.wait_for(|value| *value == held))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(self.home.held(), held);
    }

    pub(crate) async fn finish(self) {
        drop(self.stop);
        timeout(LIMIT, self.task).await.unwrap().unwrap();
        assert!(!self.home.held() || self.home.gate.legacy());
    }
}

fn body(record: &Value, index: usize) -> &Value {
    &record["frames"][index]["body"]
}

#[tokio::test(flavor = "multi_thread")]
async fn serving_requires_a_live_notice_and_remaining_transport_budget() {
    let mut rig = Rig::new(100_000).await;
    let unchanged = br#"{"error":{"code":"connector_home_not_held","connectorHome":{"state":"unknown"},"message":"connector home not held: {\"state\":\"unknown\"}","transmission":"not_sent"}}"#;
    assert_eq!(
        serde_json::to_vec(&rig.home.refusal().unwrap()).unwrap(),
        unchanged
    );
    rig.home.refresh().unwrap();
    assert!(!rig.home.held(), "role.read only feeds diagnostics");
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    assert_eq!(
        rig.home.health_status()["lease"],
        json!({
            "holding":true, "gen":7, "deadline_in_ms":45_000, "handback":false, "yield_pending":false,
        })
    );
    rig.now.store(140_000, Ordering::SeqCst);
    assert_eq!(
        rig.home.begin_act().unwrap().unwrap().1,
        Duration::from_secs(5)
    );
    rig.now.store(140_001, Ordering::SeqCst);
    assert!(rig.home.held());
    assert!(rig.home.begin_act().is_err());

    rig.now.store(144_999, Ordering::SeqCst);
    assert!(rig.home.held());
    let mut changes = rig.home.decisions();
    rig.now.store(145_000, Ordering::SeqCst);
    assert!(rig.home.begin_act().is_err());
    timeout(LIMIT, changes.wait_for(|holds| !*holds))
        .await
        .unwrap()
        .unwrap();
    assert!(
        rig.home.refusal().is_some(),
        "a live connection cannot extend the deadline"
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hub_first_take_admits_effects_only_after_acking_the_hold() {
    let records = samples("hub-first-take");
    let [pending, pending_ack, next_gen, next_gen_ack, holding] = records.as_slice() else {
        panic!("expected two pending notices and ACKs, then the first hold");
    };
    let ack = samples("ack");
    let mut rig = Rig::new(100_000).await;
    let decisions = rig.home.decisions();
    assert!(rig.home.begin_act().is_err());
    // The live sample watches a dreamer role. Notice bodies carry no role
    // name, so replay them unchanged on the rig's connector_home watch.
    for (notice, ack_record, held, gen) in [
        (pending, pending_ack, false, 0),
        (next_gen, next_gen_ack, false, 1),
        // The capture ends at the first hold, before its ACK reply.
        (holding, &ack[0], true, 1),
    ] {
        assert_eq!(notice["op"], "role.lease");
        assert_eq!(notice["frames"][0]["type"], "StreamData");
        let notice = body(notice, 0);
        assert_eq!(notice["holding"], held);
        assert_eq!(notice["gen"], gen);
        rig.now
            .store(notice["issued_at_ms"].as_u64().unwrap(), Ordering::SeqCst);
        let request = rig.send_notice_awaiting_ack(notice).await;
        assert!(rig.home.begin_act().is_err(), "before ACK for {notice}");
        assert!(!decisions.has_changed().unwrap(), "before ACK for {notice}");
        assert_eq!(ack_record["op"], "role.lease.ack");
        assert_eq!(ack_record["frames"][0]["type"], "Response");
        rig.reply(&request, FrameType::Response, body(ack_record, 0))
            .await;
        if !held {
            assert!(rig.home.begin_act().is_err(), "pending notice {notice}");
        }
    }
    rig.decision(true).await;
    let (permit, _) = rig.home.begin_act().unwrap().expect("live lease permit");
    drop(permit);
    // A missing or zero journal entry would accept 0; a higher one would
    // reject 1. Neither probe changes the stored generation on success.
    assert!(!rig.store.observe_connector_home_generation(0).unwrap());
    assert!(rig.store.observe_connector_home_generation(1).unwrap());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hub_hold_loss_is_acked_and_stale_generation_is_refused() {
    let mut rig = Rig::new(140_000).await;
    let hub = samples("hub-first-take");
    // Replay a hub hold and then loss of that generation. Use the generation
    // just below the local-after-hub sample so it can later restore admission.
    let mut holding = body(&hub[4], 0).clone();
    holding["gen"] = json!(12);
    holding["seq"] = json!(5);
    rig.notice(&holding).await;
    rig.decision(true).await;
    let mut lost = body(&hub[2], 0).clone();
    lost["gen"] = json!(12);
    lost["seq"] = json!(6);
    rig.notice(&lost).await;
    rig.decision(false).await;
    let mut old = body(&samples("holding")[0], 0).clone();
    old["seq"] = json!(7);
    rig.notice(&old).await;
    // A fresh valid generation with a higher sequence is processed after the
    // replay. The replay itself is not eligible even though it has time left.
    let mut changes = rig.home.decisions();
    assert!(
        timeout(Duration::from_millis(100), changes.wait_for(|held| *held))
            .await
            .is_err()
    );
    assert!(!rig.home.held());
    assert!(!rig.store.observe_connector_home_generation(7).unwrap());
    let newer = samples("local-after-hub");
    rig.notice(body(&newer[0], 0)).await;
    rig.decision(true).await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn handback_waits_for_an_in_flight_leg_then_yields_on_the_watch_route() {
    for (file, transferred) in [("yield-transferred", true), ("yield-withdrawn", false)] {
        let mut rig = Rig::new(100_000).await;
        let shared = samples("sharing-disabled");
        rig.notice(body(&shared[0], 0)).await;
        rig.decision(true).await;
        let leg = rig.home.begin_act().unwrap();

        // Entorhinal recorded its handback sample on another module's role
        // (a `dreamer.*` role), at a different generation. Notices carry no
        // role name, so the same body applies to `connector_home` once its
        // generation matches the lease this test holds.
        let mut handback = body(&samples("handback")[0], 0).clone();
        handback["gen"] = json!(1);
        rig.notice(&handback).await;
        rig.decision(false).await;
        assert!(rig.home.begin_act().is_err());
        let mut peek = [0];
        assert!(
            timeout(Duration::from_millis(50), rig.socket.peek(&mut peek))
                .await
                .is_err(),
            "yield must wait for the admitted leg"
        );
        drop(leg);
        let request = rig
            .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"connector_home"}}"#)
            .await;
        assert_eq!(rig.home.health_status()["lease"]["yield_pending"], true);
        let mut renewal = body(&shared[0], 1).clone();
        renewal["seq"] = json!(4);
        rig.now.store(120_000, Ordering::SeqCst);
        rig.notice(&renewal).await;
        assert!(
            rig.home.begin_act().is_err(),
            "renewal cannot bypass an unsettled yield"
        );
        rig.reply(&request, FrameType::Response, body(&samples(file)[0], 0))
            .await;
        if transferred {
            let mut replay = renewal.clone();
            replay["seq"] = json!(5);
            rig.notice(&replay).await;
            assert!(
                rig.home.begin_act().is_err(),
                "transferred generation must never resume"
            );
            renewal["seq"] = json!(6);
            renewal["gen"] = json!(2);
            rig.notice(&renewal).await;
        }
        rig.decision(true).await;
        rig.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lapse_and_stream_end_never_fall_back() {
    let mut rig = Rig::new(100_000).await;
    let lapse = samples("lapsed");
    rig.notice(body(&lapse[0], 0)).await;
    rig.decision(true).await;
    let mut changes = rig.home.decisions();
    rig.now.store(145_000, Ordering::SeqCst);
    timeout(LIMIT, changes.wait_for(|held| !*held))
        .await
        .unwrap()
        .unwrap();
    assert!(!rig.home.held());
    assert!(body(&lapse[0], 1).is_null());
    rig.terminal(FrameType::StreamEnd, vec![]).await;
    assert!(!rig.home.gate.legacy());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn late_ack_refusal_fences_and_reopens_the_watch() {
    let records = samples("ack-after-watch-ended");
    let [ended, late_ack, reopened, wrong_route_ack] = records.as_slice() else {
        panic!("expected an ended watch and late ack, then a new watch and wrong-route ack");
    };
    let pending = body(ended, 0);
    let now = pending["issued_at_ms"].as_u64().unwrap();
    let mut rig = Rig::new(now).await;
    let mut holding = body(&samples("holding")[0], 0).clone();
    holding["issued_at_ms"] = json!(now);
    rig.notice(&holding).await;
    rig.decision(true).await;
    assert!(rig.home.begin_act().unwrap().is_some());

    // Replay the ended-watch sample on connector_home; notice bodies don't name the role.
    assert_eq!(ended["frames"][0]["type"], "StreamData");
    assert_eq!(ended["frames"][1]["type"], "StreamEnd");
    assert_eq!(late_ack["op"], "role.lease.ack");
    assert_eq!(late_ack["request"]["seq"], pending["seq"]);
    let ack = rig.send_notice_awaiting_ack(pending).await;
    assert!(
        rig.home.begin_act().is_err(),
        "non-holding notice must fence at once"
    );
    let refusal = body(late_ack, 0);
    assert_eq!(late_ack["frames"][0]["type"], "Error");
    assert_eq!(refusal["code"], "lease_watch_closed");
    // The server has ended the watch, but delay delivery of StreamEnd. Otherwise
    // the terminal frame would close the route even if the client ignored the ack error.
    rig.reply(&ack, FrameType::Error, refusal).await;
    rig.expect_route_close().await;
    assert!(
        rig.home.begin_act().is_err(),
        "ack refusal must leave admission closed"
    );

    (rig.socket, rig.stream_corr) = accept_watch(&rig.listener, &rig.connection).await;
    assert_eq!(reopened["op"], "role.lease");
    assert_eq!(reopened["frames"][0]["type"], "StreamData");
    let next = body(reopened, 0);
    rig.now
        .store(next["issued_at_ms"].as_u64().unwrap(), Ordering::SeqCst);
    let own_ack = rig.send_notice_awaiting_ack(next).await;
    assert_eq!(wrong_route_ack["request"]["seq"], next["seq"]);
    rig.refuse_ack_on_other_route(wrong_route_ack).await;
    rig.reply(&own_ack, FrameType::Response, body(&samples("ack")[0], 0))
        .await;
    assert!(rig.home.begin_act().is_err());
    assert!(!rig.home.gate.legacy());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_explicit_unsupported_watch_enables_legacy_reader() {
    let mut refusals = samples("refusals")
        .into_iter()
        .map(|record| body(&record, 0).clone())
        .collect::<Vec<_>>();
    refusals.extend([
        json!({"code":"unknown_method","message":"role.lease"}),
        json!({"code":"unsupported","message":"role.lease"}),
    ]);
    for error in refusals {
        let mut rig = Rig::new(100_000).await;
        rig.home.refresh().unwrap();
        assert!(!rig.home.held());
        rig.terminal(FrameType::Error, serde_json::to_vec(&error).unwrap())
            .await;
        // The real client must release its route on each terminal outcome.
        let goodbye = recv(&mut rig.socket).await;
        assert_eq!(goodbye.header.ty, FrameType::Goodbye);
        assert_eq!(
            (goodbye.header.channel, goodbye.header.epoch),
            (CHANNEL, EPOCH)
        );
        if matches!(
            error["code"].as_str(),
            Some("unknown_method" | "unsupported")
        ) {
            rig.decision(true).await;
            assert_eq!(rig.reader.0.load(Ordering::SeqCst), 2);
        } else {
            assert!(!rig.home.held());
            assert_eq!(rig.reader.0.load(Ordering::SeqCst), 1);
        }
        rig.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn not_holding_is_acked_and_wrong_route_ack_never_grants() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("not-holding")[0], 0)).await;
    rig.decision(false).await;
    let holding = samples("holding");
    let mut notice = body(&holding[0], 0).clone();
    notice["seq"] = json!(3);
    rig.terminal(FrameType::StreamData, serde_json::to_vec(&notice).unwrap())
        .await;
    let ack = rig
        .unary(br#"{"method":"role.lease.ack","params":{"role":"connector_home","seq":3}}"#)
        .await;
    rig.reply(&ack, FrameType::Error, body(&samples("ack")[1], 0))
        .await;
    assert!(!rig.home.held());
    assert!(!rig.home.gate.legacy());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn insufficient_lease_refuses_at_real_rest_and_mcp_send_boundaries() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", vendor.local_addr().unwrap());
    let rest = rest_reader(&rig.home, &rig.store, &endpoint);
    let mcp = McpRemoteTransport::new(plexus_core::McpRemoteConfig::new(&endpoint))
        .with_vendor_leg_gate(rig.home.vendor_gate(rig.store.clone(), rig.home.clone()));

    let endpoint_task = tokio::spawn(async move {
        let (mut socket, request) = vendor_request(&vendor).await;
        assert!(request.starts_with(b"GET /read "));
        socket.write_all(VENDOR_OK).await.unwrap();
    });
    rig.now.store(141_000, Ordering::SeqCst);
    assert!(rig.home.held());
    for transport in [&rest as &dyn Transport, &mcp] {
        let reply = blocking_section(|| dispatch_read(transport));
        assert_eq!(reply.transmission, TransmissionState::NotSent);
        assert_eq!(reply.error_code.as_deref(), Some("connector_home_not_held"));
        assert_eq!(
            reply.error_message.as_deref(),
            Some(
                r#"connector home not held: {"checkedAt":null,"code":null,"epoch":null,"holder_name":null,"source":null,"state":"not_held"}"#
            )
        );
    }
    rig.now.store(119_000, Ordering::SeqCst);
    let reply = blocking_section(|| dispatch_read(&rest));
    assert_eq!(reply.response, Some(json!({})));
    timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rest_leg_times_out_when_vendor_replies_after_lease_deadline() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    rig.now.store(119_000, Ordering::SeqCst);

    let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rest = rest_reader(
        &rig.home,
        &rig.store,
        &format!("http://{}", vendor.local_addr().unwrap()),
    );
    let (seen, received) = tokio::sync::oneshot::channel();
    let endpoint_task = tokio::spawn(async move {
        let (mut socket, request) = vendor_request(&vendor).await;
        assert!(request.starts_with(b"GET /read "));
        seen.send(()).unwrap();
        // The reply fits within the configured 30 seconds, but not the lease's 26.
        tokio::time::sleep(Duration::from_secs(27)).await;
        let _ = socket.write_all(VENDOR_OK).await;
    });
    let reply = blocking_section(|| dispatch_read(&rest));
    assert_eq!(reply.error_code.as_deref(), Some("timeout"));
    assert_eq!(reply.response, None);
    timeout(LIMIT, received).await.unwrap().unwrap();
    timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    rig.finish().await;
}

const VENDOR_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

/// A search provider uses this computer's own key, so its leg is sent after
/// the lease has lapsed, with no permit to take.
#[tokio::test(flavor = "multi_thread")]
async fn a_search_provider_leg_is_sent_without_the_lease() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    rig.store
        .create_connection("direct", "fixture", "exa_rest")
        .unwrap();
    let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rest = rest_reader(
        &rig.home,
        &rig.store,
        &format!("http://{}", vendor.local_addr().unwrap()),
    );
    let endpoint_task = tokio::spawn(async move {
        let (mut socket, request) = vendor_request(&vendor).await;
        assert!(request.starts_with(b"GET /read "));
        socket.write_all(VENDOR_OK).await.unwrap();
    });
    rig.now.store(146_000, Ordering::SeqCst);
    assert!(!rig.home.held());
    assert!(rig.home.begin_act().is_err());
    let reply = blocking_section(|| dispatch_read(&rest));
    assert_eq!(reply.response, Some(json!({})), "{reply:?}");
    timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    rig.finish().await;
}

async fn vendor_request(vendor: &TcpListener) -> (TcpStream, Vec<u8>) {
    let (mut socket, _) = vendor.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(socket.read_u8().await.unwrap());
    }
    (socket, request)
}

fn rest_reader(
    home: &Arc<ConnectorHome>,
    store: &Arc<PlexusStore>,
    endpoint: &str,
) -> RestTransport {
    let mut config = RestConfig::new(endpoint);
    assert_eq!(config.request_timeout, Duration::from_secs(30));
    config.actions.insert(
        "read".into(),
        serde_json::from_value(json!({
            "method":"GET", "path":"/read", "args_schema":{"type":"object"}
        }))
        .unwrap(),
    );
    RestTransport::new(config).with_vendor_leg_gate(home.vendor_gate(store.clone(), home.clone()))
}

fn dispatch_read(transport: &dyn Transport) -> plexus_core::TransportResponse {
    transport.dispatch(
        TransportRequest {
            request_id: "lease-bound".into(),
            connection_id: "fixture".into(),
            action: "read".into(),
            args: json!({}),
            input_schema: None,
            credential_fingerprint: String::new(),
            consent: plexus_core::transport::DispatchConsent::None,
            vendor_approval: Default::default(),
        },
        &plexus_core::ResolvedCredential::anonymous(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn unsettled_yield_needs_another_fresh_notice() {
    let mut rig = Rig::new(100_000).await;
    let shared = samples("sharing-disabled");
    rig.notice(body(&shared[0], 0)).await;
    rig.decision(true).await;
    let mut handback = body(&samples("handback")[0], 0).clone();
    handback["gen"] = json!(1);
    rig.notice(&handback).await;
    let request = rig
        .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"connector_home"}}"#)
        .await;
    let mut renewal = body(&shared[0], 1).clone();
    renewal["seq"] = json!(4);
    rig.now.store(120_000, Ordering::SeqCst);
    rig.notice(&renewal).await;
    rig.reply(
        &request,
        FrameType::Error,
        &json!({"code":"outcome_unknown","message":"yield unsettled"}),
    )
    .await;
    let mut changes = rig.home.decisions();
    assert!(
        timeout(Duration::from_millis(100), changes.wait_for(|held| *held))
            .await
            .is_err()
    );
    assert_eq!(rig.home.health_status()["lease"]["yield_pending"], true);
    renewal["seq"] = json!(5);
    rig.notice(&renewal).await;
    rig.decision(true).await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unsettled_yield_fences_an_earlier_renewal_in_both_reply_orders() {
    for ack_first in [true, false] {
        let mut rig = Rig::new(100_000).await;
        let shared = samples("sharing-disabled");
        rig.notice(body(&shared[0], 0)).await;
        rig.decision(true).await;
        let mut handback = body(&samples("handback")[0], 0).clone();
        handback["gen"] = json!(1);
        rig.notice(&handback).await;
        let yielding = rig
            .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"connector_home"}}"#)
            .await;

        rig.now.store(120_000, Ordering::SeqCst);
        let mut renewal = body(&shared[0], 1).clone();
        renewal["seq"] = json!(4);
        let ack = rig.send_notice_awaiting_ack(&renewal).await;
        let mut progress = rig.home.gate.yield_progress();
        assert!(progress.borrow().in_flight);
        let ack_reply = samples("ack")[0]["frames"][0]["body"].clone();
        if ack_first {
            rig.reply(&ack, FrameType::Response, &ack_reply).await;
            timeout(
                LIMIT,
                progress.wait_for(|state| state.confirmed_seq == Some(4)),
            )
            .await
            .expect("renewal ACK processed first")
            .unwrap();
        }
        rig.reply(
            &yielding,
            FrameType::Error,
            &json!({"code":"outcome_unknown","message":"yield unsettled"}),
        )
        .await;
        timeout(LIMIT, progress.wait_for(|state| !state.in_flight))
            .await
            .expect("unsettled yield reply processed")
            .unwrap();
        if !ack_first {
            rig.reply(&ack, FrameType::Response, &ack_reply).await;
            timeout(
                LIMIT,
                progress.wait_for(|state| state.confirmed_seq == Some(4)),
            )
            .await
            .expect("renewal ACK processed after the yield reply")
            .unwrap();
        }
        assert!(
            !rig.home.held(),
            "earlier renewal admitted work (ack_first={ack_first})"
        );
        assert_eq!(rig.home.health_status()["lease"]["yield_pending"], true);
        renewal["seq"] = json!(5);
        rig.notice(&renewal).await;
        rig.decision(true).await;
        rig.finish().await;
    }
}

const APP: &str = "github_app:bot";

fn app_row(state: &str) -> Value {
    json!({"id":APP, "state":state, "github_app":{"slug":"bot","app_id":"42"}})
}

fn handle(status: &str) -> GithubHandle {
    GithubHandle {
        app_handle_id: "bot".into(),
        agent_id: "agent-bot".into(),
        app_id: 42,
        installation_id: None,
        credential_reference: APP.into(),
        credential_generation: 0,
        status: status.into(),
        proven_at: None,
        connection_principal: "direct".into(),
        connection_id: "github-handle-bot".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_home_route_opens_only_once_this_computer_has_a_github_key() {
    // A record without App metadata counts only for a handle that uses it.
    let vault = Vault::new(json!([{"id":APP, "state":"active"}]));
    let rig = Pending::new(1_000, ROLE, None, no_credentials(), Some(vault.clone())).await;
    rig.refuses("github_credentials_unavailable").await;
    let status = rig.home.live_status();
    assert_eq!(status["result"]["connectorHome"]["candidate"], false);
    assert_eq!(
        status["result"]["connectorHome"]["candidateReason"],
        "github_credentials_unavailable"
    );

    // Each handle change below is checked within the 5-second test limits,
    // well before the 30-second periodic check.
    rig.store
        .insert_connection(
            "direct",
            "github-handle-bot",
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    let before = vault.calls();
    rig.store.put_github_handle(&handle("disabled")).unwrap();
    wait_until("importing a handle checks again", || vault.calls() > before).await;
    rig.refuses("github_credentials_unavailable").await;

    rig.store.put_github_handle(&handle("enabled")).unwrap();
    let mut rig = rig.open().await;
    assert_eq!(rig.home.health_status()["candidate"], true);
    assert!(rig.home.health_status()["candidateReason"].is_null());
    rig.hold().await;

    // Disabling the only handle this key serves is a definite loss.
    rig.store.put_github_handle(&handle("disabled")).unwrap();
    rig.decision(false).await;
    wait_until("the reason is reported", || {
        rig.home.health_status()["candidateReason"] == "github_credentials_unavailable"
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_connector_home_survives_a_vault_outage_but_not_a_missing_key() {
    let vault = Vault::new(json!([app_row("active")]));
    let mut rig = Pending::new(100_000, ROLE, None, no_credentials(), Some(vault.clone()))
        .await
        .open()
        .await;
    rig.hold().await;
    let changes = rig.home.decisions();

    vault.set(None);
    // The second read starts only after the first failure was handled.
    for _ in 0..2 {
        let before = vault.calls();
        rig.ready.send_replace(true);
        wait_until("the vault is read again", || vault.calls() > before).await;
    }
    assert!(!changes.has_changed().unwrap(), "an outage moved the role");
    assert!(rig.home.begin_act().is_ok());
    assert_eq!(rig.home.health_status()["candidate"], true);

    // A record that can no longer serve the App is the same as no record.
    vault.set(Some(json!([app_row("retired")])));
    rig.ready.send_replace(true);
    rig.decision(false).await;
    assert!(rig.home.begin_act().is_err());
    let closed = timeout(LIMIT, async {
        while let Ok(Some(_)) = read_frame(&mut rig.socket).await {}
    });
    closed.await.expect("the lease route closes");
    wait_until("the reason is reported", || {
        rig.home.health_status()["candidateReason"] == "github_credentials_unavailable"
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_outage_before_the_role_is_held_keeps_the_route_closed() {
    let vault = Vault::new(json!([app_row("active")]));
    vault.set(None);
    let rig = Pending::new(1_000, ROLE, None, no_credentials(), Some(vault.clone())).await;
    rig.refuses("github_credentials_unreadable").await;
    vault.set(Some(json!([app_row("active")])));
    // No trigger: a failed read is retried on its own.
    let rig = rig.open().await;
    assert_eq!(rig.home.health_status()["candidate"], true);
    rig.finish().await;
}

#[test]
fn any_usable_github_credential_here_is_enough() {
    let store = crate::test_support::open_memory_store("connector-home-credentials");
    let nothing = Vault::new(json!([]));
    let check = |credentials: &StubCredentialSource, vault: &Vault| {
        github_credential_here(&store, credentials, Some(vault))
    };
    assert_eq!(check(&no_credentials(), &nothing), Ok(false));

    // An App in the vault that was never imported.
    let app = Vault::new(json!([app_row("active")]));
    assert_eq!(check(&no_credentials(), &app), Ok(true));
    for row in [
        app_row("needs_reauth"),
        json!({"id":APP, "state":"active"}),
        json!({"id":APP, "state":"active", "github_app":{"slug":"other","app_id":"42"}}),
        json!({"id":"apikey:brave", "state":"active"}),
    ] {
        assert_eq!(
            check(&no_credentials(), &Vault::new(json!([row]))),
            Ok(false),
            "{row}"
        );
    }

    // The operator's GitHub key, before any connection uses it.
    let operator = no_credentials();
    operator.set_success(OPERATOR_GITHUB.as_bytes(), b"fixture".to_vec(), None, 1);
    assert_eq!(check(&operator, &nothing), Ok(true));

    // A read that fails is never taken for a missing credential.
    let locked = no_credentials();
    locked.set_error(
        OPERATOR_GITHUB.as_bytes(),
        CredentialError::Transient(TransientCredentialError::VaultLocked),
    );
    assert_eq!(check(&locked, &nothing), Err(Unread));
    nothing.set(None);
    assert_eq!(check(&no_credentials(), &nothing), Err(Unread));
    // One usable credential settles it even if another read failed.
    assert_eq!(check(&operator, &nothing), Ok(true));
    assert_eq!(
        github_credential_here(&store, no_credentials().as_ref(), None),
        Err(Unread)
    );
}
