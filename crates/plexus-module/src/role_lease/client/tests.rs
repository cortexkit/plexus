use super::*;
use crate::test_fixtures::entorhinal_wire::{accept_route, recv, send, EPOCH, LIMIT};
use crate::{
    github_read_frame_tests::github_watch_tests::{ensure, Fixture},
    role_lease::RolePeer,
};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use plexus_core::credentials::{
    ResolvedCredential, StubCredentialSource, TransientCredentialError,
};
use plexus_core::rest_api::RestConfig;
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
    serde_json::to_value(crate::background::health_report(state)).unwrap()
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
    let mut rig = Rig::with_store(100_000, Some(watching.store.clone())).await;
    let runtime = &mut Arc::get_mut(&mut watching.runtime).unwrap().runtime;
    runtime.watch_github = rig.role.clone();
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
    assert!(rig.role.begin_act().is_err());
    assert!(!watching
        .mock
        .requests()
        .iter()
        .any(|request| request.action == "list_issues"));

    // The lease client opens the second watch on its normal retry path; only
    // the Entorhinal double changes its answer.
    (rig.socket, rig.stream_corr) = accept_watch(&rig.listener, &rig.connection).await;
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
    let mut rig = Rig::with_store(100_000, None).await;
    let mut runtime = crate::runtime_for_test(rig.store.clone());
    runtime.watch_github = rig.role.clone();
    let state = crate::ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    };
    refuse_watch(&mut rig).await;
    wait_until("target refusal is visible", || {
        health(&state)["summary"] == WAITING
    })
    .await;
    (rig.socket, rig.stream_corr) = accept_watch(&rig.listener, &rig.connection).await;
    rig.socket.shutdown().await.unwrap();
    wait_until("lost route degrades health", || {
        health(&state)["status"] == "degraded"
    })
    .await;
    let report = health(&state);
    assert_eq!(report["detail"], "github_watch_not_held");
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
    let decisions = rig.role.decisions();
    let runtime = &mut Arc::get_mut(&mut watching.runtime).unwrap().runtime;
    runtime.watch_github = rig.role.clone();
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

    let role = rig.role.clone();
    let scheduler = plexus_core::Scheduler::new(engine, 86_400_000)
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
    assert!(rig.role.begin_act().is_err());
    assert_eq!(
        rig.role.health_status()["candidateReason"],
        "github_keys_unavailable"
    );
    timeout(LIMIT, async {
        while let Ok(Some(_)) = read_frame(&mut rig.socket).await {}
    })
    .await
    .expect("the lease route closes");
    rig.finish().await;
}

/// Right after a start the vault can say that a key doesn't exist only because
/// it doesn't know this module yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_asks_again_within_seconds_when_its_key_is_missing_at_the_start() {
    let (credentials, mut reads) = WatchCredentials::new();
    credentials.source.set_error(
        OPERATOR_GITHUB.as_bytes(),
        CredentialError::Permanent(PermanentCredentialError::NotFound),
    );
    let pending = Pending::for_github_watch(credentials.clone(), None).await;
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    credentials.unlock_vault();
    let refused = Instant::now();
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    assert!(
        refused.elapsed() < CHECK_CANDIDATE / 2,
        "asked again only at the regular check"
    );
    let rig = pending.open().await;
    assert_eq!(rig.role.health_status()["candidate"], true);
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
    let watch = pending.role.health_status();
    assert_eq!(watch["candidate"], false);
    assert_eq!(watch["candidateReason"], "github_keys_unreadable");
    assert_eq!(watch["lease"]["holding"], false);

    credentials.unlock_vault();
    // With no readiness or store change, only the quick retry can open the route.
    let rig = pending.open().await;
    assert_eq!(rig.role.health_status()["candidate"], true);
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
    let decisions = rig.role.decisions();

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
    assert!(rig.role.begin_act().is_ok());
    assert_eq!(rig.role.health_status()["candidate"], true);
    rig.finish().await;
}

fn set_status(store: &PlexusStore, status: &str) {
    store
        .set_connection_health("direct", "conn-github", status, &json!({}))
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_keeps_its_lease_while_a_connection_is_degraded() {
    let (credentials, mut reads) = WatchCredentials::new();
    let mut rig = Pending::for_github_watch(credentials, None)
        .await
        .open()
        .await;
    credential_read(&mut reads, OPERATOR_GITHUB).await;
    rig.hold().await;
    let decisions = rig.role.decisions();

    set_status(&rig.store, "degraded");
    // Each check starts with this read, so a later one proves that an earlier
    // check saw the degraded connection and finished.
    for _ in 0..3 {
        rig.ready.send_replace(true);
        credential_read(&mut reads, OPERATOR_GITHUB).await;
    }
    assert!(
        !decisions.has_changed().unwrap(),
        "a failed health probe moved the role"
    );
    assert!(rig.role.begin_act().is_ok());
    let watch = rig.role.health_status();
    assert_eq!(watch["candidate"], true, "{watch}");
    assert_eq!(watch["lease"]["holding"], true, "{watch}");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_watch_gives_up_when_a_connection_needs_a_person() {
    for status in ["auth_required", "pending", "revoked"] {
        let (credentials, mut reads) = WatchCredentials::new();
        let mut rig = Pending::for_github_watch(credentials, None)
            .await
            .open()
            .await;
        credential_read(&mut reads, OPERATOR_GITHUB).await;
        rig.hold().await;

        if status == "revoked" {
            rig.store
                .revoke_connection("direct", "conn-github")
                .unwrap();
        } else {
            set_status(&rig.store, status);
        }
        rig.ready.send_replace(true);
        rig.decision(false).await;
        assert!(rig.role.begin_act().is_err(), "{status}");
        wait_until("the reason is published", || {
            rig.role.health_status()["candidateReason"] == "github_connection_unavailable"
        })
        .await;
        rig.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_with_a_degraded_connection_may_ask_for_the_github_watch() {
    let (credentials, _reads) = WatchCredentials::new();
    let store = Arc::new(crate::test_support::open_memory_store("lease-degraded"));
    for (connection, _) in GITHUB_POLL_CONNECTIONS {
        store
            .insert_connection("direct", connection, "github", "active", &json!({}))
            .unwrap();
    }
    grant_github_polls(&store);
    set_status(&store, "degraded");
    // Opening requires the lease request to arrive.
    let rig = Pending::for_github_watch(credentials, Some(store))
        .await
        .open()
        .await;
    assert_eq!(rig.role.health_status()["candidate"], true);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_role_watch_requires_mirror_keys_connections_and_grants() {
    let rig = Rig::new(1_000).await;
    let path = rig._scratch.join("connection.json");
    let creds = Arc::new(StubCredentialSource::with_default_success(
        b"fixture".to_vec(),
    ));
    for id in [SignIn::Bots.own(), SignIn::Bots.shared()] {
        creds.set_error(
            id.as_bytes(),
            CredentialError::Permanent(PermanentCredentialError::NotFound),
        );
    }
    // A store without the connections and grants, unlike the one the rig holds.
    let store = Arc::new(crate::test_support::open_memory_store("lease-eligibility"));
    let (stop, rx) = mpsc::channel(1);
    let (ready, watch_ready) = tokio::sync::watch::channel(false);
    let role = Arc::new(RoleLease::production(&path));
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
        store
            .insert_connection("direct", connection, "github", "active", &json!({}))
            .unwrap();
    }
    ready.send_replace(true);
    refuses("github_poll_grant_missing").await;
    grant_github_polls(&store);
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
        assert_eq!(params, json!({"role": GITHUB_WATCH_ROLE}));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(
            json!({"role":GITHUB_WATCH_ROLE,"epoch":1,"known":true,"held_here":true,"stale":false,
            "holder":"local","holder_name":"Here","source":"engram"}),
        )
    }
}

struct WatchCredentials {
    source: StubCredentialSource,
    reads: mpsc::UnboundedSender<String>,
}

impl WatchCredentials {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<String>) {
        let (reads, events) = mpsc::unbounded_channel();
        let source = StubCredentialSource::with_default_success(b"fixture".to_vec());
        for sign_in in SignIn::ALL {
            source.set_error(
                sign_in.own().as_bytes(),
                CredentialError::Permanent(PermanentCredentialError::NotFound),
            );
        }
        (Arc::new(Self { source, reads }), events)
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

/// A running lease client whose route the test hasn't accepted yet.
pub(crate) struct Pending {
    scratch: Scratch,
    now: Arc<AtomicU64>,
    pub(crate) role: Arc<RoleLease>,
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
    pub(crate) role: Arc<RoleLease>,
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
    let mut socket = accept_route(listener, connection, CHANNEL).await;
    let watch = recv(&mut socket).await;
    assert_eq!(watch.header.ty, FrameType::Request);
    assert_eq!((watch.header.channel, watch.header.epoch), (CHANNEL, EPOCH));
    assert_eq!(
        watch.body,
        request_bytes("role.lease", json!({"role":GITHUB_WATCH_ROLE}))
    );
    (socket, watch.header.corr)
}

impl Pending {
    async fn for_github_watch(
        credentials: Arc<WatchCredentials>,
        store: Option<Arc<PlexusStore>>,
    ) -> Self {
        Self::spawn(100_000, store, credentials).await
    }

    /// `store` defaults to one with every connection and poll grant the role
    /// needs.
    pub(crate) async fn spawn(
        now: u64,
        store: Option<Arc<PlexusStore>>,
        credentials: Arc<dyn CredentialSource>,
    ) -> Self {
        let scratch = Scratch::directory("role-lease");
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
        let store = store.unwrap_or_else(|| {
            let store = plexus_core::test_scratch::open_store(&StorageDescriptor {
                module_id: "plexus".into(),
                storage_namespace: "lease-test".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: scratch.join("store.db").to_string_lossy().into(),
                },
            })
            .unwrap();
            for (id, _) in GITHUB_POLL_CONNECTIONS {
                store
                    .insert_connection("direct", id, "github", "active", &json!({}))
                    .unwrap();
            }
            grant_github_polls(&store);
            Arc::new(store)
        });
        let now = Arc::new(AtomicU64::new(now));
        let clock = now.clone();
        let reader = Arc::new(OldReader::default());
        let role = Arc::new(RoleLease::with_gate(
            reader.clone(),
            false,
            move || Some(clock.load(Ordering::SeqCst)),
            None,
        ));
        let (stop, rx) = mpsc::channel(1);
        let task_home = role.clone();
        let task_store = store.clone();
        let (ready, ready_changes) = tokio::sync::watch::channel(true);
        let task = tokio::spawn(async move {
            run_github_watch(task_home, task_store, &path, rx, credentials, ready_changes).await;
        });
        Self {
            scratch,
            now,
            role,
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
        let (socket, stream_corr) = accept_watch(&self.listener, &self.connection).await;
        Rig {
            _scratch: self.scratch,
            now: self.now,
            role: self.role,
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
}

impl Rig {
    async fn new(now: u64) -> Self {
        Self::with_store(now, None).await
    }

    async fn with_store(now: u64, store: Option<Arc<PlexusStore>>) -> Self {
        // This source resolves every credential, so the computer stays eligible.
        let credentials = Arc::new(StubCredentialSource::with_default_success(
            b"fixture".to_vec(),
        ));
        Pending::spawn(now, store, credentials).await.open().await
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
            json!({"role":GITHUB_WATCH_ROLE,"seq":seq}),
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
            json!({"role": GITHUB_WATCH_ROLE, "seq": record["request"]["seq"]}),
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
        let mut updates = self.role.decisions();
        timeout(LIMIT, updates.wait_for(|value| *value == held))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(self.role.held(), held);
    }

    pub(crate) async fn finish(self) {
        drop(self.stop);
        timeout(LIMIT, self.task).await.unwrap().unwrap();
        assert!(!self.role.held());
    }
}

fn body(record: &Value, index: usize) -> &Value {
    &record["frames"][index]["body"]
}

#[tokio::test(flavor = "multi_thread")]
async fn serving_requires_a_live_notice_and_remaining_transport_budget() {
    let mut rig = Rig::new(100_000).await;
    let guard = rig.role.dispatch_guard();
    let refused = |connection: &str| {
        plexus_core::transport::as_github_watch_leg_for_test(connection, || guard(connection))
            .map(|denial| denial.reason_code().to_owned())
    };
    assert_eq!(
        refused("conn-github").as_deref(),
        Some("github_watch_not_held")
    );
    assert_eq!(guard("conn-github"), None, "only watch calls need the role");
    rig.role.refresh().unwrap();
    assert!(!rig.role.held(), "role.read only feeds diagnostics");
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    assert_eq!(refused("conn-github"), None);
    assert_eq!(
        rig.role.health_status()["lease"],
        json!({
            "holding":true, "gen":7, "deadline_in_ms":45_000, "handback":false, "yield_pending":false,
        })
    );
    rig.now.store(140_000, Ordering::SeqCst);
    assert_eq!(
        rig.role.begin_act().unwrap().unwrap().1,
        Duration::from_secs(5)
    );
    rig.now.store(140_001, Ordering::SeqCst);
    assert!(rig.role.held());
    assert!(rig.role.begin_act().is_err());

    rig.now.store(144_999, Ordering::SeqCst);
    assert!(rig.role.held());
    let mut changes = rig.role.decisions();
    rig.now.store(145_000, Ordering::SeqCst);
    assert!(rig.role.begin_act().is_err());
    timeout(LIMIT, changes.wait_for(|holds| !*holds))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !rig.role.held(),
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
    let decisions = rig.role.decisions();
    assert!(rig.role.begin_act().is_err());
    // The live sample watches a dreamer role. Notice bodies carry no role
    // name, so replay them unchanged on the rig's watch.github watch.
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
        assert!(rig.role.begin_act().is_err(), "before ACK for {notice}");
        assert!(!decisions.has_changed().unwrap(), "before ACK for {notice}");
        assert_eq!(ack_record["op"], "role.lease.ack");
        assert_eq!(ack_record["frames"][0]["type"], "Response");
        rig.reply(&request, FrameType::Response, body(ack_record, 0))
            .await;
        if !held {
            assert!(rig.role.begin_act().is_err(), "pending notice {notice}");
        }
    }
    rig.decision(true).await;
    let (permit, _) = rig.role.begin_act().unwrap().expect("live lease permit");
    drop(permit);
    // A missing or zero journal entry would accept 0; a higher one would
    // reject 1. Neither probe changes the stored generation on success.
    assert!(!rig
        .store
        .observe_role_generation(GITHUB_WATCH_ROLE, 0)
        .unwrap());
    assert!(rig
        .store
        .observe_role_generation(GITHUB_WATCH_ROLE, 1)
        .unwrap());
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
    let mut changes = rig.role.decisions();
    assert!(
        timeout(Duration::from_millis(100), changes.wait_for(|held| *held))
            .await
            .is_err()
    );
    assert!(!rig.role.held());
    assert!(!rig
        .store
        .observe_role_generation(GITHUB_WATCH_ROLE, 7)
        .unwrap());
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
        let leg = rig.role.begin_act().unwrap();

        // Entorhinal recorded its handback sample on another module's role
        // (a `dreamer.*` role), at a different generation. Notices carry no
        // role name, so the same body applies to `watch.github` once its
        // generation matches the lease this test holds.
        let mut handback = body(&samples("handback")[0], 0).clone();
        handback["gen"] = json!(1);
        rig.notice(&handback).await;
        rig.decision(false).await;
        assert!(rig.role.begin_act().is_err());
        let mut peek = [0];
        assert!(
            timeout(Duration::from_millis(50), rig.socket.peek(&mut peek))
                .await
                .is_err(),
            "yield must wait for the admitted leg"
        );
        drop(leg);
        let request = rig
            .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"watch.github"}}"#)
            .await;
        assert_eq!(rig.role.health_status()["lease"]["yield_pending"], true);
        let mut renewal = body(&shared[0], 1).clone();
        renewal["seq"] = json!(4);
        rig.now.store(120_000, Ordering::SeqCst);
        rig.notice(&renewal).await;
        assert!(
            rig.role.begin_act().is_err(),
            "renewal cannot bypass an unsettled yield"
        );
        rig.reply(&request, FrameType::Response, body(&samples(file)[0], 0))
            .await;
        if transferred {
            let mut replay = renewal.clone();
            replay["seq"] = json!(5);
            rig.notice(&replay).await;
            assert!(
                rig.role.begin_act().is_err(),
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
async fn lapse_and_stream_end_stop_admission() {
    let mut rig = Rig::new(100_000).await;
    let lapse = samples("lapsed");
    rig.notice(body(&lapse[0], 0)).await;
    rig.decision(true).await;
    let mut changes = rig.role.decisions();
    rig.now.store(145_000, Ordering::SeqCst);
    timeout(LIMIT, changes.wait_for(|held| !*held))
        .await
        .unwrap()
        .unwrap();
    assert!(!rig.role.held());
    assert!(body(&lapse[0], 1).is_null());
    rig.terminal(FrameType::StreamEnd, vec![]).await;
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
    assert!(rig.role.begin_act().unwrap().is_some());

    // Replay the ended-watch sample on watch.github; notice bodies don't name the role.
    assert_eq!(ended["frames"][0]["type"], "StreamData");
    assert_eq!(ended["frames"][1]["type"], "StreamEnd");
    assert_eq!(late_ack["op"], "role.lease.ack");
    assert_eq!(late_ack["request"]["seq"], pending["seq"]);
    let ack = rig.send_notice_awaiting_ack(pending).await;
    assert!(
        rig.role.begin_act().is_err(),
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
        rig.role.begin_act().is_err(),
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
    assert!(rig.role.begin_act().is_err());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_lease_refusal_lets_a_role_read_admit() {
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
        rig.role.refresh().unwrap();
        assert!(!rig.role.held());
        rig.terminal(FrameType::Error, serde_json::to_vec(&error).unwrap())
            .await;
        // The real client must release its route on each terminal outcome.
        let goodbye = recv(&mut rig.socket).await;
        assert_eq!(goodbye.header.ty, FrameType::Goodbye);
        assert_eq!(
            (goodbye.header.channel, goodbye.header.epoch),
            (CHANNEL, EPOCH)
        );
        rig.role.refresh().unwrap();
        assert!(!rig.role.held(), "{error}");
        assert_eq!(rig.reader.0.load(Ordering::SeqCst), 2);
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
        .unary(br#"{"method":"role.lease.ack","params":{"role":"watch.github","seq":3}}"#)
        .await;
    rig.reply(&ack, FrameType::Error, body(&samples("ack")[1], 0))
        .await;
    assert!(!rig.role.held());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn insufficient_lease_refuses_at_real_rest_and_mcp_send_boundaries() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", vendor.local_addr().unwrap());
    let rest = rest_reader(&rig.role, &endpoint);
    let mcp = McpRemoteTransport::for_test("fixture", plexus_core::McpRemoteConfig::new(&endpoint))
        .with_vendor_leg_gate(rig.role.vendor_gate());

    let endpoint_task = tokio::spawn(async move {
        let (mut socket, request) = vendor_request(&vendor).await;
        assert!(request.starts_with(b"GET /read "));
        socket.write_all(VENDOR_OK).await.unwrap();
    });
    rig.now.store(141_000, Ordering::SeqCst);
    assert!(rig.role.held());
    for transport in [&rest as &dyn Transport, &mcp] {
        let reply = blocking_section(|| dispatch_watch_read(transport));
        assert_eq!(reply.transmission, TransmissionState::NotSent);
        assert_eq!(reply.error_code.as_deref(), Some("github_watch_not_held"));
        assert_eq!(
            reply.error_message.as_deref(),
            Some(
                r#"GitHub watch role not held: {"checkedAt":null,"code":null,"epoch":null,"holder_name":null,"source":null,"state":"not_held"}"#
            )
        );
    }
    rig.now.store(119_000, Ordering::SeqCst);
    let reply = blocking_section(|| dispatch_watch_read(&rest));
    assert_eq!(reply.response, Some(json!({})));
    timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rest_leg_times_out_when_vendor_replies_after_lease_deadline() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    // The lease ends at 145 seconds. 5.5 seconds of it are left, just more than a request needs
    // to be sent at all.
    rig.now.store(139_500, Ordering::SeqCst);

    let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rest = rest_reader(
        &rig.role,
        &format!("http://{}", vendor.local_addr().unwrap()),
    );
    let (seen, received) = tokio::sync::oneshot::channel();
    let endpoint_task = tokio::spawn(async move {
        let (mut socket, request) = vendor_request(&vendor).await;
        assert!(request.starts_with(b"GET /read "));
        seen.send(()).unwrap();
        // The reply fits within the configured 30 seconds, but not what is left of the lease.
        tokio::time::sleep(Duration::from_millis(6_500)).await;
        let _ = socket.write_all(VENDOR_OK).await;
    });
    let reply = blocking_section(|| dispatch_watch_read(&rest));
    assert_eq!(reply.error_code.as_deref(), Some("timeout"));
    assert_eq!(reply.response, None);
    timeout(LIMIT, received).await.unwrap().unwrap();
    timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    rig.finish().await;
}

const VENDOR_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

/// Every leg but a GitHub watch's uses this computer's own sign-in. It is sent
/// after the lease has lapsed, and a lease about to end doesn't shorten it.
#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_github_leg_needs_no_lease_and_keeps_its_own_timeout() {
    let mut rig = Rig::new(100_000).await;
    rig.notice(body(&samples("holding")[0], 0)).await;
    rig.decision(true).await;
    rig.store
        .create_connection("direct", "fixture", "github")
        .unwrap();
    // The first reply takes longer than the five seconds left on the held lease. A lapsed one
    // has nothing left that could shorten the request.
    for (now, held, reply_after) in [
        (140_000, true, Duration::from_secs(6)),
        (146_000, false, Duration::ZERO),
    ] {
        rig.now.store(now, Ordering::SeqCst);
        assert_eq!(rig.role.held(), held);
        let vendor = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rest = rest_reader(
            &rig.role,
            &format!("http://{}", vendor.local_addr().unwrap()),
        );
        let endpoint_task = tokio::spawn(async move {
            let (mut socket, request) = vendor_request(&vendor).await;
            assert!(request.starts_with(b"GET /read "));
            tokio::time::sleep(reply_after).await;
            let _ = socket.write_all(VENDOR_OK).await;
        });
        let reply = blocking_section(|| dispatch_read(&rest));
        assert_eq!(reply.response, Some(json!({})), "{reply:?}");
        timeout(LIMIT, endpoint_task).await.unwrap().unwrap();
    }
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

fn rest_reader(role: &Arc<RoleLease>, endpoint: &str) -> RestTransport {
    let mut config = RestConfig::new(endpoint);
    assert_eq!(config.request_timeout, Duration::from_secs(30));
    config.actions.insert(
        "read".into(),
        serde_json::from_value(json!({
            "method":"GET", "path":"/read", "args_schema":{"type":"object"}
        }))
        .unwrap(),
    );
    RestTransport::new(config).with_vendor_leg_gate(role.vendor_gate())
}

/// [`dispatch_read`] as a poll of the GitHub watcher sends it.
fn dispatch_watch_read(transport: &dyn Transport) -> plexus_core::TransportResponse {
    plexus_core::transport::as_github_watch_leg_for_test("fixture", || dispatch_read(transport))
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
        .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"watch.github"}}"#)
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
    let mut changes = rig.role.decisions();
    assert!(
        timeout(Duration::from_millis(100), changes.wait_for(|held| *held))
            .await
            .is_err()
    );
    assert_eq!(rig.role.health_status()["lease"]["yield_pending"], true);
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
            .unary(br#"{"method":"role.lease.yield","params":{"gen":1,"role":"watch.github"}}"#)
            .await;

        rig.now.store(120_000, Ordering::SeqCst);
        let mut renewal = body(&shared[0], 1).clone();
        renewal["seq"] = json!(4);
        let ack = rig.send_notice_awaiting_ack(&renewal).await;
        let mut progress = rig.role.gate.yield_progress();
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
            !rig.role.held(),
            "earlier renewal admitted work (ack_first={ack_first})"
        );
        assert_eq!(rig.role.health_status()["lease"]["yield_pending"], true);
        renewal["seq"] = json!(5);
        rig.notice(&renewal).await;
        rig.decision(true).await;
        rig.finish().await;
    }
}

/// A computer that has been running for a minute.
fn eligibility(credentials: &Arc<StubCredentialSource>, store: &Arc<PlexusStore>) -> Eligibility {
    Eligibility {
        credentials: credentials.clone(),
        ready: tokio::sync::watch::channel(true).1,
        refused: Default::default(),
        overview: store.subscribe_connections_overview(),
        checked_structure: 0,
        unread: false,
        started: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
    }
}

/// Why this computer may not watch, and whether that was only a missing answer.
async fn refusal(
    eligibility: &mut Eligibility,
    store: &Arc<PlexusStore>,
) -> Option<(&'static str, bool)> {
    let found = eligibility.reason(store).await;
    found.map(|found| (found.reason, found.unread))
}

/// One computer has the person's key and polls with it. The other one has only
/// CortexKit's app. It may watch, but not take the watching away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_with_only_the_app_waits_while_another_one_needs_its_key() {
    let missing = CredentialError::Permanent(PermanentCredentialError::NotFound);
    let locked = CredentialError::Transient(TransientCredentialError::VaultLocked);
    let with_key = Arc::new(StubCredentialSource::with_default_success(b"key".to_vec()));
    let key_store = Arc::new(crate::test_support::open_memory_store("lease-with-key"));
    for (connection, _) in GITHUB_POLL_CONNECTIONS {
        key_store
            .insert_connection("direct", connection, "github", "active", &json!({}))
            .unwrap();
    }
    grant_github_polls(&key_store);
    let only_app = Arc::new(StubCredentialSource::default());
    only_app.set_success(
        SignIn::PublicApp.shared().as_bytes(),
        b"relay".to_vec(),
        None,
        1,
    );
    let app_store = Arc::new(crate::test_support::open_memory_store("lease-only-app"));
    let mut key = eligibility(&with_key, &key_store);
    let mut app = eligibility(&only_app, &app_store);

    // Nobody polls anything yet, so either of them will do.
    assert_eq!(refusal(&mut key, &key_store).await, None);
    assert_eq!(refusal(&mut app, &app_store).await, None);

    // The computer with the key watches something, and the shared list says so.
    let watch = |status: &str| {
        json!({"kind": "subscription", "subscription_id": "one", "status": status,
            "principal": "direct", "connection_id": "conn-github", "action": "list_issues",
            "cadence_s": 300, "cursor_kind": "ordered_timestamp", "cursor_state": {},
            "schema_hash": "hash", "created_at_ms": 1, "outside": false,
            "fixed_args": {"owner": "org", "repo": "repo"}})
        .to_string()
    };
    for store in [&key_store, &app_store] {
        store
            .observe_fleet_watch("s.one", 1, &watch("active"))
            .unwrap();
    }
    let no_keys = Some(("github_keys_unavailable", false));
    assert_eq!(refusal(&mut key, &key_store).await, None);
    assert_eq!(refusal(&mut app, &app_store).await, no_keys);
    app_store
        .observe_fleet_watch("s.one", 2, &watch("retired"))
        .unwrap();
    assert_eq!(refusal(&mut app, &app_store).await, None);

    // No answer from the vault isn't the same as no sign-in.
    only_app.set_error(SignIn::PublicApp.shared().as_bytes(), locked);
    let unread = Some(("github_keys_unreadable", true));
    assert_eq!(refusal(&mut app, &app_store).await, unread);
    only_app.set_error(SignIn::PublicApp.shared().as_bytes(), missing);
    assert_eq!(refusal(&mut app, &app_store).await, no_keys);

    // Right after a start the key may only seem to be missing.
    only_app.set_success(
        SignIn::PublicApp.shared().as_bytes(),
        b"relay".to_vec(),
        None,
        1,
    );
    app.started = Instant::now();
    assert_eq!(refusal(&mut app, &app_store).await, no_keys);
}

/// GitHub's keys end after a year. Nobody can poll with a refused key, but the
/// app's notices go on, although the key's watches are still there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_goes_on_when_the_key_needs_a_new_sign_in() {
    let store = Arc::new(crate::test_support::open_memory_store("lease-key-refused"));
    let watch = json!({"kind": "subscription", "subscription_id": "one", "status": "active",
        "principal": "direct", "connection_id": "conn-github", "action": "list_issues",
        "cadence_s": 300, "cursor_kind": "ordered_timestamp", "cursor_state": {},
        "schema_hash": "hash", "created_at_ms": 1, "outside": false,
        "fixed_args": {"owner": "org", "repo": "repo"}});
    store
        .observe_fleet_watch("s.one", 1, &watch.to_string())
        .unwrap();
    let credentials = Arc::new(StubCredentialSource::default());
    let key = OPERATOR_GITHUB.as_bytes();
    let relay = SignIn::PublicApp.shared().as_bytes();
    let mut computer = eligibility(&credentials, &store);
    let no_keys = Some(("github_keys_unavailable", false));

    credentials.set_error(key, CredentialError::AuthRequired);
    assert_eq!(refusal(&mut computer, &store).await, no_keys);
    credentials.set_success(relay, b"relay".to_vec(), None, 1);
    assert_eq!(refusal(&mut computer, &store).await, None);

    // Neither a missing key nor a vault that gives no answer is a refused one.
    let missing = CredentialError::Permanent(PermanentCredentialError::NotFound);
    credentials.set_error(key, missing);
    assert_eq!(refusal(&mut computer, &store).await, no_keys);
    let locked = CredentialError::Transient(TransientCredentialError::VaultLocked);
    credentials.set_error(key, locked);
    credentials.set_success(b"relay:github-apps", b"relay".to_vec(), None, 1);
    assert!(refusal(&mut computer, &store).await.is_some());
}

/// The vault can sync a sign-in to a computer that is already running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_that_arrives_later_is_noticed_without_waiting() {
    let store = Arc::new(crate::test_support::open_memory_store("lease-app-later"));
    let credentials = Arc::new(StubCredentialSource::default());
    let mut waiting = eligibility(&credentials, &store);
    assert!(waiting.check(&store).await.is_some());
    credentials.set_success(
        SignIn::PublicApp.shared().as_bytes(),
        b"relay".to_vec(),
        None,
        1,
    );
    store.set_github_app_sign_in(Some(plexus_core::storage::github_app::AppSignIn::Connected));
    timeout(CHECK_CANDIDATE / 2, waiting.next_check())
        .await
        .expect("a new sign-in ends the wait");
    assert!(waiting.check(&store).await.is_none());
}
