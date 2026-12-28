use super::*;
use plexus_core::credentials::CkcredRouteError;
use plexus_core::{test_scratch::Scratch, PlexusStore};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use subc_protocol::session::ModuleControlResponse;

mod token_tests;

fn policy_mode() -> Value {
    json!({"result":{"mode":"policy","generation":null,"bindings":null}})
}

fn unknown_call() -> Value {
    json!({"code":"unknown_method"})
}

fn view_of(generation: u64, bindings: Value) -> Value {
    json!({"result":{"mode":"grants","generation":generation,"bindings":bindings}})
}

fn notice(generation: u64) -> Value {
    json!({"mode":"grants","generation":generation,"kind":"changed",
        "epoch":"00112233445566778899aabbccddeeff","seq":generation})
}

struct Vault {
    view: Mutex<Result<Value, CkcredRouteError>>,
    reads: AtomicUsize,
    watches: Mutex<Vec<mpsc::Sender<Value>>>,
}

impl Vault {
    fn new(view: Value) -> Self {
        Self {
            view: Mutex::new(Ok(view)),
            reads: AtomicUsize::new(0),
            watches: Mutex::default(),
        }
    }

    fn answer(&self, view: Value) {
        *self.view.lock().unwrap() = Ok(view);
    }

    fn fail(&self) {
        *self.view.lock().unwrap() = Err(CkcredRouteError::OutcomeUnknown);
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn watched(&self) -> bool {
        !self.watches.lock().unwrap().is_empty()
    }
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
        panic!("unexpected vault operation {method}")
    }

    fn bot_grants_active(&self) -> Result<Value, CkcredRouteError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.view.lock().unwrap().clone()
    }

    fn watch_bot_grants(&self) -> Result<CkcredWatch, CkcredRouteError> {
        let (tx, rx) = mpsc::channel(16);
        self.watches.lock().unwrap().push(tx);
        Ok(CkcredWatch::from_events(rx))
    }
}

fn health(state: &ModuleState) -> Value {
    match state.health.report() {
        ModuleControlResponse::HealthCheck {
            metrics: Some(metrics),
            ..
        } => metrics["botPermissions"].clone(),
        other => panic!("expected health metrics: {other:?}"),
    }
}

fn runtime(store: Arc<PlexusStore>) -> ModuleState {
    ingest_shipped_catalog(&store);
    ModuleState {
        runtime: crate::runtime_for_test(store),
        health: Arc::new(crate::health::HealthState::new()),
    }
}

fn shipped_catalog() -> Scratch {
    let directory = Scratch::directory("bot-permissions-catalog");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/github_rest.jsonc");
    std::fs::copy(path, directory.join("github_rest.jsonc")).unwrap();
    directory
}

fn ingest_shipped_catalog(store: &PlexusStore) {
    crate::catalog_loader::ingest_catalog_from(store, &shipped_catalog()).unwrap();
}

/// A computer with one enabled bot, and what the vault says about that bot.
fn state_with_a_bot() -> (ModuleState, Value) {
    let store = Arc::new(crate::test_support::open_memory_store("bot-permissions"));
    store
        .insert_connection(
            "direct",
            "github-handle-ada",
            GITHUB_CATALOG,
            "active",
            &json!({}),
        )
        .unwrap();
    store
        .put_github_handle(&plexus_core::storage::github_store::GithubHandle {
            app_handle_id: "ada".into(),
            agent_id: "agent-ada".into(),
            app_id: 7,
            installation_id: None,
            credential_reference: "github_app:ada".into(),
            credential_generation: 0,
            status: "enabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "github-handle-ada".into(),
        })
        .unwrap();
    let bindings = json!([{"service":"github","agent":"agent-ada","identity":"github_app:ada",
        "resources":["org/repo"]}]);
    (runtime(store), bindings)
}

#[test]
fn health_names_the_view_the_rules_and_what_is_left_to_do() {
    let state = runtime(Arc::new(crate::test_support::open_memory_store(
        "bot-health",
    )));
    let vault = Vault::new(view_of(4, json!([])));
    assert_eq!(health(&state)["state"], "waiting");
    assert_eq!(health(&state)["rules"], Value::Null);
    assert!(refresh(&state, &vault));
    assert_eq!(
        health(&state),
        json!({
            "state":"current", "generation":4,
            "rules":{
                "sha256":vocabulary::rules().sha256,
                "unserved":[{"name":"node_repository","reason":"policy_kind_not_catalogued"}]
            },
            "plan":{"agents":[],"unchanged_agents":0},
            "imports":{"listed":0,"imported":[],"pending":[],"conflicts":[]},
            "token_legs":{"broad":0,"narrowed":0,"without_action":{}},
            "notes":[]
        })
    );
}

/// The vault was too old from the start, or somebody went back to an older one.
#[test]
fn an_answer_without_a_view_lets_the_bots_wait_and_says_why() {
    for answer in [policy_mode(), unknown_call()] {
        let (state, bindings) = state_with_a_bot();
        let vault = Vault::new(answer.clone());
        let expect_waiting = || {
            let watchable = answer != unknown_call();
            assert_eq!(refresh(&state, &vault), watchable, "{answer}");
            let health = health(&state);
            assert_eq!(health["state"], "waiting", "{answer}");
            assert_eq!(health["generation"], Value::Null);
            assert_eq!(health["notes"], json!([VAULT_TOO_OLD]), "{answer}");
            assert_eq!(state.store().github_vault_view(), VaultView::Waiting);
        };
        expect_waiting();

        vault.answer(view_of(1, bindings));
        refresh(&state, &vault);
        assert_eq!(health(&state)["state"], "current");
        assert_eq!(health(&state)["notes"], json!([]));
        assert!(state
            .store()
            .github_handle_for_repo("org/repo")
            .unwrap()
            .is_some());

        vault.answer(answer.clone());
        expect_waiting();
        assert!(
            state
                .store()
                .github_handle_for_repo("org/repo")
                .unwrap()
                .is_some(),
            "nothing else took the place of the view"
        );
    }
}

#[test]
fn a_failed_read_says_nothing_and_leaves_the_last_view_in_force() {
    let (state, bindings) = state_with_a_bot();
    let vault = Vault::new(json!({"result":{"error":{"code":"store_error","class":"transient"}}}));
    assert!(refresh(&state, &vault));
    assert_eq!(health(&state)["state"], "waiting");
    assert_eq!(
        health(&state)["notes"],
        json!([]),
        "the vault can still be starting"
    );
    assert_eq!(health(&state)["vault_refusal"], "store_error");

    vault.answer(view_of(3, bindings));
    refresh(&state, &vault);
    let mut current = health(&state);
    assert!(current.get("vault_refusal").is_none());
    assert_eq!(
        (&current["state"], &current["generation"]),
        (&json!("current"), &json!(3))
    );
    vault.fail();
    refresh(&state, &vault);
    current["vault_refusal"] = json!("outcome_unknown");
    assert_eq!(health(&state), current);
}

/// Agents and Projects can lose its own way for hours. The refused bots are then
/// all that a person sees, so health has to say where the fault is.
#[test]
fn health_says_when_no_bot_can_write_because_nobody_knows_where_its_fonso_lives() {
    use plexus_core::agent_registry::StubAgentRegistry;
    let (mut state, _) = state_with_a_bot();
    let registry = Arc::new(StubAgentRegistry::default().with_local_bots());
    state.runtime.agent_registry = registry.clone();
    let notes = |state: &ModuleState| health(state)["notes"].clone();
    let call = || crate::facade::bot_residence_refusal(&state, "agent-ada").is_some();
    let look = || !crate::bot_setup::Placements::new(&state, "test").admits("agent-ada");
    let ways: [&dyn Fn() -> bool; 2] = [&call, &look];
    for refused in ways {
        assert!(!refused(), "it lives here");
        registry.set_bot_residence("agent-ada", BotResidence::Unavailable);
        assert!(refused());
        assert_eq!(notes(&state), json!([]), "a restart is no news");
        let since = Instant::now() - RESIDENCE_NOTE_AFTER;
        snapshot(&state).unplaced.as_mut().unwrap().1 = since;
        assert!(refused(), "a later refusal doesn't begin anew");
        recheck_residence(&state);
        let said = notes(&state).to_string();
        assert!(said.contains("Agents and Projects"), "{said}");

        registry.set_bot_residence("agent-ada", BotResidence::Local);
        recheck_residence(&state);
        assert_eq!(notes(&state), json!([]));
    }
}

/// A computer without a bot has nothing that waits. Reading there must neither
/// warn nor degrade the module's health.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_without_a_view_is_no_news_on_a_computer_without_a_bot() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::prelude::*;

    for (label, answer) in [("policy", policy_mode()), ("unknown", unknown_call())] {
        let mut state = runtime(Arc::new(crate::test_support::open_memory_store(format!(
            "bots-quiet-{label}"
        ))));
        let vault = Arc::new(Vault::new(answer));
        state.runtime.vault_peer = Some(vault.clone());
        let state = Arc::new(state);
        let reported = || {
            let answer = crate::background::health_report(&state);
            let report = answer.report();
            (report.status, report.detail.clone(), report.summary.clone())
        };
        let before = reported();

        let logs = Scratch::directory("bots-quiet-log");
        let mut config = cortexkit_log::Config::in_dir("plexus", logs.path());
        config.spec = Some("info".into());
        let (layer, handle) = crate::bus::safe_log_layer(config).unwrap();
        let subscriber =
            tracing::Dispatch::new(tracing_subscriber::Registry::default().with(layer));
        let (stop, rx) = mpsc::channel(1);
        let wakes = Arc::new(Wakes::default());
        let worker =
            tokio::spawn(run(state.clone(), rx, wakes.clone()).with_subscriber(subscriber.clone()));
        for reads in 1..=4 {
            until(|| vault.reads() == reads).await;
            wakes.read.notify_one();
        }
        until(|| vault.reads() == 5).await;
        if label == "policy" {
            // The vault can change its mode, and then says so here.
            until(|| vault.watched()).await;
        }
        stop.send(()).await.unwrap();
        worker.await.unwrap();
        tracing::dispatcher::with_default(&subscriber, || {
            for _ in 0..3 {
                assert!(!recheck_catalog(&state));
                update_apply(&state);
            }
        });

        assert_eq!(health(&state)["state"], "waiting");
        assert_eq!(health(&state)["notes"], json!([]));
        assert_eq!(reported(), before, "{label}");
        assert_eq!(vault.watched(), label == "policy");
        let text = std::fs::read_to_string(handle.path()).unwrap_or_default();
        let logged: Vec<_> = text
            .lines()
            .filter(|line| line.contains("plexus.governance"))
            .collect();
        assert!(logged.is_empty(), "{label}: {text}");
    }
}

#[test]
fn the_served_requests_follow_a_changed_catalog_without_a_vault_read() {
    let store = Arc::new(crate::test_support::open_memory_store("bot-catalog"));
    let state = runtime(store.clone());
    let vault = Vault::new(view_of(1, json!([])));
    refresh(&state, &vault);

    let directory = shipped_catalog();
    let path = directory.join("github_rest.jsonc");
    let source = std::fs::read_to_string(&path).unwrap();
    let mut deployed: Value =
        serde_json::from_str(&subc_jsonc::jsonc_to_json(&source).unwrap()).unwrap();
    let comment = deployed["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|action| action["name"] == "add_issue_comment")
        .unwrap();
    comment["http"]["path"] = json!("/repos/{owner}/{repo}/issues/{issue_number}/other-comments");
    std::fs::write(&path, deployed.to_string()).unwrap();
    crate::catalog_loader::ingest_catalog_from(&store, &directory).unwrap();

    assert!(
        !recheck_catalog(&state),
        "a changed but readable catalog is not a recovery"
    );
    assert_eq!(
        health(&state)["rules"]["unserved"],
        json!([
            {"name":"add_issue_comment","reason":"policy_rest_mismatch"},
            {"name":"close","reason":"policy_leg_unserved"},
            {"name":"comment","reason":"policy_leg_unserved"},
            {"name":"node_repository","reason":"policy_kind_not_catalogued"},
            {"name":"reopen","reason":"policy_leg_unserved"}
        ])
    );
    assert_eq!(vault.reads(), 1);
}

async fn until(predicate: impl Fn() -> bool) {
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker did not reach expected state");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_a_notice_and_the_backstop_each_read_the_vault() {
    let (mut state, bindings) = state_with_a_bot();
    let vault = Arc::new(Vault::new(view_of(1, bindings.clone())));
    state.runtime.vault_peer = Some(vault.clone());
    let state = Arc::new(state);
    let (stop, rx) = mpsc::channel(1);
    let wakes = Arc::new(Wakes::default());
    let worker = spawn(state.clone(), rx, wakes.clone());
    until(|| vault.watched()).await;
    assert_eq!(
        vault.reads(),
        1,
        "the first read doesn't wait for the watch"
    );
    assert_eq!(health(&state)["generation"], 1);
    let watch = vault.watches.lock().unwrap()[0].clone();

    vault.answer(view_of(2, bindings.clone()));
    watch.send(notice(2)).await.unwrap();
    until(|| health(&state)["generation"] == 2).await;
    // The bots can have a new permission, so their repositories are looked at.
    state.runtime.manifest_binding_wake.notified().await;

    vault.answer(view_of(3, bindings));
    wakes.read.notify_one();
    until(|| health(&state)["generation"] == 3).await;
    assert_eq!(vault.reads(), 3);
    stop.send(()).await.unwrap();
    worker.await.unwrap();
    assert!(watch.is_closed(), "stopping the worker releases the watch");
}

/// A vault that is away while plexus opens the watch.
struct AwayVault {
    asked: AtomicUsize,
    back: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl CkcredRoutePeer for AwayVault {
    fn call(&self, method: &str, _: Value) -> Result<Value, CkcredRouteError> {
        panic!("unexpected vault operation {method}")
    }

    fn bot_grants_active(&self) -> Result<Value, CkcredRouteError> {
        Err(CkcredRouteError::NotSent)
    }

    fn watch_bot_grants(&self) -> Result<CkcredWatch, CkcredRouteError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let _ = self
            .back
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(60));
        Err(CkcredRouteError::NotSent)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_does_not_wait_for_a_vault_that_is_away() {
    let (mut state, _) = state_with_a_bot();
    let (come_back, back) = std::sync::mpsc::channel();
    let vault = Arc::new(AwayVault {
        asked: AtomicUsize::new(0),
        back: Mutex::new(back),
    });
    state.runtime.vault_peer = Some(vault.clone());
    let (stop, rx) = mpsc::channel(1);
    let worker = spawn(Arc::new(state), rx, Arc::new(Wakes::default()));
    until(|| vault.asked.load(Ordering::SeqCst) == 1).await;
    drop(stop);
    let ended = tokio::time::timeout(Duration::from_secs(30), worker).await;
    drop(come_back);
    ended.expect("the task waited for the vault").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_bot_gets_a_grant_while_the_catalog_is_unreadable_and_its_recovery_reads_again() {
    let (mut state, store, _, scratch) = crate::github_read_frame_tests::imported_runtime();
    ingest_shipped_catalog(&store);
    let vault = Arc::new(Vault::new(view_of(1, json!([]))));
    Arc::get_mut(&mut state).unwrap().runtime.vault_peer = Some(vault.clone());
    let (stop, rx) = mpsc::channel(1);
    let wakes = Arc::new(Wakes::default());
    let worker = spawn(state.clone(), rx, wakes.clone());
    until(|| health(&state)["generation"] == 1).await;
    let rules = health(&state)["rules"].clone();

    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE app_manifests SET content_hash=?1, manifest_json=?2 WHERE key=?3",
            ["invalid-content-hash", "{", GITHUB_CATALOG],
        )
        .unwrap(),
        1
    );
    wakes.catalog.notify_one();
    until(|| {
        state
            .health
            .bot_permissions
            .lock()
            .unwrap()
            .catalog_unreadable
    })
    .await;
    assert_eq!(health(&state)["rules"], rules, "the last check stays");
    assert_eq!(vault.reads(), 1);

    ingest_shipped_catalog(&store);
    wakes.catalog.notify_one();
    until(|| vault.reads() == 2).await;
    stop.send(()).await.unwrap();
    worker.await.unwrap();
    assert_eq!(health(&state)["rules"], rules);
}

#[test]
fn a_failed_write_is_named_in_health_until_it_succeeds() {
    use plexus_core::github::control::{self, AgentPermission, Inventory, InventoryHandle};

    let scratch = Scratch::database("bot-apply-failure");
    let store = Arc::new(crate::test_support::open_file_store(scratch.path()));
    let state = runtime(store.clone());
    let inventory = Inventory {
        version: "github-grant-import.v1".into(),
        handles: vec![InventoryHandle {
            app_handle_id: "other-app".into(),
            agent_id: "other-agent".into(),
            app_id: 1,
            installation_id: None,
            credential_id: "github_app:other-app".into(),
            status: "enabled".into(),
            grants: vec![AgentPermission {
                action: "create_issue".into(),
                repository: "o/x".into(),
                provenance: "operator".into(),
                policy: "allow".into(),
            }],
        }],
    };
    control::import_listed(
        &store,
        "direct",
        &inventory,
        &BTreeMap::from([("other-app".into(), vec!["o/x".into()])]),
        false,
    )
    .unwrap();
    let held = || {
        let grants = store.grants_held_by_agent("other-agent").unwrap();
        grants
            .into_iter()
            .map(|grant| grant.grant_id)
            .collect::<Vec<_>>()
    };
    let by_hand = held();
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER inject_apply_failure BEFORE INSERT ON grants
        BEGIN SELECT RAISE(ABORT,'injected apply failure'); END;",
    )
    .unwrap();
    let vault = Vault::new(view_of(
        1,
        json!([{"service":"github","agent":"other-agent","identity":"github_app:other-app",
            "resources":["o/x"]}]),
    ));
    refresh(&state, &vault);
    let status = health(&state);
    assert_eq!(status["error"], "store_failure", "{status}");
    assert_eq!(
        status["plan"]["agents"][0]["agent"], "other-agent",
        "{status}"
    );
    assert_eq!(held(), by_hand);

    db.execute_batch("DROP TRIGGER inject_apply_failure")
        .unwrap();
    update_apply(&state);
    let status = health(&state);
    assert!(status.get("error").is_none(), "{status}");
    assert_eq!(status["plan"], json!({"agents":[],"unchanged_agents":1}));
    assert_eq!(held().len(), by_hand.len() + 1);
}
