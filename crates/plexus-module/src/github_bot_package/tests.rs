mod fixtures;

use super::*;
use fixtures::*;
use plexus_core::storage::github_store::GithubHandle;
use std::{collections::VecDeque, sync::Mutex};

const AGENT: &str = "agent_0000000000000001";
const REPO: &str = "org/repo";

struct Registry {
    status: AgentLookup,
    residence: Residence,
}

struct ThreadSafeRegistry(Mutex<Registry>);

impl AgentRegistry for ThreadSafeRegistry {
    fn lookup(&self, agent: &str) -> AgentLookup {
        assert_eq!(agent, AGENT);
        self.0.lock().unwrap().status
    }

    fn residence(&self, agent: &str) -> Residence {
        assert_eq!(agent, AGENT);
        self.0.lock().unwrap().residence
    }
}

enum Reply {
    Json(Value),
    ErrorFrame(ErrorBody),
    Crash,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedRequest {
    method: String,
    params: Value,
}

#[derive(serde::Deserialize)]
struct Exchange {
    request: RecordedRequest,
    reply: Value,
}

struct Expected {
    request: RecordedRequest,
    reply: Reply,
}

fn recorded(bytes: &str) -> Expected {
    let Exchange { request, reply } = serde_json::from_str(bytes).unwrap();
    Expected {
        request,
        reply: Reply::Json(reply),
    }
}

fn register(bytes: &str) -> Expected {
    let expected = recorded(bytes);
    assert_eq!(expected.request.method, "package.register");
    expected
}

fn at_generation(mut expected: Expected, generation: i64) -> Expected {
    // Lifecycle tests use their own agent and generations. Leave every other
    // request field and the recorded reply untouched.
    *expected.request.params.get_mut("agent_id").unwrap() = json!(AGENT);
    *expected.request.params.get_mut("generation").unwrap() = json!(generation);
    expected
}

fn ensure(generation: i64, bytes: &str) -> Expected {
    let expected = recorded(bytes);
    assert_eq!(expected.request.method, "flow.instance.ensure");
    at_generation(expected, generation)
}

fn remove(generation: i64, bytes: &str) -> Expected {
    let expected = recorded(bytes);
    assert_eq!(expected.request.method, "flow.instance.remove");
    at_generation(expected, generation)
}

fn recorded_error_frame(mut expected: Expected) -> Expected {
    let Reply::Json(reply) = expected.reply else {
        panic!("expected a recorded error reply")
    };
    expected.reply = Reply::ErrorFrame(serde_json::from_value(reply["error"].clone()).unwrap());
    expected
}

struct FakePeer<'a> {
    store: &'a PlexusStore,
    remaining: Mutex<VecDeque<Expected>>,
}

impl Peer for FakePeer<'_> {
    fn call(&self, op: &str, params: Value, _: Duration) -> Result<Value, ErrorBody> {
        let expected = self
            .remaining
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected Basal call {op}"));
        assert_eq!(op, expected.request.method);
        assert_eq!(params, expected.request.params);
        let rows = self.store.github_bot_package_decisions().unwrap();
        let row = &rows[AGENT];
        assert!(!row.acked, "the decision was acked before Basal answered");
        if op != "package.register" {
            assert_eq!(row.generation, params["generation"].as_i64().unwrap());
            assert_eq!(op, format!("flow.instance.{}", row.decision.as_str()));
        }
        match expected.reply {
            Reply::Json(reply) => Ok(reply),
            Reply::ErrorFrame(error) => Err(error),
            Reply::Crash => std::panic::resume_unwind(Box::new("after Basal, before ack")),
        }
    }
}

struct Rig {
    store: PlexusStore,
    registry: ThreadSafeRegistry,
    progress: Progress,
}

impl Rig {
    fn new() -> Self {
        let store = crate::test_support::open_memory_store("github-bot-package");
        store
            .insert_connection(
                "direct",
                "github-handle-one",
                "github_rest",
                "active",
                &json!({}),
            )
            .unwrap();
        let rig = Self {
            store,
            registry: ThreadSafeRegistry(Mutex::new(Registry {
                status: AgentLookup::Known,
                residence: Residence::Local,
            })),
            progress: Progress::default(),
        };
        rig.handle("enabled");
        rig
    }

    fn handle(&self, status: &str) {
        self.store
            .put_github_handle(&GithubHandle {
                app_handle_id: "one".into(),
                agent_id: AGENT.into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:one".into(),
                credential_generation: 1,
                status: status.into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "github-handle-one".into(),
            })
            .unwrap();
    }

    fn link(&self) {
        self.store.bind_github_repo(REPO, "one").unwrap();
    }

    fn unlink(&self) {
        self.store.unbind_github_repo(REPO).unwrap();
    }

    fn location(&self, residence: Residence) {
        self.registry.0.lock().unwrap().residence = residence;
    }

    fn row(&self) -> Option<DecisionRow> {
        self.store
            .github_bot_package_decisions()
            .unwrap()
            .remove(AGENT)
    }

    fn pass(&mut self, expected: impl IntoIterator<Item = Expected>) -> (Counts, bool) {
        let peer = FakePeer {
            store: &self.store,
            remaining: Mutex::new(expected.into_iter().collect()),
        };
        let result = Pass {
            store: &self.store,
            registry: &self.registry,
            peer: &peer,
            progress: &mut self.progress,
            registration_refusal: None,
            retry: false,
        }
        .run()
        .unwrap();
        assert!(
            peer.remaining.lock().unwrap().is_empty(),
            "missing Basal calls"
        );
        result
    }
}

#[test]
fn first_link_ensures_and_last_link_removes_only_once() {
    let mut rig = Rig::new();
    assert_eq!(rig.pass([]), (Counts::default(), false));
    assert!(rig.row().is_none());

    rig.link();
    assert_eq!(
        rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]),
        (
            Counts {
                ensured: 1,
                ..Counts::default()
            },
            false
        )
    );
    rig.pass([]);
    rig.store.bind_github_repo("org/other", "one").unwrap();
    rig.unlink();
    rig.pass([]);

    rig.store.unbind_github_repo("org/other").unwrap();
    assert_eq!(
        rig.pass([remove(2, REMOVED)]),
        (
            Counts {
                removed: 1,
                ..Counts::default()
            },
            false
        )
    );
    rig.pass([]);
    assert!(rig.row().unwrap().acked);
    rig.link();
    rig.pass([ensure(3, ENSURED)]);
}

#[test]
fn a_disabled_handle_counts_as_no_link() {
    let mut rig = Rig::new();
    rig.link();
    rig.handle("disabled");
    rig.pass([]);
    assert!(rig.row().is_none());
    rig.handle("enabled");
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    rig.handle("disabled");
    rig.pass([remove(2, ALREADY_ABSENT)]);
    assert_eq!(rig.row().unwrap().decision, Decision::Remove);
}

#[test]
fn archived_moved_and_retired_agents_are_not_ensured() {
    let mut rig = Rig::new();
    rig.link();
    for location in [Residence::Archived, Residence::Remote] {
        rig.location(location);
        rig.pass([]);
        assert!(rig.row().is_none());
    }
    rig.location(Residence::Local);
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    rig.registry.0.lock().unwrap().status = AgentLookup::Retired;
    rig.pass([remove(2, REMOVED)]);
    assert_eq!(rig.row().unwrap().decision, Decision::Remove);
}

/// A request with Basal's reply replaced by an error frame, for codes the
/// recorded set has no exchange for.
fn refused(mut expected: Expected, code: &str, detail: Option<Value>) -> Expected {
    expected.reply = Reply::ErrorFrame(ErrorBody {
        code: code.into(),
        message: code.into(),
        detail,
    });
    expected
}

#[test]
fn moving_and_archived_refusals_wait_without_changing_generation() {
    let mut rig = Rig::new();
    rig.link();
    let moving = refused(
        ensure(1, ENSURED),
        "agent_moving",
        Some(json!({"retryable": true})),
    );
    for (expected, code) in [
        (vec![register(REGISTERED_APPROVED), moving], "agent_moving"),
        (vec![ensure(1, ARCHIVED)], "agent_archived"),
    ] {
        let (counts, retry) = rig.pass(expected);
        assert_eq!(
            counts,
            Counts {
                pending: 1,
                ..Counts::default()
            },
            "{code} is not a failure"
        );
        assert!(retry);
        assert_eq!(rig.row().unwrap().last_code.as_deref(), Some(code));
        assert!(rig.progress.warned.is_empty());
    }
    rig.pass([ensure(1, ENSURED)]);
}

#[test]
fn a_moved_copy_is_settled_after_one_ensure_or_remove() {
    let settled = Counts {
        removed: 1,
        ..Counts::default()
    };
    let mut rig = Rig::new();
    rig.link();
    assert_eq!(
        rig.pass([register(REGISTERED_APPROVED), ensure(1, MOVED)]),
        (settled, false)
    );
    let row = rig.row().unwrap();
    assert!(row.acked);
    assert_eq!(row.last_code.as_deref(), Some("agent_moved"));
    assert_eq!(rig.pass([]), (settled, false), "never sent again");
    rig.location(Residence::Remote);
    rig.pass([]);
    rig.unlink();
    rig.pass([]);
    assert_eq!(rig.row().unwrap(), row);

    let mut rig = Rig::new();
    rig.link();
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    rig.location(Residence::Remote);
    assert_eq!(
        rig.pass([refused(remove(2, REMOVED), "agent_moved", None)]),
        (settled, false)
    );
    assert_eq!(rig.pass([]), (settled, false));
}

#[test]
fn a_copy_that_arrived_with_its_generation_is_taken_over() {
    // The same version and generation: Basal answers with its recorded reply.
    let mut rig = Rig::new();
    rig.link();
    rig.pass([register(REGISTERED_APPROVED), ensure(1, REPLAY)]);
    assert!(rig.row().unwrap().acked);

    // A higher generation: continue after it, and follow it if it rises again.
    let mut rig = Rig::new();
    rig.link();
    let stale = |sent, current| {
        refused(
            ensure(sent, ENSURED),
            "generation_stale",
            Some(json!({"current": current})),
        )
    };
    let (counts, retry) = rig.pass([
        register(REGISTERED_APPROVED),
        stale(1, 7),
        stale(8, 8),
        stale(9, 11),
        ensure(12, ENSURED),
    ]);
    assert_eq!((counts.ensured, counts.failing, retry), (1, 0, false));
    assert_eq!(rig.row().unwrap().generation, 12);
    assert!(rig.progress.warned.is_empty());
}

#[test]
fn a_crash_after_a_stale_answer_keeps_the_raised_generation() {
    let mut rig = Rig::new();
    rig.link();
    let stale = refused(
        ensure(1, ENSURED),
        "generation_stale",
        Some(json!({"current": 7})),
    );
    let mut crash = ensure(8, ENSURED);
    crash.reply = Reply::Crash;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rig.pass([register(REGISTERED_APPROVED), stale, crash])
    }))
    .unwrap_err();
    assert_eq!(rig.row().unwrap().generation, 8);
    rig.progress = Progress::default();
    rig.pass([register(REGISTERED_APPROVED), ensure(8, ENSURED)]);
}

#[test]
fn crash_before_ack_replays_the_same_persisted_generation() {
    let mut rig = Rig::new();
    rig.link();
    let mut crash = ensure(1, ENSURED);
    crash.reply = Reply::Crash;
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rig.pass([register(REGISTERED_APPROVED), crash])
    }));
    assert_eq!(
        crash.unwrap_err().downcast_ref::<&str>(),
        Some(&"after Basal, before ack")
    );
    let row = rig.row().unwrap();
    assert_eq!(row.generation, 1);
    assert!(!row.acked);
    rig.progress = Progress::default();
    rig.pass([register(REGISTERED_APPROVED), ensure(1, REPLAY)]);
    assert!(rig.row().unwrap().acked);
}

#[test]
fn generation_stale_recovers_using_basals_current_generation() {
    let mut rig = Rig::new();
    rig.link();
    let stale = recorded_error_frame(recorded(STALE));
    rig.pass([register(REGISTERED_APPROVED), stale, ensure(3, ENSURED)]);
    assert_eq!(rig.row().unwrap().generation, 3);
    assert!(rig.row().unwrap().acked);
}

#[test]
fn second_generation_conflict_stops_the_pass() {
    let mut rig = Rig::new();
    rig.link();
    let (counts, retry) = rig.pass([
        register(REGISTERED_APPROVED),
        ensure(1, CONFLICT),
        ensure(2, CONFLICT),
    ]);
    assert_eq!(
        counts,
        Counts {
            failing: 1,
            ..Counts::default()
        }
    );
    assert!(retry);
    assert_eq!(rig.row().unwrap().generation, 2);
    assert_eq!(rig.progress.warned.len(), 1);
    rig.pass([ensure(2, ENSURED)]);
}

#[test]
fn pending_approval_retries_with_same_generation_without_registering_again() {
    let mut rig = Rig::new();
    rig.link();
    let (counts, retry) = rig.pass([register(REGISTERED_PENDING), ensure(1, PENDING)]);
    assert_eq!(
        counts,
        Counts {
            pending: 1,
            ..Counts::default()
        }
    );
    assert!(retry);
    assert!(rig.progress.reported_pending);
    assert_eq!(
        rig.row().unwrap().last_code.as_deref(),
        Some("version_pending")
    );
    let (_, retry) = rig.pass([ensure(1, ENSURED)]);
    assert!(!retry);
    assert_eq!(rig.row().unwrap().last_code, None);
}

#[test]
fn reconciler_requests_match_recorded_register_ensure_and_remove() {
    let mut rig = Rig::new();
    rig.link();
    // Basal recorded its pending and approved ensure requests at generation 2.
    rig.store
        .save_github_bot_package_decision(
            AGENT,
            &DecisionRow {
                decision: Decision::Ensure,
                version: assets::CURRENT.number,
                generation: 2,
                acked: false,
                last_code: None,
            },
        )
        .unwrap();
    rig.pass([recorded(REGISTERED_PENDING), recorded(PENDING)]);
    rig.progress = Progress::default();
    rig.pass([recorded(REGISTERED_SAME_BYTES), recorded(PENDING)]);
    rig.pass([recorded(ENSURED)]);
    rig.unlink();
    rig.pass([recorded(REMOVED)]);
    assert!(rig.row().unwrap().acked);
}

#[test]
fn a_copy_of_an_older_version_moves_to_the_new_one_once_a_person_approves_it() {
    let mut rig = Rig::new();
    rig.link();
    rig.store
        .save_github_bot_package_decision(
            AGENT,
            &DecisionRow {
                decision: Decision::Ensure,
                version: assets::CURRENT.number - 1,
                generation: 4,
                acked: true,
                last_code: None,
            },
        )
        .unwrap();
    let (_, retry) = rig.pass([register(REGISTERED_PENDING), ensure(5, PENDING)]);
    assert!(retry);
    rig.pass([ensure(5, ENSURED)]);
    let row = rig.row().unwrap();
    assert_eq!((row.version, row.generation), (assets::CURRENT.number, 5));
    assert!(row.acked);
    rig.pass([]);
}

#[test]
fn version_not_found_reregisters_before_retrying_same_generation() {
    let mut rig = Rig::new();
    rig.link();
    // There is no missing-version exchange in the recorded set.
    let mut missing = ensure(1, ENSURED);
    missing.reply = Reply::ErrorFrame(ErrorBody {
        code: "not_found".into(),
        message: "version not registered".into(),
        detail: None,
    });
    rig.pass([
        register(REGISTERED_APPROVED),
        missing,
        register(REGISTERED_PENDING),
        ensure(1, ENSURED),
    ]);
}

#[test]
fn registration_refusal_retries_without_ensuring_unregistered_version() {
    let mut rig = Rig::new();
    rig.link();
    let (_, retry) = rig.pass([register(NON_OWNER)]);
    assert!(retry);
    assert!(!rig.row().unwrap().acked);
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
}

/// Registering files an approval card in Basal, so a computer without a bot to
/// add never registers.
#[test]
fn the_package_is_registered_only_for_a_bot_whose_fonso_lives_here() {
    let mut rig = Rig::new();
    rig.pass([]);
    rig.link();
    for elsewhere in [Residence::Remote, Residence::Archived, Residence::Unknown] {
        rig.location(elsewhere);
        rig.pass([]);
        assert!(!rig.progress.registered, "{elsewhere:?}");
        assert!(rig.row().is_none(), "{elsewhere:?}");
    }
    rig.location(Residence::Local);
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    assert!(rig.progress.registered);
}

#[test]
fn a_fonso_leaving_during_registration_is_not_ensured_here() {
    struct Leaves(std::sync::atomic::AtomicUsize);
    impl AgentRegistry for Leaves {
        fn lookup(&self, _: &str) -> AgentLookup {
            AgentLookup::Known
        }
        fn residence(&self, _: &str) -> Residence {
            match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Residence::Local,
                _ => Residence::Remote,
            }
        }
    }
    let mut rig = Rig::new();
    rig.link();
    let peer = FakePeer {
        store: &rig.store,
        remaining: Mutex::new([register(REGISTERED_APPROVED)].into()),
    };
    let (_, retry) = Pass {
        store: &rig.store,
        registry: &Leaves(Default::default()),
        peer: &peer,
        progress: &mut rig.progress,
        registration_refusal: None,
        retry: false,
    }
    .run()
    .unwrap();
    assert!(retry);
    assert!(peer.remaining.lock().unwrap().is_empty());
}

#[test]
fn unknown_residence_or_retirement_keeps_existing_decision_untouched() {
    let mut rig = Rig::new();
    rig.link();
    rig.location(Residence::Unknown);
    rig.pass([]);
    assert!(rig.row().is_none());

    rig.location(Residence::Local);
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    let original = rig.row();
    rig.unlink();
    rig.location(Residence::Unknown);
    rig.pass([]);
    assert_eq!(rig.row(), original);

    rig.location(Residence::Local);
    rig.registry.0.lock().unwrap().status = AgentLookup::Unavailable;
    rig.pass([]);
    assert_eq!(rig.row(), original);
}

#[tokio::test(start_paused = true)]
async fn worker_runs_at_startup_on_retry_on_agent_and_binding_wakes_and_hourly() {
    use std::sync::Arc;
    use tokio::{sync::mpsc, task::yield_now, time::advance};

    async fn until(mut reached: impl FnMut() -> bool) {
        for _ in 0..50 {
            if reached() {
                return;
            }
            yield_now().await;
        }
        panic!("the reconciliation pass did not finish");
    }

    let rig = Rig::new();
    rig.link();
    let registry = Arc::new(rig.registry);
    let mut runtime = crate::runtime_for_test(Arc::new(rig.store));
    runtime.agent_registry = registry.clone();
    let state = Arc::new(crate::ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (stop, rx) = mpsc::channel(1);
    let task = tokio::spawn({
        let state = state.clone();
        async move {
            let peer = FakePeer {
                store: state.store(),
                remaining: Mutex::new(
                    [
                        register(REGISTERED_PENDING),
                        ensure(1, PENDING),
                        ensure(1, ENSURED),
                        remove(2, REMOVED),
                        ensure(3, ENSURED),
                        remove(4, REMOVED),
                    ]
                    .into(),
                ),
            };
            worker::run(&state, rx, &peer).await;
            assert!(peer.remaining.lock().unwrap().is_empty());
        }
    });
    let health = || state.runtime.github_bot_package.health();
    until(|| health()["pending"] == 1).await;

    advance(Duration::from_secs(299)).await;
    assert_eq!(health()["pending"], 1);
    advance(Duration::from_secs(1)).await;
    until(|| health()["ensured"] == 1).await;

    registry.0.lock().unwrap().residence = Residence::Remote;
    state.runtime.github_bot_package.agents_changed.notify_one();
    until(|| health()["removed"] == 1).await;

    registry.0.lock().unwrap().residence = Residence::Local;
    advance(HOUR - Duration::from_secs(300)).await;
    until(|| health()["ensured"] == 1).await;
    state.store().unbind_github_repo(REPO).unwrap();
    until(|| health()["removed"] == 1).await;

    drop(stop);
    task.await.unwrap();
}

/// The move keeps a fingerprint of the arriving bot's rows, the package decision
/// included, so a pass in between must not write one.
#[test]
fn an_arriving_bot_gets_no_decision_until_its_move_ends() {
    let mut rig = Rig::new();
    rig.link();
    crate::test_support::stage_arriving_bot(&rig.store, AGENT);
    let (counts, retry) = rig.pass([]);
    assert_eq!(counts, Counts::default());
    assert!(!retry, "the end of the move wakes the pass");
    assert!(rig.row().is_none());

    // Take the wake that linking the repository left.
    let woken = || {
        futures_util::FutureExt::now_or_never(std::pin::pin!(rig
            .store
            .github_bot_binding_changed()))
        .is_some()
    };
    woken();
    assert!(!woken());
    crate::test_support::abort_arriving_bot(&rig.store, AGENT);
    assert!(woken(), "the end of the move wakes the worker");
    rig.pass([register(REGISTERED_APPROVED), ensure(1, ENSURED)]);
    assert!(rig.row().unwrap().acked);
}
