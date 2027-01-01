use super::*;
use crate::test_http::FixedRequestServer;
use plexus_core::credentials::TransientCredentialError;
use plexus_core::github_identity::{PrefrontalRouteError, PrefrontalRoutePeer};
use plexus_core::repository_ownership::{EntorhinalRepositoryRegistry, RepositoryRegistry};
use plexus_core::{MockTransport, PlexusStore, StubCredentialSource};
use serde_json::json;

pub(crate) const NOW: i64 = 1_800_000_000_000;
const RELAY: &str = "relay:github";
/// Nothing listens here, so a reading would leave an error behind.
const NOWHERE: &str = "http://127.0.0.1:1/";

/// The project registry of a computer where one project has these
/// repositories.
struct Projects(Vec<(&'static str, &'static str)>);

impl PrefrontalRoutePeer for Projects {
    fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
        Ok(match operation {
            "resolve_remote" => {
                let owned = self
                    .0
                    .iter()
                    .any(|(owner, repo)| params["owner"] == *owner && params["repo"] == *repo);
                if owned {
                    json!({"result": {"status": "found", "projectId": "project", "root": "/root",
                        "generation": 1, "incarnation": "one"}})
                } else {
                    json!({"result": {"status": "none", "generation": 1, "incarnation": "one"}})
                }
            }
            _ => {
                let remotes: Vec<_> = self
                    .0
                    .iter()
                    .map(|(owner, repo)| {
                        json!({"name": "origin", "owner": owner, "repo": repo, "owned": true})
                    })
                    .collect();
                json!({"result": {"projects": [{"projectId": "project", "name": "Project",
                    "roots": ["/root"], "implicit": false, "refKind": "local",
                    "rootRecords": [{"root": "/root", "identity": "unbound",
                        "approval": {"state": "unapproved"}, "remotes": remotes}]}],
                    "workspaces": [], "generation": 1, "incarnation": "one"}})
            }
        })
    }
}

/// A project registry that doesn't answer.
struct Silent;

impl PrefrontalRoutePeer for Silent {
    fn call(&self, _operation: &str, _params: Value) -> Result<Value, PrefrontalRouteError> {
        Err(PrefrontalRouteError::Transport)
    }
}

pub(crate) fn registry(
    repositories: &[(&'static str, &'static str)],
) -> Arc<dyn RepositoryRegistry> {
    Arc::new(EntorhinalRepositoryRegistry::new(Arc::new(Projects(
        repositories.to_vec(),
    ))))
}

pub(crate) struct Rig {
    pub(crate) state: ModuleState,
    credentials: Arc<StubCredentialSource>,
    schedule: Schedule,
}

impl Rig {
    /// A computer that has been running for a minute, with a relay sign-in.
    pub(crate) fn new() -> Self {
        let credentials = Arc::new(StubCredentialSource::default());
        credentials.set_success(RELAY.as_bytes(), b"ckwr_first".to_vec(), None, 1);
        let mut runtime = crate::ModuleRuntime::with_stub_credentials_and_mock_transport(
            Arc::new(crate::test_support::open_memory_store("github-app")),
            credentials.clone(),
            Arc::new(MockTransport::default()),
        );
        runtime.repository_registry = Some(registry(&[("org", "mine")]));
        let mut schedule = Schedule::new();
        schedule.started = schedule
            .started
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        Self {
            state: ModuleState {
                runtime,
                health: Arc::new(crate::health::HealthState::new()),
            },
            credentials,
            schedule,
        }
    }

    fn store(&self) -> &PlexusStore {
        self.state.store()
    }

    fn app(&self) -> &GithubApp {
        self.state.health.relay.app()
    }

    /// One round in which the relay gets exactly one request.
    pub(crate) fn answered(&mut self, now: i64, reply: String) {
        let (url, server) = FixedRequestServer::start(1, "relay list", move |_, _| reply.clone());
        self.schedule.round(&self.state, &url, now);
        server.join().unwrap();
    }

    /// One round in which the relay isn't asked.
    fn quiet(&mut self, now: i64) {
        let before = self.store().github_app_list_state().unwrap();
        self.schedule.round(&self.state, NOWHERE, now);
        let after = self.store().github_app_list_state().unwrap();
        assert_eq!(after.error, before.error, "the relay was asked");
    }

    fn numbers(&self) -> (i64, i64) {
        let state = self.store().github_app_list_state().unwrap();
        (state.repositories, state.watched)
    }

    fn error(&self) -> Option<String> {
        let state = self.store().github_app_list_state().unwrap();
        state.error.map(|(code, _)| code)
    }

    fn wait_ms(&self, now: i64) -> i64 {
        self.schedule.wait(now).as_millis() as i64
    }
}

fn http(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub(crate) fn list(names: &[&str]) -> String {
    let rows: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(id, name)| json!({"id": id + 1, "full_name": name, "installation_id": 42}))
        .collect();
    http("200 OK", "", &json!({"repositories": rows}).to_string())
}

/// A reply of the vault's list with the permission for both sign-ins.
fn vault(rows: Value) -> Value {
    json!({"result": {"credentials": rows, "grant_tuples": [
        {"operation": "read", "selector": "relay:github", "selector_kind": "exact"},
        {"operation": "read", "selector": "relay:github-apps", "selector_kind": "exact"},
    ]}})
}

fn row(state: &str, version: u64) -> Value {
    json!({"id": RELAY, "state": state, "incarnation": "one", "record_version": version,
        "categories": [], "type": "relay"})
}

#[test]
fn the_list_is_read_at_the_start_hourly_and_after_an_event() {
    let mut rig = Rig::new();
    rig.answered(NOW, list(&["Org/Mine", "org/other"]));
    assert_eq!(rig.numbers(), (2, 1));
    assert_eq!(rig.store().github_app_sign_in(), Some(AppSignIn::Connected));
    let hour = rig.wait_ms(NOW);
    assert!((HOUR_MS..HOUR_MS + i64::from(SPREAD_MS)).contains(&hour));
    rig.quiet(NOW + HOUR_MS - 1);

    // Several events in a row cause one reading, a moment after the last one.
    let now = NOW + hour;
    rig.answered(now, list(&["org/mine"]));
    assert_eq!(rig.numbers(), (1, 1));
    rig.app().read_list();
    rig.app().read_list();
    rig.quiet(now + 1);
    assert_eq!(rig.wait_ms(now + 1), PAUSE_MS - 1);
    rig.answered(now + PAUSE_MS, list(&[]));
    assert_eq!(rig.numbers(), (0, 0));
    rig.quiet(now + 2 * PAUSE_MS);
}

/// After a takeover the watches count as current only once a list that was read
/// after it is matched with the projects.
#[test]
fn the_watches_are_current_after_a_new_list_and_its_match() {
    let mut rig = Rig::new();
    rig.answered(NOW, list(&["org/mine"]));
    assert!(rig.app().watches_current());

    rig.app().took_over();
    assert!(!rig.app().watches_current());
    // Neither a match with the older list nor a failed reading is enough.
    rig.app().match_projects();
    rig.quiet(NOW + 1);
    let now = NOW + PAUSE_MS;
    rig.answered(now, http("502 Bad Gateway", "", "{}"));
    assert!(!rig.app().watches_current());

    // The list is there, but nobody says whose the repositories are.
    rig.state.runtime.repository_registry = Some(Arc::new(
        plexus_core::repository_ownership::EntorhinalRepositoryRegistry::new(Arc::new(Silent)),
    ));
    let now = now + 60_000;
    rig.answered(now, list(&["org/mine"]));
    assert_eq!(rig.numbers(), (1, 1));
    assert!(!rig.app().watches_current());

    rig.state.runtime.repository_registry = Some(registry(&[("org", "mine")]));
    rig.app().match_projects();
    rig.quiet(now + 1);
    assert!(rig.app().watches_current());
}

/// Later events wait behind one that waits, so a list that never comes ends
/// the wait, too.
#[tokio::test(start_paused = true)]
async fn an_unknown_repository_holds_the_events_up_for_ten_minutes_at_most() {
    let app = GithubApp::default();
    app.took_over();
    tokio::time::advance(UNPLACED_BOUND - Duration::from_secs(1)).await;
    assert!(!app.watches_current());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(app.watches_current());
}

#[test]
fn a_reading_that_fails_leaves_the_last_list() {
    let mut rig = Rig::new();
    rig.answered(NOW, list(&["org/mine"]));
    rig.app().read_list();
    let now = NOW + PAUSE_MS;
    rig.answered(now, http("502 Bad Gateway", "", "{}"));
    assert_eq!(rig.numbers(), (1, 1));
    assert_eq!(rig.error().as_deref(), Some("http_502"));
    assert_eq!(rig.wait_ms(now), 60_000);

    let now = now + 60_000;
    rig.answered(
        now,
        http("429 Too Many Requests", "Retry-After: 120\r\n", "{}"),
    );
    assert_eq!(rig.error().as_deref(), Some("rate_limited"));
    // The relay said how long to wait, and an event doesn't change that.
    rig.app().read_list();
    rig.quiet(now + PAUSE_MS);
    assert_eq!(rig.wait_ms(now + PAUSE_MS), 120_000 - PAUSE_MS);
    rig.answered(now + 120_000, list(&["org/mine"]));
    assert_eq!(rig.error(), None);
    assert_eq!(rig.numbers(), (1, 1));
}

#[test]
fn a_refused_sign_in_waits_for_another_one() {
    let mut rig = Rig::new();
    rig.answered(NOW, list(&["org/mine"]));
    rig.app().read_list();
    let now = NOW + PAUSE_MS;
    rig.answered(now, http("401 Unauthorized", "", "{}"));
    let needs = Some(AppSignIn::NeedsSignIn);
    assert_eq!(rig.store().github_app_sign_in(), needs);
    assert_eq!(
        rig.numbers(),
        (1, 1),
        "the list isn't wrong because of that"
    );
    assert!(rig.credentials.auth_failure_reports().is_empty());
    rig.quiet(now + RECHECK_MS);

    rig.credentials
        .set_success(RELAY.as_bytes(), b"ckwr_second".to_vec(), None, 2);
    rig.answered(now + 2 * RECHECK_MS, list(&["org/mine"]));
    assert_eq!(rig.store().github_app_sign_in(), Some(AppSignIn::Connected));

    // The relay can also refuse it when it is used for the events.
    let second = relay_key::read(rig.credentials.as_ref(), SignIn::PublicApp, |_| false);
    rig.app().sign_in_refused(second.ok().unwrap().mark());
    rig.quiet(now + 3 * RECHECK_MS);
    assert_eq!(rig.store().github_app_sign_in(), needs);

    // The person switched GitHub off at the relay and on again. The same key
    // then works, which shows only when it's tried.
    rig.app().requests().refused[0].1 -= REFUSED_KEY_RETRY;
    rig.answered(now + 4 * RECHECK_MS, list(&["org/mine"]));
    assert_eq!(rig.store().github_app_sign_in(), Some(AppSignIn::Connected));
}

/// The relay no longer takes this computer's own key. The vault hears it, and
/// the shared key reads the list in the same round.
#[test]
fn an_ended_own_key_is_reported_and_the_shared_one_reads_the_list() {
    let own = SignIn::PublicApp.own();
    let mut rig = Rig::new();
    rig.credentials
        .set_success(own.as_bytes(), b"ckwr_own".to_vec(), None, 5);
    let (url, server) = FixedRequestServer::start(2, "relay list", |_, request| {
        if request.contains("ckwr_own") {
            http("401 Unauthorized", "", "{}")
        } else {
            list(&["org/mine"])
        }
    });
    rig.schedule.round(&rig.state, &url, NOW);
    server.join().unwrap();
    assert_eq!(rig.numbers(), (1, 1));
    assert_eq!(rig.error(), None);
    assert_eq!(rig.store().github_app_sign_in(), Some(AppSignIn::Connected));
    let reports = rig.credentials.auth_failure_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!((reports[0].1, reports[0].2), (401, 5));
}

/// Both keys are one sign-in. The own one takes over once, and deleting the
/// shared one afterwards changes nothing.
#[test]
fn the_list_follows_the_key_in_use() {
    let rig = Rig::new();
    let own = |state: &str| {
        let mut row = row(state, 1);
        row["id"] = json!(SignIn::PublicApp.own());
        row["incarnation"] = json!("own");
        row
    };
    let news = rig.app().sign_in_news(SignIn::PublicApp);
    let replaced = |rows: Value| {
        rig.app().observe_vault_list(&vault(rows));
        news.borrow().replaced
    };
    assert_eq!(replaced(json!([row("active", 1)])), 0);
    assert_eq!(replaced(json!([row("active", 1), own("active")])), 1);
    assert_eq!(
        replaced(json!([own("active")])),
        1,
        "the shared one is gone"
    );
    assert_eq!(replaced(json!([own("needs_reauth")])), 2);
    let requests = || rig.app().requests().listed[0].clone();
    assert_eq!(requests(), Listed::Refused);
    assert_eq!(replaced(json!([])), 3);
    assert_eq!(requests(), Listed::Absent, "GitHub is disconnected");
}

/// The vault's own answers while a person switches GitHub off at the relay and
/// on again. Both keys disappear together, and the own one comes back with the
/// same secret and a new version, which is a new try after a refusal.
#[test]
fn the_vaults_recorded_switch_off_and_on() {
    let rig = Rig::new();
    let mut refused = None;
    let mut versions = Vec::new();
    for line in include_str!("../tests/fixtures/relay-own-key-v1/scoped.jsonl").lines() {
        let recorded: Value = serde_json::from_str(line).unwrap();
        let Some(list) = recorded["list"].as_str() else {
            assert_eq!(recorded["name"], "report");
            continue;
        };
        let list: Value = serde_json::from_str(list).unwrap();
        rig.app().observe_vault_list(&json!({ "result": list }));
        for (id, read) in [
            (SignIn::PublicApp.own(), "own_read"),
            (SignIn::PublicApp.shared(), "shared_read"),
        ] {
            let read: Value = serde_json::from_str(recorded[read].as_str().unwrap()).unwrap();
            match read["record_version"].as_u64() {
                Some(version) => {
                    let secret: Vec<u8> = serde_json::from_value(read["payload"].clone()).unwrap();
                    rig.credentials
                        .set_success(id.as_bytes(), secret, None, version);
                }
                None => {
                    assert_eq!(read["error"]["code"], "not_found");
                    rig.credentials.set_error(
                        id.as_bytes(),
                        CredentialError::Permanent(PermanentCredentialError::NotFound),
                    );
                }
            }
        }
        let listed = rig.app().requests().listed[0].clone();
        let key = relay_key::read(rig.credentials.as_ref(), SignIn::PublicApp, |key| {
            refused.as_ref() == Some(key)
        });
        if recorded["name"] == "off" {
            assert_eq!(listed, Listed::Absent);
            assert!(key.is_err());
            continue;
        }
        let key = key.ok().unwrap();
        assert!(key.is_own());
        assert!(matches!(listed, Listed::Active { record_version, .. }
            if record_version == versions.len() as u64 + 1));
        versions.push(key.secret().to_vec());
        refused = Some(key.mark());
    }
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0], versions[1], "the same secret");
}

/// The vault says at once that a sign-in is new, replaced or gone.
#[test]
fn the_vaults_list_drives_the_sign_in() {
    let mut rig = Rig::new();
    let mut news = rig.app().sign_in_news(SignIn::PublicApp);
    let replaced = |news: &mut watch::Receiver<SignInNews>| {
        let now = *news.borrow_and_update();
        (now.any, now.replaced)
    };
    rig.app().observe_vault_list(&vault(json!([])));
    rig.quiet(NOW);
    assert_eq!(rig.store().github_app_sign_in(), None);

    rig.app()
        .observe_vault_list(&vault(json!([row("active", 1)])));
    rig.answered(NOW + 1, list(&["org/mine"]));
    assert_eq!(rig.numbers(), (1, 1));
    assert_eq!(replaced(&mut news), (2, 1));

    // The same list again is no news.
    rig.app()
        .observe_vault_list(&vault(json!([row("active", 1)])));
    rig.app()
        .observe_vault_list(&json!({"result": {"credentials": [], "grant_tuples": []}}));
    assert_eq!(replaced(&mut news), (2, 1));

    rig.app()
        .observe_vault_list(&vault(json!([row("active", 2)])));
    assert_eq!(replaced(&mut news), (3, 2));
    rig.answered(NOW + 1 + PAUSE_MS, list(&["org/mine"]));

    rig.app()
        .observe_vault_list(&vault(json!([row("needs_reauth", 2)])));
    rig.quiet(NOW + 1 + 2 * PAUSE_MS);
    assert_eq!(
        rig.store().github_app_sign_in(),
        Some(AppSignIn::NeedsSignIn)
    );
    assert_eq!(rig.numbers(), (1, 1));

    // Without waiting for the relay, because nobody may use the list now.
    rig.app().observe_vault_list(&vault(json!([])));
    rig.quiet(NOW + 2 + 2 * PAUSE_MS);
    assert_eq!(rig.store().github_app_sign_in(), None);
    assert_eq!(rig.numbers(), (0, 0));
    assert_eq!(replaced(&mut news), (5, 4));
}

/// The relay asks for a pause, or the clock was set back after a reading. That
/// is no reason to go on showing an app that the person disconnected. Another
/// sign-in waits for the end of the pause, but not until the clock is again
/// where it was.
#[test]
fn a_removed_sign_in_ends_the_watches_during_a_pause_of_the_relay() {
    let end_of_pause = NOW + PAUSE_MS + 120_000;
    let set_back = NOW - 24 * HOUR_MS;
    for (now, read_again) in [
        (NOW + PAUSE_MS + 1_000, end_of_pause),
        (set_back, set_back + 2),
    ] {
        let mut rig = Rig::new();
        rig.app()
            .observe_vault_list(&vault(json!([row("active", 1)])));
        rig.answered(NOW, list(&["org/mine"]));
        rig.app().read_list();
        rig.answered(
            NOW + PAUSE_MS,
            http("429 Too Many Requests", "Retry-After: 120\r\n", "{}"),
        );
        assert_eq!(rig.numbers(), (1, 1));

        rig.app()
            .observe_vault_list(&vault(json!([row("needs_reauth", 1)])));
        rig.quiet(now);
        assert_eq!(
            rig.store().github_app_sign_in(),
            Some(AppSignIn::NeedsSignIn)
        );
        rig.app().observe_vault_list(&vault(json!([])));
        rig.schedule.round(&rig.state, NOWHERE, now + 1);
        assert_eq!(rig.numbers(), (0, 0));
        assert_eq!(rig.store().github_app_sign_in(), None);
        assert_eq!(rig.error(), None, "the relay was asked");

        rig.app()
            .observe_vault_list(&vault(json!([row("active", 2)])));
        if read_again == end_of_pause {
            rig.quiet(end_of_pause - 1);
            assert_eq!(rig.wait_ms(end_of_pause - 1), 1);
        }
        rig.answered(read_again, list(&["org/mine"]));
        assert_eq!(rig.numbers(), (1, 1));
    }
}

/// The list was read and matched while the clock was a day fast. Nothing waits
/// for that day to go by.
#[test]
fn a_reading_from_the_future_counts_as_long_ago() {
    let mut rig = Rig::new();
    let names = ["org/mine", "org/other"];
    rig.answered(NOW + 24 * HOUR_MS, list(&names));
    assert_eq!(rig.numbers(), (2, 1));

    // The list is the same, so only the time makes the match due.
    rig.state.runtime.repository_registry = Some(registry(&[("org", "mine"), ("org", "other")]));
    rig.answered(NOW, list(&names));
    assert_eq!(rig.numbers(), (2, 2));
    assert!(rig.wait_ms(NOW) >= HOUR_MS);

    rig.app().took_over();
    rig.answered(NOW + PAUSE_MS, list(&names));
    assert!(rig.app().watches_current());
}

/// With many repositories the answers can take longer than a pass may. The rest
/// is asked a minute later each time, and only silence makes the waits longer.
#[test]
fn matching_goes_on_a_minute_after_it_ran_out_of_time() {
    const MINUTE_MS: i64 = 60_000;
    let mut schedule = Schedule::new();
    for (stopped, wait) in [
        (StopReason::NoAnswer, MINUTE_MS),
        (StopReason::NoAnswer, 2 * MINUTE_MS),
        (StopReason::OutOfTime, MINUTE_MS),
        (StopReason::OutOfTime, MINUTE_MS),
        (StopReason::NoAnswer, MINUTE_MS),
    ] {
        schedule.matched(Some(stopped), NOW);
        assert_eq!(schedule.next_match, NOW + wait, "{stopped:?}");
    }
    schedule.matched(None, NOW);
    assert!(schedule.next_match >= NOW + HOUR_MS);
}

#[test]
fn a_vault_without_an_answer_ends_nothing() {
    let mut rig = Rig::new();
    rig.answered(NOW, list(&["org/mine"]));
    let now = NOW + 2 * HOUR_MS;
    rig.credentials.set_error(
        RELAY.as_bytes(),
        CredentialError::Transient(TransientCredentialError::VaultLocked),
    );
    rig.quiet(now);
    assert_eq!(rig.numbers(), (1, 1));

    // Right after a start "not found" can mean that the vault doesn't know
    // this module yet.
    let gone = CredentialError::Permanent(PermanentCredentialError::NotFound);
    rig.credentials.set_error(RELAY.as_bytes(), gone);
    let running = rig.schedule.started;
    rig.schedule.started = tokio::time::Instant::now();
    rig.quiet(now + HOUR_MS);
    assert_eq!(rig.numbers(), (1, 1));
    assert!(rig.wait_ms(now + HOUR_MS) <= 1_000);

    // Later it means what it says, also from a vault that lists nothing.
    rig.schedule.started = running;
    rig.quiet(now + 2 * HOUR_MS);
    assert_eq!(rig.numbers(), (0, 0));
    assert_eq!(rig.store().github_app_sign_in(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_task_works_on_a_computer_that_stands_by() {
    let Rig {
        mut state,
        credentials: _credentials,
        ..
    } = Rig::new();
    state.runtime.watch_github = Arc::new(crate::role_lease::RoleLease::unavailable());
    let state = Arc::new(state);
    let (url, server) = FixedRequestServer::start(1, "relay list", |_, _| list(&["org/mine"]));
    let (stop, stopped) = mpsc::channel(1);
    let task = spawn_with_url(state.clone(), stopped, url);
    assert!(
        crate::test_support::eventually(Duration::from_secs(20), || {
            state.store().github_app_list_state().unwrap().watched == 1
        })
        .await
    );
    server.join().unwrap();
    drop(stop);
    task.await.unwrap();
}
