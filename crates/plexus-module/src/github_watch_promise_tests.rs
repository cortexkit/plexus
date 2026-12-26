//! What `github_watch ensure` promises, checked against what `events_get` then
//! shows to the same flow, with the stand-ins for Agents and Projects of the
//! coverage tests.
use super::*;

const REPO: &str = "outside/repo";

/// Ada and `agent-x` work in `project-1`, which has a folder of
/// `outside/repo`. Lin and Kim work in `project-2`.
struct Computer {
    f: Fixture,
    fleet: Arc<Fleet>,
    folders: Arc<Folders>,
}

impl Computer {
    fn new() -> Self {
        let mut f = Fixture::new();
        let (fleet, folders) = f.place(&[("project-1", "outside", "repo")]);
        Self { f, fleet, folders }
    }

    fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.f.scratch.as_ref() as &Path).unwrap()
    }

    fn count(&self, rows: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT count(*) FROM {rows}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// It has no GitHub key: neither the connections of one nor permissions.
    fn loses_its_key(&self) {
        self.sql()
            .execute_batch(
                "DELETE FROM grants WHERE connection_id LIKE 'conn-github%';
                 DELETE FROM connections
                     WHERE principal='direct' AND connection_id LIKE 'conn-github%'",
            )
            .unwrap();
    }

    /// Another computer of the person shares its watches with this one, which
    /// has no key itself.
    fn only_shares_watches(&self) {
        self.loses_its_key();
        self.sql()
            .execute_batch(
                "INSERT INTO fleet_watch_seen(key,revision,body) VALUES
                     ('s.shared','1','{\"kind\":\"subscription\",\"status\":\"active\",\"outside\":0}')",
            )
            .unwrap();
    }

    /// CortexKit's GitHub app brings the repository's events to `project-1`.
    fn connect_app(&self) {
        self.sql()
            .execute_batch(
                "INSERT OR REPLACE INTO github_app_state(id,read_at_ms) VALUES (1,1);
                 INSERT INTO github_app_repositories VALUES (101,'Outside/Repo',1);
                 INSERT INTO github_app_watches
                     VALUES (101,'Outside/Repo','project-1','github-app:101',1,NULL,NULL)",
            )
            .unwrap();
    }

    async fn ensure(&self, agent: &str, args: Value) -> Value {
        self.f
            .watch(args, &format!("flow-{agent}"), Some(agent))
            .await
    }

    async fn reads(&self, agent: &str, flow: &str, event_key: &str) -> bool {
        let args = json!({"event_key":event_key,"event_name":"github_issue_changed","version":2});
        let reply = self
            .f
            .call(manifest::EVENTS_GET_TOOL, args, flow, Some(agent))
            .await;
        if reply.get("result").is_some() {
            return true;
        }
        assert_eq!(reply["error"]["code"], "event_not_visible", "{reply}");
        false
    }

    /// `projects`: nobody says which Fonso is in which project. `folders`:
    /// nobody says which repositories a project has.
    fn set_down(&self, whose: &str) {
        match whose {
            "projects" => self.fleet.set_down(true),
            _ => self.folders.set_down(true),
        }
    }

    /// GitHub lists issue 7, last changed at `updated_at_ms`.
    fn lists_issue(&self, updated_at_ms: i64) {
        let issue = json!({"number":7,"title":"watched","updated_at":iso_time(updated_at_ms),
            "created_at":iso_time(updated_at_ms - DAY)});
        self.f.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[issue]})),
        );
    }

    /// Poll one watch, whether it is due or not.
    fn poll(&self, subscription: &str, updated_at_ms: i64) -> usize {
        self.lists_issue(updated_at_ms);
        let poller = plexus_core::Poller::new(self.f.runtime.runtime.engine.clone());
        match poller.poll_once(OWNER, subscription) {
            plexus_core::PollCycle::Completed {
                inserted,
                duplicates: 0,
            } => inserted,
            other => panic!("{other:?}"),
        }
    }

    fn outside_subscription(&self) -> String {
        self.sql()
            .query_row(
                "SELECT subscription_id FROM trigger_subscriptions WHERE outside_github_watch=1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// The outcomes of the audit rows of `github_watch`.
    fn audited(&self) -> Vec<String> {
        let db = self.sql();
        let mut rows = db
            .prepare(
                "SELECT reason_code FROM audit_journal WHERE gate='github_watch' ORDER BY rowid",
            )
            .unwrap();
        let rows = rows.query_map([], |row| row.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }
}

fn tomorrow() -> i64 {
    plexus_core::now_ms() + DAY
}

fn existing(kind: &str, number: Value) -> Value {
    json!({"result":{"watch":"existing","repository":REPO,"kind":kind,"number":number,"expires_at_ms":null}})
}

/// The events of another project's repository are stored for that project, so
/// the flow has to follow the item by itself to hear of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_projects_public_repository_gets_a_watch_that_the_flow_can_read() {
    let c = Computer::new();
    let start = plexus_core::now_ms();
    let whole =
        c.f.watch_whole(ISSUES, "list_issues", start - 60_000, "outside", "repo");
    assert_eq!(
        c.ensure("ada", ensure(REPO, 7, tomorrow())).await,
        existing("issue", json!(7))
    );
    let expiry = tomorrow();
    let reply = c.ensure("lin", ensure(REPO, 7, expiry)).await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    assert_eq!(reply["result"]["expires_at_ms"], expiry, "{reply}");

    assert_eq!(c.poll(&whole, start + 60_000), 1);
    let event = c.f.store.drain_event_outbox(10).unwrap().pop().unwrap();
    assert!(c.reads("ada", "flow-ada", &event.event_key).await);
    assert!(c.reads("lin", "flow-lin", &event.event_key).await);
    // Following it is this flow's matter alone, and not its project's.
    assert!(!c.reads("lin", "flow-other", &event.event_key).await);
    assert!(!c.reads("kim", "flow-kim", &event.event_key).await);
    assert_eq!(c.audited(), ["existing", "outside"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_projects_private_repository_is_refused_at_once() {
    let c = Computer::new();
    c.f.watch_whole(ISSUES, "list_issues", 0, "outside", "repo");
    c.f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":true,"id":101})),
    );
    refused(
        &c.ensure("lin", ensure(REPO, 7, tomorrow())).await,
        "repository_not_public",
    );
    assert_eq!(c.count("github_outside_watches"), 0);
    assert_eq!(c.audited(), ["repository_not_public"]);
}

/// The app brings issues and pull requests, but no releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_app_brings_is_promised_and_a_release_needs_a_watch() {
    let release =
        || json!({"action":"ensure","repository":REPO,"kind":"release","expires_at_ms":tomorrow()});
    for key in [true, false] {
        let c = Computer::new();
        c.connect_app();
        if !key {
            c.loses_its_key();
        }
        assert_eq!(
            c.ensure("ada", ensure(REPO, 7, tomorrow())).await,
            existing("issue", json!(7)),
            "key: {key}"
        );
        let mut pull_request = ensure(REPO, 8, tomorrow());
        pull_request["kind"] = json!("pull_request");
        assert_eq!(
            c.ensure("ada", pull_request).await,
            existing("pull_request", json!(8)),
            "key: {key}"
        );
        assert!(c.f.mock.requests().is_empty());
        let reply = c.ensure("ada", release()).await;
        if key {
            assert_eq!(reply["result"]["watch"], "outside", "{reply}");
            assert_eq!(c.audited(), ["existing", "existing", "outside"]);
        } else {
            refused(&reply, "grant_missing");
            let message = reply["error"]["message"].as_str().unwrap();
            assert!(message.contains("'Sign-ins & keys'"), "{message}");
            assert_eq!(c.count("trigger_subscriptions"), 0);
            assert_eq!(c.audited(), ["existing", "existing", "grant_missing"]);
        }
    }
}

/// The app's events carry the present name of a repository, so a flow that waits
/// for the former one would never see them. It is told, whatever it may follow,
/// and only the Fonso whose repository it is hears the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_former_name_is_refused_instead_of_promised() {
    let c = Computer::new();
    c.connect_app();
    c.sql()
        .execute_batch(
            "UPDATE github_app_repositories SET full_name='Outside/Renamed';
             UPDATE github_app_watches SET repository='Outside/Renamed';
             INSERT INTO github_former_names VALUES ('outside/repo',101,1)",
        )
        .unwrap();
    let reply = c.ensure("ada", ensure(REPO, 7, tomorrow())).await;
    refused(&reply, "repository_renamed");
    let sample = include_str!("../tests/fixtures/github-watch-renamed-v1/refused.json");
    let sample: Value = serde_json::from_str(sample).unwrap();
    assert_eq!(reply, sample["reply"]);
    let mut promised = existing("issue", json!(7));
    promised["result"]["repository"] = json!("outside/renamed");
    assert_eq!(
        c.ensure("ada", ensure("Outside/Renamed", 7, tomorrow()))
            .await,
        promised
    );

    let not_theirs = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
    c.set_down("projects");
    let unknown = c.ensure("ada", ensure(REPO, 7, tomorrow())).await;
    for reply in [not_theirs, unknown] {
        refused(&reply, "repository_renamed");
        assert!(reply["error"].get("current_name").is_none(), "{reply}");
    }
    assert!(c.f.mock.requests().is_empty());
    assert_eq!(c.count("github_outside_watches"), 0);
}

/// A second computer of the person knows the shared watches and has no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_watch_is_promised_on_a_computer_without_a_key() {
    let c = Computer::new();
    c.f.watch_whole(ISSUES, "list_issues", 0, "outside", "repo");
    c.only_shares_watches();
    assert_eq!(
        c.ensure("ada", ensure(REPO, 7, tomorrow())).await,
        existing("issue", json!(7))
    );
    // The project hears of issues only.
    let mut pull_request = ensure(REPO, 8, tomorrow());
    pull_request["kind"] = json!("pull_request");
    refused(&c.ensure("ada", pull_request).await, "grant_missing");
    // Lin's project doesn't have the repository.
    refused(
        &c.ensure("lin", ensure(REPO, 7, tomorrow())).await,
        "grant_missing",
    );
    assert_eq!(c.audited(), ["existing", "grant_missing", "grant_missing"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_that_asks_again_keeps_its_watch_without_a_key_or_any_question() {
    let c = Computer::new();
    let expiry = tomorrow();
    let first = c.ensure("lin", ensure(REPO, 7, expiry)).await;
    assert_eq!(first["result"]["expires_at_ms"], expiry, "{first}");
    c.only_shares_watches();
    c.fleet.asked();
    c.fleet.set_down(true);
    // An expiry too far away for a new watch doesn't end one that runs.
    for asked in [expiry + 1, expiry + 90 * DAY] {
        assert_eq!(c.ensure("lin", ensure(REPO, 7, asked)).await, first);
    }
    let end = json!({"action":"end","repository":REPO,"kind":"issue","number":7});
    assert_eq!(c.ensure("lin", end).await, json!({"result":{"ended":true}}));
    assert_eq!(c.fleet.asked(), Vec::<Value>::new());
    assert_eq!(c.audited(), ["outside", "outside", "outside", "ended"]);
}

/// Agents and Projects is away for some seconds while it is updated. The flow asks
/// once and would take a refusal as the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_silence_of_agents_and_projects_is_waited_for() {
    let c = Computer::new();
    c.f.watch_whole(ISSUES, "list_issues", 0, "outside", "repo");
    c.fleet.set_down_for(2);
    assert_eq!(
        c.ensure("ada", ensure(REPO, 7, tomorrow())).await,
        existing("issue", json!(7))
    );
    assert_eq!(c.fleet.asked().len(), 3);
    assert_eq!(c.audited(), ["existing"]);
}

/// Without an answer of Agents and Projects nobody knows whether the Fonso
/// hears of the repository anyway. A public one can be followed all the same,
/// because a folder may stay unreadable for days.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_a_public_repository_is_followed() {
    for whose in ["projects", "folders"] {
        let c = Computer::new();
        c.set_down(whose);
        let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
        assert_eq!(reply["result"]["watch"], "outside", "{whose}: {reply}");
        // A definite answer about the item stays one.
        c.f.mock.set_response_for_method(
            "issue_read",
            "get",
            MockResponse::VendorError {
                code: "http_404".into(),
                message: "synthetic".into(),
            },
        );
        refused(
            &c.ensure("lin", ensure(REPO, 9, tomorrow())).await,
            "item_not_found",
        );
        assert_eq!(c.audited(), ["outside", "item_not_found"]);
    }
}

/// The repository may be the Fonso's own, for which these refusals would be
/// wrong and final. The flow asks again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_no_refusal_is_final_that_may_be_wrong() {
    for whose in ["projects", "folders"] {
        for (cause, code) in [
            ("private", "repository_not_public"),
            ("no key", "grant_missing"),
            ("90 days", "invalid_request"),
        ] {
            let c = Computer::new();
            let mut expiry = tomorrow();
            match cause {
                "private" => c.f.mock.set_response_for_method(
                    "get_repository",
                    "",
                    MockResponse::Success(json!({"private":true,"id":101})),
                ),
                "no key" => c.loses_its_key(),
                _ => expiry += 90 * DAY,
            }
            refused(&c.ensure("lin", ensure(REPO, 7, expiry)).await, code);
            c.set_down(whose);
            assert_eq!(
                c.ensure("lin", ensure(REPO, 7, expiry)).await,
                json!({"error":{
                    "code": "agent_projects_unavailable",
                    "message": "could not check which projects this Fonso belongs to; try again later",
                    "transmission": "not_sent",
                    "retryable": true,
                }}),
                "{whose}, {cause}"
            );
            for table in ["trigger_subscriptions", "github_outside_watches"] {
                assert_eq!(c.count(table), 0, "{whose}, {cause}: {table}");
            }
            assert_eq!(c.audited(), [code, "agent_projects_unavailable"]);
        }
    }
}

/// While the project's watch works, only that one is polled. Its notice names
/// who acted, and the flow reads it, too. When it stops, the flow's watch goes
/// on and brings the next change once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_watch_is_polled_only_while_no_ordinary_one_works() {
    let c = Computer::new();
    let start = plexus_core::now_ms();
    let whole =
        c.f.watch_whole(ISSUES, "list_issues", start - 60_000, "outside", "repo");
    c.f.store
        .set_subscription_actor_source(
            OWNER,
            &whole,
            Some(&plexus_core::ActorSource {
                connection_id: ISSUES.into(),
                action: "issue_read".into(),
                methods: vec!["get_comments".into()],
            }),
        )
        .unwrap();
    c.f.mock.set_response_for_method(
        "issue_read",
        "get_comments",
        MockResponse::Success(json!([{"user":{"login":"octocat"},"body":"Merged.",
            "html_url":"https://github.com/outside/repo/issues/7#issuecomment-1",
            "created_at":iso_time(start - 5_000),"updated_at":iso_time(start - 5_000)}])),
    );
    let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let single = c.outside_subscription();
    let scheduler = plexus_core::Scheduler::new(c.f.runtime.runtime.engine.clone(), 30 * DAY);
    let owner = [OWNER.to_owned()];
    let due = |at: i64| -> Vec<String> {
        scheduler
            .due_now(&owner, at)
            .into_iter()
            .map(|watch| watch.subscription_id)
            .collect()
    };
    let pass = |at: i64, changed_at: i64| -> Vec<String> {
        c.lists_issue(changed_at);
        let outcomes = scheduler.run_pass(&owner, at);
        outcomes
            .into_iter()
            .map(|outcome| {
                assert!(
                    matches!(outcome.cycle, plexus_core::PollCycle::Completed { .. }),
                    "{outcome:?}"
                );
                outcome.subscription_id
            })
            .collect()
    };
    assert_eq!(due(start), std::slice::from_ref(&whole));
    // The watch that nobody polls is neither work nor late.
    assert_eq!(
        c.f.store.active_subscription_schedule().unwrap(),
        Some((1, 300))
    );

    assert_eq!(pass(start, start + 60_000), std::slice::from_ref(&whole));
    let notices = c.f.store.drain_event_outbox(10).unwrap();
    assert_eq!(notices.len(), 1);
    let body: Value = serde_json::from_str(notices[0].envelope_v2.as_deref().unwrap()).unwrap();
    assert_eq!(body["actor_logins"], json!(["octocat"]), "{body}");
    assert!(c.reads("lin", "flow-lin", &notices[0].event_key).await);

    // Hours later there is still nothing to do for it.
    let later = start + DAY / 2;
    assert_eq!(due(later), std::slice::from_ref(&whole));
    assert!(c
        .f
        .store
        .suspend(OWNER, &whole, "circuit_breaker_vendor_failures")
        .unwrap());
    assert_eq!(due(later), std::slice::from_ref(&single));
    assert_eq!(
        c.f.store.active_subscription_schedule().unwrap(),
        Some((1, 900))
    );
    // It reads the change that is already told, which gives no second notice.
    assert_eq!(pass(later, start + 60_000), std::slice::from_ref(&single));
    assert_eq!(c.f.store.drain_event_outbox(10).unwrap(), notices);
    assert_eq!(pass(later + DAY / 24, start + 120_000), [single]);
    let mut next = c.f.store.drain_event_outbox(10).unwrap();
    next.retain(|notice| notice.event_key != notices[0].event_key);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].headers.project.as_deref(), Some("project-1"));
    assert!(c.reads("lin", "flow-lin", &next[0].event_key).await);
}

/// CortexKit's GitHub app has no poll that could make up for lost events. And a
/// watch of another kind reads something else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neither_the_app_nor_another_kind_replaces_the_poll_of_a_flows_watch() {
    let c = Computer::new();
    c.connect_app();
    let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let pulls = c.f.watch_whole(
        "conn-github-prs",
        "list_pull_requests",
        0,
        "outside",
        "repo",
    );
    let scheduler = plexus_core::Scheduler::new(c.f.runtime.runtime.engine.clone(), 30 * DAY);
    let mut due: Vec<_> = scheduler
        .due_now(&[OWNER.to_owned()], plexus_core::now_ms())
        .into_iter()
        .map(|watch| watch.subscription_id)
        .collect();
    due.sort();
    let mut expected = [c.outside_subscription(), pulls];
    expected.sort();
    assert_eq!(due, expected);
}

/// Failures from before stay on a watch that nobody polls any more. Health
/// mustn't go on naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_watch_that_is_not_polled_is_not_reported_as_failing() {
    let c = Computer::new();
    let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    c.sql()
        .execute_batch(
            "INSERT INTO github_key_connections VALUES ('conn-github','live',1);
             UPDATE trigger_subscriptions SET consecutive_vendor_failures=4",
        )
        .unwrap();
    let failing = || c.f.store.failing_watches().unwrap();
    assert_eq!(failing(), [("list_issues".to_owned(), REPO.to_owned())]);
    let whole = c.f.watch_whole(ISSUES, "list_issues", 0, "outside", "repo");
    assert!(failing().is_empty());
    assert!(c.f.store.unsubscribe(OWNER, &whole).unwrap());
    assert_eq!(failing().len(), 1);
}

/// The project's watch can stop for a while and go on later, so that both watches
/// read a change. Whichever reads it first, there is one notice of it, which
/// reaches both and names the project and the Fonso whose bot is bound. What
/// happened before the flow asked stays unread for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_two_watches_read_is_told_once_to_both() {
    for flow_first in [true, false] {
        let c = Computer::new();
        crate::events_get_tests::seed_agent_binding(c.f.scratch.path(), "ada", REPO);
        let start = plexus_core::now_ms();
        let before = start - 10_000;
        let whole =
            c.f.watch_whole(ISSUES, "list_issues", start - 60_000, "outside", "repo");
        assert_eq!(c.poll(&whole, before), 1);
        let old = c.f.store.drain_event_outbox(10).unwrap().pop().unwrap();

        let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        let single = c.outside_subscription();
        assert_eq!(
            c.poll(&single, before),
            0,
            "the first look brings nothing old"
        );
        assert!(!c.reads("lin", "flow-lin", &old.event_key).await);

        let mut polls = [&single, &whole];
        if !flow_first {
            polls.reverse();
        }
        for watch in polls {
            assert_eq!(c.poll(watch, start + 60_000), 1);
        }
        let mut notices = c.f.store.drain_event_outbox(10).unwrap();
        notices.retain(|notice| notice.event_key != old.event_key);
        assert_eq!(notices.len(), 1, "flow first: {flow_first}");
        let notice = &notices[0];
        let first = if flow_first { &single } else { &whole };
        assert_eq!(&notice.subscription_id, first);
        assert_eq!(notice.headers.project.as_deref(), Some("project-1"));
        assert_eq!(notice.headers.repo, REPO);
        assert_eq!(notice.notice_agent.as_deref(), Some("ada"));
        for (agent, flow, visible) in [
            // It has no bot and reads by its project.
            ("agent-x", "flow-x", true),
            ("lin", "flow-lin", true),
            ("lin", "flow-other", false),
            ("kim", "flow-kim", false),
        ] {
            assert_eq!(
                c.reads(agent, flow, &notice.event_key).await,
                visible,
                "{agent} {flow}, flow first: {flow_first}"
            );
        }
        assert_eq!(c.count("trigger_events WHERE kind='gap'"), 0);
    }
}
