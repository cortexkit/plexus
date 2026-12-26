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
                "DELETE FROM call_grants WHERE connection_id LIKE 'conn-github%';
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
                     VALUES (101,'Outside/Repo','project-1','github-app:101',1,NULL)",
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

    /// Poll one watch. GitHub lists issue 7, last changed at `updated_at_ms`.
    fn poll(&self, subscription: &str, updated_at_ms: i64) -> usize {
        let issue = json!({"number":7,"title":"watched","updated_at":iso_time(updated_at_ms),
            "created_at":iso_time(updated_at_ms - DAY)});
        self.f.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[issue]})),
        );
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

/// Without an answer of Agents and Projects nobody knows whether the Fonso
/// hears of the repository anyway. The flow asks again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_nothing_is_promised_and_nothing_is_created() {
    for whose in ["projects", "folders"] {
        let c = Computer::new();
        let set_down = |down| match whose {
            "projects" => c.fleet.set_down(down),
            _ => c.folders.set_down(down),
        };
        set_down(true);
        let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
        assert_eq!(
            reply,
            json!({"error":{
                "code": "agent_projects_unavailable",
                "message": "could not check which projects this Fonso belongs to; try again later",
                "transmission": "not_sent",
                "retryable": true,
            }}),
            "{whose}"
        );
        assert!(c.f.mock.requests().is_empty());
        for table in ["trigger_subscriptions", "github_outside_watches"] {
            assert_eq!(c.count(table), 0, "{whose}: {table}");
        }
        set_down(false);
        let reply = c.ensure("lin", ensure(REPO, 7, tomorrow())).await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        assert_eq!(c.audited(), ["agent_projects_unavailable", "outside"]);
    }
}

/// The project polls the whole repository, and a flow of another project
/// follows one of its issues. Whichever poll reads a change first, there is one
/// notice of it, which reaches both and names the project and the Fonso whose
/// bot is bound. What happened before the flow asked stays unread for it.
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
