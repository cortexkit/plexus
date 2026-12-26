use super::*;
use crate::events_get_projects_tests::Fleet;
use crate::github_repository_coverage::tests::Folders;
use plexus_core::{
    agent_projects::AgentProjects, repository_ownership::EntorhinalRepositoryRegistry,
    CatalogActionInput, GrantInput,
};

#[path = "github_watch_promise_tests.rs"]
mod promise_tests;

const TOOL: &str = "github_watch";
const DAY: i64 = 86_400_000;
const ACTIONS: &str = "conn-github-actions";
const ISSUES: &str = "conn-github";
const OWNER: &str = "direct";
const BASAL: &str = "reserved:basal";

pub(crate) struct Fixture {
    pub(crate) runtime: Arc<ModuleState>,
    pub(crate) store: Arc<PlexusStore>,
    pub(crate) mock: Arc<MockTransport>,
    pub(crate) scratch: Scratch,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let (runtime, store, mock, scratch) = job_log_tests::actions_runtime();
        let source =
            subc_jsonc::jsonc_to_json(include_str!("../../../catalog/github.jsonc")).unwrap();
        let github = ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &github).unwrap();
        fixture_connection(&store, ISSUES, &["list_issues", "issue_read"]);
        fixture_connection(
            &store,
            "conn-github-prs",
            &["list_pull_requests", "pull_request_read"],
        );
        fixture_connection(&store, "conn-github-releases", &["get_latest_release"]);
        for principal in [OWNER, BASAL] {
            fixture_grant(&store, ACTIONS, principal, &["get_repository"]);
        }
        mock.set_response_for_method(
            "get_repository",
            "",
            MockResponse::Success(json!({"private":false,"id":101})),
        );
        mock.set_response_for_method(
            "issue_read",
            "get",
            MockResponse::Success(json!({"number":7})),
        );
        mock.set_response_for_method(
            "get_latest_release",
            "",
            MockResponse::Success(json!({"tag_name":"v1","id":19})),
        );
        Self {
            runtime,
            store,
            mock,
            scratch,
        }
    }

    /// Agents and Projects place Ada and `agent-x` in `project-1`, Lin and Kim
    /// in `project-2`, and list these folders as `(project, owner, name)`.
    /// Before this, no Fonso is in a project.
    fn place(&mut self, folders: &[(&str, &str, &str)]) -> (Arc<Fleet>, Arc<Folders>) {
        let fleet = Fleet::of(&[
            ("ada", "head", "project-1", "workspace-1"),
            ("agent-x", "hiree", "project-1", "workspace-1"),
            ("lin", "head", "project-2", "workspace-1"),
            ("kim", "hiree", "project-2", "workspace-1"),
        ]);
        let folders = Folders::of(folders);
        let runtime = &mut Arc::get_mut(&mut self.runtime).unwrap().runtime;
        runtime.agent_projects = AgentProjects::new(Some(fleet.clone()));
        runtime.repository_registry =
            Some(Arc::new(EntorhinalRepositoryRegistry::new(folders.clone())));
        (fleet, folders)
    }

    /// The ordinary watch of a whole repository, which belongs to `project-1`.
    /// It knows what happened up to `since_ms`.
    fn watch_whole(
        &self,
        connection: &str,
        action: &str,
        since_ms: i64,
        owner: &str,
        repo: &str,
    ) -> String {
        let id = self
            .store
            .subscribe_with_cursor_state(
                OWNER,
                connection,
                action,
                300,
                &json!({"watermark_ms":since_ms}),
                &json!({"owner":owner,"repo":repo}),
            )
            .unwrap()
            .unwrap()
            .subscription_id;
        assert!(self
            .store
            .set_subscription_project(OWNER, &id, Some("project-1"))
            .unwrap());
        // The poll needs GitHub's number of the repository.
        rusqlite::Connection::open(self.scratch.as_ref() as &Path)
            .unwrap()
            .execute(
                "INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms,resolved_at_ms)
                 VALUES (?1,101,1,1)",
                [format!("{owner}/{repo}")],
            )
            .unwrap();
        id
    }

    async fn call(&self, name: &str, args: Value, flow: &str, agent: Option<&str>) -> Value {
        let stamp = subc_protocol::scope::ScopeStamp::new(
            Principal::Reserved {
                module_id: "basal".into(),
            },
            flow,
            1,
            subc_protocol::scope::ScopeKind::Head,
        )
        .with_attributes(
            subc_protocol::scope::ScopeAttributes::new()
                .with_agent_id(agent.map(str::to_owned))
                .with_flow_id(Some(flow.into())),
        )
        .with_owner_authorized(true);
        send_facade_frame(self.runtime.clone(), name, args, "basal", Some(stamp)).await
    }

    pub(crate) async fn watch(&self, args: Value, flow: &str, agent: Option<&str>) -> Value {
        self.call(TOOL, args, flow, agent).await
    }

    fn set_watch_created_at(&self, flow: &str, at_ms: i64) {
        let db = rusqlite::Connection::open(self.scratch.as_ref() as &Path).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE github_outside_watches SET created_at_ms=?1 WHERE flow_id=?2",
                rusqlite::params![at_ms, flow],
            )
            .unwrap(),
            1
        );
    }
}

fn fixture_connection(store: &PlexusStore, connection: &str, actions: &[&str]) {
    store
        .insert_connection(OWNER, connection, "github", "pending", &json!({}))
        .unwrap();
    let ticket = store
        .create_binding_ticket(OWNER, connection, b"test:github")
        .unwrap();
    store
        .connect_with_ticket(OWNER, &ticket.ticket_id)
        .unwrap()
        .unwrap();
    for action in actions {
        let schema = json!({"type":"object","properties":{
            "owner":{"type":"string"},"repo":{"type":"string"},"since":{"type":"string"},
            "orderBy":{"type":"string"},"direction":{"type":"string"},"perPage":{"type":"integer"},"page":{"type":"integer"},
            "after":{"type":"string"},"sort":{"type":"string"},"state":{"type":"string"},
            "method":{"type":"string"},"issue_number":{"type":"integer"},"pullNumber":{"type":"integer"}
        },"required":["owner","repo"]});
        store
            .upsert_catalog_action(&CatalogActionInput {
                principal: OWNER.into(),
                connection_id: connection.into(),
                name: (*action).into(),
                title: None,
                schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
                schema,
                risk: "read".into(),
                severity: "S1".into(),
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
                ask_first: false,
            })
            .unwrap();
    }
    for principal in [OWNER, BASAL] {
        fixture_grant(store, connection, principal, actions);
    }
}

fn fixture_grant(store: &PlexusStore, connection: &str, grantee: &str, actions: &[&str]) {
    store
        .insert_grant(&GrantInput {
            grant_id: format!("{connection}-{grantee}"),
            principal: OWNER.into(),
            connection_id: connection.into(),
            grantee_principal: grantee.into(),
            risk_ceiling: "read".into(),
            action_selectors: actions.iter().map(|s| (*s).into()).collect(),
            authority_kind: "poll".into(),
            expires_at: None,
        })
        .unwrap();
}

pub(crate) fn ensure(repository: &str, number: i64, expires_at_ms: i64) -> Value {
    json!({"action":"ensure","repository":repository,"kind":"issue","number":number,"expires_at_ms":expires_at_ms})
}

pub(crate) fn iso_time(millis: i64) -> String {
    chrono::DateTime::from_timestamp_millis(millis)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn refused(reply: &Value, code: &str) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert_eq!(reply["error"]["transmission"], "not_sent", "{reply}");
    assert_eq!(reply["error"]["retryable"], false, "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_repo_is_refused_before_item_read() {
    let f = Fixture::new();
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":true,"id":101})),
    );
    let reply = f
        .watch(
            ensure("outside/repo", 7, plexus_core::now_ms() + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    refused(&reply, "repository_not_public");
    let sent = f.mock.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].action, "get_repository");
    assert!(f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expiry_cap_applies_only_without_active_watch_of_same_kind() {
    let mut f = Fixture::new();
    f.place(&[("project-1", "outside", "repo")]);
    f.watch_whole(ISSUES, "list_issues", 0, "outside", "repo");
    let expiry = plexus_core::now_ms() + 90 * DAY;
    let reply = f
        .watch(ensure("Outside/Repo", 7, expiry), "flow-a", Some("agent-x"))
        .await;
    assert_eq!(
        reply,
        json!({"result":{"watch":"existing","repository":"outside/repo","kind":"issue","number":7,"expires_at_ms":null}})
    );
    let mut release = json!({"action":"ensure","repository":"outside/repo","kind":"release","expires_at_ms":expiry});
    refused(
        &f.watch(release.clone(), "flow-a", Some("agent-x")).await,
        "invalid_request",
    );
    assert!(f.mock.requests().is_empty());
    release["expires_at_ms"] = json!(plexus_core::now_ms() + 30 * DAY);
    assert_eq!(
        f.watch(release, "flow-a", Some("agent-x")).await["result"]["watch"],
        "outside"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caps_count_active_rows_per_agent_and_globally() {
    let f = Fixture::new();
    let expiry = plexus_core::now_ms() + DAY;
    for agent in 0..5 {
        for n in 0..5 {
            let reply = f
                .watch(
                    ensure("outside/repo", 7, expiry),
                    &format!("flow-{agent}-{n}"),
                    Some(&format!("agent-{agent}")),
                )
                .await;
            assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        }
        refused(
            &f.watch(
                ensure("outside/repo", 7, expiry),
                "extra",
                Some(&format!("agent-{agent}")),
            )
            .await,
            "outside_watch_limit",
        );
    }
    refused(
        &f.watch(
            ensure("outside/repo", 7, expiry),
            "extra",
            Some("agent-other"),
        )
        .await,
        "outside_watch_limit",
    );
    assert_eq!(
        f.store.list_subscriptions(OWNER, None, None).unwrap().len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensures_are_idempotent_and_end_retires_only_the_last_subscription() {
    let f = Fixture::new();
    let expiry = plexus_core::now_ms() + DAY;
    let first = f
        .watch(ensure("Outside/Repo", 7, expiry), "flow-a", Some("agent-x"))
        .await;
    assert_eq!(
        first,
        json!({"result":{"watch":"outside","repository":"outside/repo","kind":"issue","number":7,"expires_at_ms":expiry}})
    );
    let retry = f
        .watch(
            ensure("outside/repo", 7, expiry + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(first, retry);
    assert_eq!(
        f.watch(ensure("outside/repo", 7, expiry), "flow-b", Some("agent-x"))
            .await,
        first
    );
    let subs = f.store.list_subscriptions(OWNER, None, None).unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].cadence_s, 900);
    assert_eq!(subs[0].cursor_kind, "ordered_timestamp");
    assert!(subs[0].project_id.is_none());
    let end = json!({"action":"end","repository":"outside/repo","kind":"issue","number":7});
    assert_eq!(
        f.watch(end.clone(), "flow-a", Some("agent-x")).await,
        json!({"result":{"ended":true}})
    );
    assert_eq!(
        f.watch(end.clone(), "flow-a", Some("agent-x")).await,
        json!({"result":{"ended":false}})
    );
    assert_eq!(
        f.store
            .subscription(OWNER, &subs[0].subscription_id)
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(
        f.watch(end, "flow-b", Some("agent-x")).await,
        json!({"result":{"ended":true}})
    );
    assert_eq!(
        f.store
            .subscription(OWNER, &subs[0].subscription_id)
            .unwrap()
            .unwrap()
            .status,
        "retired"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poll_and_events_get_reach_only_the_watched_item_for_the_same_flow() {
    let f = Fixture::new();
    let before_watch = plexus_core::now_ms();
    let expiry = before_watch + DAY;
    let watch = f
        .watch(ensure("outside/repo", 7, expiry), "flow-a", Some("agent-x"))
        .await;
    assert_eq!(watch["result"]["watch"], "outside", "{watch}");
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let created = iso_time(before_watch - DAY);
    let old = iso_time(before_watch - 1_000);
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[
            {"number":7,"updated_at":old,"created_at":created,"title":"watched"}
        ]})),
    );
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    let first = poller.poll_once(OWNER, &sub.subscription_id);
    assert!(
        matches!(first, plexus_core::PollCycle::Completed { inserted: 0, .. }),
        "the first poll must not publish pre-existing issue activity: {first:?}"
    );
    assert!(f.store.drain_event_outbox(10).unwrap().is_empty());
    let updated = iso_time(plexus_core::now_ms() + 1_000);
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[
            {"number":7,"updated_at":updated,"created_at":created,"title":"watched"},
            {"number":8,"updated_at":updated,"created_at":created,"title":"unwatched"}
        ]})),
    );
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed { inserted: 1, .. }
    ));
    let events = f.store.drain_event_outbox(10).unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(
        serde_json::from_str::<Value>(&event.body).unwrap()["number"],
        7
    );
    for version in [1, 2] {
        let args = json!({"event_key":event.event_key,"event_name":"github_issue_changed","version":version});
        let visible = f
            .call(
                manifest::EVENTS_GET_TOOL,
                args.clone(),
                "flow-a",
                Some("agent-x"),
            )
            .await;
        assert!(visible.get("result").is_some(), "{visible}");
        let not_visible = f
            .call(manifest::EVENTS_GET_TOOL, args, "flow-b", Some("agent-x"))
            .await;
        assert_eq!(
            not_visible["error"]["code"], "event_not_visible",
            "{not_visible}"
        );
    }
    f.watch(
        json!({"action":"end","repository":"outside/repo","kind":"issue","number":7}),
        "flow-a",
        Some("agent-x"),
    )
    .await;
    let args = json!({"event_key":event.event_key,"event_name":"github_issue_changed","version":2});
    let ended = f
        .call(manifest::EVENTS_GET_TOOL, args, "flow-a", Some("agent-x"))
        .await;
    assert_eq!(ended["error"]["code"], "event_not_visible", "{ended}");
}

/// A flow follows an issue, and later the repository becomes a project's. Both
/// watches read the issue then, and the first one makes its only notice. A
/// connection whose tools couldn't be listed is still polled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_only_notice_of_an_item_reaches_the_project_and_the_flow_in_either_order() {
    use plexus_core::storage::event_outbox::{EventLookupOutcome, EventReader};
    for (flow_first, listed) in [(true, true), (false, true), (true, false)] {
        let f = Fixture::new();
        let start = plexus_core::now_ms();
        let reply = f
            .watch(
                ensure("outside/repo", 7, start + DAY),
                "flow-a",
                Some("agent-x"),
            )
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        let single = f
            .store
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .pop()
            .unwrap()
            .subscription_id;
        let whole = f
            .store
            .subscribe_with_cursor_state(
                OWNER,
                ISSUES,
                "list_issues",
                300,
                &json!({"watermark_ms":start}),
                &json!({"owner":"outside","repo":"repo"}),
            )
            .unwrap()
            .unwrap()
            .subscription_id;
        assert!(f
            .store
            .set_subscription_project(OWNER, &whole, Some("project-1"))
            .unwrap());
        rusqlite::Connection::open(f.scratch.as_ref() as &Path)
            .unwrap()
            .execute(
                "INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms,resolved_at_ms)
                 VALUES ('outside/repo',101,?1,?1)",
                [start],
            )
            .unwrap();
        let issue = |number: i64| json!({"number":number,"created_at":iso_time(start - DAY),"updated_at":iso_time(start + 60_000)});
        f.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[issue(7), issue(8)]})),
        );
        if !listed {
            let health = json!({"reason": "catalog_refresh_failed"});
            f.store
                .set_connection_health(OWNER, ISSUES, "degraded", &health)
                .unwrap();
        }
        let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
        let mut polls = [(&single, 1), (&whole, 2)];
        if !flow_first {
            polls.reverse();
        }
        for (watch, read) in polls {
            assert_eq!(
                poller.poll_once(OWNER, watch),
                plexus_core::PollCycle::Completed {
                    inserted: read,
                    duplicates: 0
                }
            );
        }

        let notices = f.store.drain_event_outbox(10).unwrap();
        assert_eq!(notices.len(), 2, "flow first: {flow_first}, {listed}");
        let found = |key: &str, agent: &str, flow: &str, project: &str| {
            let projects = std::collections::BTreeSet::from([project.to_owned()]);
            let reader = EventReader::AgentFlow {
                agent_id: agent,
                flow_id: flow,
                projects: Some(&projects),
            };
            let outcome = f
                .store
                .event_by_key_version(key, reader, plexus_core::now_ms(), 2)
                .unwrap();
            matches!(outcome, EventLookupOutcome::Found(_))
        };
        for notice in notices {
            let body: Value = serde_json::from_str(&notice.body).unwrap();
            let case = format!(
                "issue {}, flow first: {flow_first}, tools listed: {listed}",
                body["number"]
            );
            assert_eq!(
                notice.headers.project.as_deref(),
                Some("project-1"),
                "{case}"
            );
            let key = &notice.event_key;
            assert!(
                found(key, "agent-of-1", "other-flow", "project-1"),
                "{case}"
            );
            assert!(
                !found(key, "agent-of-2", "other-flow", "project-2"),
                "{case}"
            );
            // The flow still reads only what it follows.
            assert_eq!(
                found(key, "agent-x", "flow-a", "project-2"),
                body["number"] == 7,
                "{case}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_outside_issue_poll_starts_near_creation_and_inserts_new_activity() {
    let f = Fixture::new();
    let reply = f
        .watch(
            ensure("outside/repo", 7, plexus_core::now_ms() + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let creation_second = sub.created_at_ms.div_euclid(1_000) * 1_000;
    let old = iso_time(sub.created_at_ms - DAY);
    let updated = iso_time(creation_second + 1_000);
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[
            {"number":7,"created_at":old,"updated_at":updated}
        ]})),
    );

    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert_eq!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed {
            inserted: 1,
            duplicates: 0
        }
    );
    let requests = f.mock.requests();
    let reads: Vec<_> = requests
        .iter()
        .filter(|r| r.action == "list_issues")
        .collect();
    assert_eq!(reads.len(), 1);
    assert!(reads[0].args.get("after").is_none());
    let since = reads[0].args["since"]
        .as_str()
        .expect("first issue poll is time-bounded");
    let since_ms = chrono::DateTime::parse_from_rfc3339(since)
        .unwrap()
        .timestamp_millis();
    assert_eq!(
        since_ms,
        sub.created_at_ms - 60_000,
        "preserve the initial lookback"
    );
    assert!(
        since_ms < creation_second,
        "include the creation second even with exclusive since"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outside_issue_history_balances_the_ledger_and_resumes_after_filtered_pages() {
    const CHILD: &str = "PLEXUS_OUTSIDE_ISSUE_LEDGER_CHILD";
    // Poll counters are process-wide; isolate the fixture from other tests.
    if std::env::var_os(CHILD).is_none() {
        crate::bounded::child_test_output(
            concat!(
                "github_read_frame_tests::github_watch_tests::",
                "outside_issue_history_balances_the_ledger_and_resumes_after_filtered_pages"
            ),
            &[(CHILD, "1")],
            "outside issue poll ledger child",
        );
        return;
    }

    let f = Fixture::new();
    let reply = f
        .watch(
            ensure("outside/repo", 7, plexus_core::now_ms() + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    // Recreate a subscription stored before new watches were seeded.
    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE trigger_subscriptions SET cursor_state='{}' WHERE subscription_id=?1",
            [&sub.subscription_id]
        )
        .unwrap(),
        1
    );

    let historical = sub.created_at_ms - DAY;
    let mut pages: Vec<_> = (0..5)
        .map(|page| {
            let issues: Vec<_> = (page * 30 + 1..=page * 30 + 30)
                .map(|number| json!({"number":number,"updated_at":iso_time(historical + number * 1_000)}))
                .collect();
            MockResponse::Success(json!({"issues":issues,"pageInfo":{"endCursor":format!("page-{page}")}}))
        })
        .collect();
    pages.push(MockResponse::Success(json!({"issues":[
        {"number":7,"created_at":iso_time(historical),"updated_at":iso_time(sub.created_at_ms + 1_000)}
    ]})));
    f.mock
        .set_response_sequence_for_method("list_issues", "", pages);

    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert_eq!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed {
            inserted: 0,
            duplicates: 0
        }
    );
    let metrics = plexus_core::poller::poll_accounting_metrics();
    assert_eq!(metrics["itemsExamined"], 150);
    assert_eq!(metrics["eventsInserted"], 0);
    assert_eq!(metrics["droppedByReason"]["outsideWatchFiltered"], 150);
    assert_eq!(metrics["identityViolations"], 0);
    let advanced = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(advanced.cursor_state["watermark_ms"], historical + 150_000);
    assert_eq!(
        advanced.cursor_state["page_resume"],
        json!({"after":"page-4"})
    );

    assert_eq!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed {
            inserted: 1,
            duplicates: 0
        }
    );
    let requests = f.mock.requests();
    let reads: Vec<_> = requests
        .iter()
        .filter(|r| r.action == "list_issues")
        .collect();
    assert_eq!(reads.len(), 6);
    assert_eq!(reads[5].args["after"], "page-4");
    assert!(
        reads[5].args.get("since").is_none(),
        "a continuation must keep the original filter"
    );
    assert_eq!(
        plexus_core::poller::poll_accounting_metrics()["itemsExamined"],
        151
    );
}

/// The flow made its watch while the clock was a day fast. What happens to the
/// item after the next poll counts, not only what happens after tomorrow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_watch_made_with_a_fast_clock_starts_with_the_next_poll() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let reply = f
        .watch(
            ensure("outside/repo", 7, now + 3 * DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    f.set_watch_created_at("flow-a", now + DAY);
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    for (issues, read) in [
        (json!([]), 0),
        (
            json!([{"number":7,"updated_at":iso_time(now + 300_000),"created_at":iso_time(now - DAY)}]),
            1,
        ),
    ] {
        f.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":issues})),
        );
        assert_eq!(
            poller.poll_once(OWNER, &sub.subscription_id),
            plexus_core::PollCycle::Completed {
                inserted: read,
                duplicates: 0
            }
        );
    }
    let event = f.store.drain_event_outbox(10).unwrap().pop().unwrap();
    let args = json!({"event_key":event.event_key,"event_name":event.event_name,"version":2});
    let visible = f
        .call(manifest::EVENTS_GET_TOOL, args, "flow-a", Some("agent-x"))
        .await;
    assert!(visible.get("result").is_some(), "{visible}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joining_watch_ignores_activity_before_its_own_creation() {
    let f = Fixture::new();
    let before_join = plexus_core::now_ms();
    let expiry = before_join + DAY;
    let first = f
        .watch(ensure("outside/repo", 7, expiry), "flow-a", Some("agent-x"))
        .await;
    assert_eq!(first["result"]["watch"], "outside", "{first}");
    f.set_watch_created_at("flow-a", before_join - 60_000);
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    f.mock.set_response_for_method(
        "issue_read",
        "get",
        MockResponse::Success(json!({"number":8})),
    );
    let other = f
        .watch(ensure("outside/repo", 8, expiry), "flow-b", Some("agent-x"))
        .await;
    assert_eq!(other["result"]["watch"], "outside", "{other}");
    let subscriptions = f.store.list_subscriptions(OWNER, None, None).unwrap();
    assert_eq!(subscriptions.len(), 1);
    assert_eq!(subscriptions[0].cursor_state, sub.cursor_state);
    let created = iso_time(before_join - DAY);
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[
            {"number":8,"updated_at":iso_time(before_join - 30_000),"created_at":created}
        ]})),
    );
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    let first = poller.poll_once(OWNER, &sub.subscription_id);
    assert!(
        matches!(first, plexus_core::PollCycle::Completed { inserted: 0, .. }),
        "activity after the first watch but before the joining watch must not publish: {first:?}"
    );
    assert!(f.store.drain_event_outbox(10).unwrap().is_empty());
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[
            {"number":8,"updated_at":iso_time(plexus_core::now_ms() + 1_000),"created_at":created}
        ]})),
    );
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed { inserted: 1, .. }
    ));
    let events = f.store.drain_event_outbox(10).unwrap();
    assert_eq!(events.len(), 1);
    let other_event = &events[0];
    let args =
        json!({"event_key":other_event.event_key,"event_name":"github_issue_changed","version":2});
    let refusal = f
        .call(
            manifest::EVENTS_GET_TOOL,
            args.clone(),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(refusal["error"]["code"], "event_not_visible", "{refusal}");
    let allowed = f
        .call(
            manifest::EVENTS_GET_TOOL,
            args.clone(),
            "flow-b",
            Some("agent-x"),
        )
        .await;
    assert!(allowed.get("result").is_some(), "{allowed}");

    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    db.execute(
        "UPDATE github_outside_watches SET last_public_check_at_ms=?1",
        [before_join - DAY],
    )
    .unwrap();
    let pending = f
        .call(
            manifest::EVENTS_GET_TOOL,
            args.clone(),
            "flow-b",
            Some("agent-x"),
        )
        .await;
    let sample: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/events-get-v1/public-check-pending.json"
    ))
    .unwrap();
    assert_eq!(pending["error"], sample["error"]);
    let other = f
        .call(
            manifest::EVENTS_GET_TOOL,
            args.clone(),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(other["error"]["code"], "event_not_visible");
    let mut unknown = args;
    unknown["event_key"] = json!("0".repeat(64));
    let absent = f
        .call(
            manifest::EVENTS_GET_TOOL,
            unknown,
            "flow-b",
            Some("agent-x"),
        )
        .await;
    assert_eq!(absent["error"]["code"], "event_not_visible");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_item_watch_reads_only_activity_after_its_own_creation() {
    let f = Fixture::new();
    let before_join = plexus_core::now_ms();
    let expiry = before_join + DAY;
    for flow in ["flow-a", "flow-b"] {
        let reply = f
            .watch(ensure("outside/repo", 7, expiry), flow, Some("agent-x"))
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    }
    f.set_watch_created_at("flow-a", before_join - 60_000);
    let subs = f.store.list_subscriptions(OWNER, None, None).unwrap();
    assert_eq!(1, subs.len());
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    for (activity, new_watch_visible) in [
        (before_join - 30_000, false),
        (plexus_core::now_ms() + 1_000, true),
    ] {
        f.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[
                {"number":7,"updated_at":iso_time(activity),"created_at":iso_time(before_join-DAY)}
            ]})),
        );
        let cycle = poller.poll_once(OWNER, &subs[0].subscription_id);
        assert!(
            matches!(cycle, plexus_core::PollCycle::Completed { inserted: 1, .. }),
            "the older watch is owed both changes: {cycle:?}"
        );
        let events = f.store.drain_event_outbox_version(10, 2).unwrap();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        let args = json!({"event_key":event.event_key,"event_name":event.event_name,"version":2});
        for (flow, visible) in [("flow-a", true), ("flow-b", new_watch_visible)] {
            let reply = f
                .call(
                    manifest::EVENTS_GET_TOOL,
                    args.clone(),
                    flow,
                    Some("agent-x"),
                )
                .await;
            if visible {
                assert!(reply.get("result").is_some(), "{flow}: {reply}");
            } else {
                assert_eq!(
                    reply["error"]["code"], "event_not_visible",
                    "{flow}: {reply}"
                );
            }
        }
        assert!(f
            .store
            .mark_event_version_published(&event.event_key, 2, plexus_core::now_ms())
            .unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_watch_ignores_tags_published_before_creation() {
    let f = Fixture::new();
    let before_watch = plexus_core::now_ms();
    let release = |tag, id, at_ms| {
        f.mock.set_response_for_method(
            "get_latest_release",
            "",
            MockResponse::Success(json!({"tag_name":tag,"id":id,"published_at":iso_time(at_ms)})),
        );
    };
    release("v2", 20, before_watch - DAY);
    let watch = f
        .watch(
            json!({"action":"ensure","repository":"outside/repo","kind":"release","expires_at_ms":before_watch+DAY}),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(watch["result"]["watch"], "outside", "{watch}");
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    // GitHub can fall back to an older release when the latest is removed.
    release("v1", 19, before_watch - 2 * DAY);
    let first = poller.poll_once(OWNER, &sub.subscription_id);
    assert!(
        matches!(first, plexus_core::PollCycle::Completed { inserted: 0, .. }),
        "a change in the latest tag is not a new publication: {first:?}"
    );
    assert!(f.store.drain_event_outbox(10).unwrap().is_empty());
    release("v3", 21, plexus_core::now_ms() + 1_000);
    let later = poller.poll_once(OWNER, &sub.subscription_id);
    assert!(
        matches!(later, plexus_core::PollCycle::Completed { inserted: 1, .. }),
        "{later:?}"
    );
    let events = f.store.drain_event_outbox(10).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_name, "github_release_published");
    assert_eq!(
        serde_json::from_str::<Value>(&events[0].body).unwrap()["tag_name"],
        "v3"
    );
    let event = &events[0];
    let reply = f
        .call(
            manifest::EVENTS_GET_TOOL,
            json!({"event_key":event.event_key,"event_name":event.event_name,"version":2}),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert!(reply.get("result").is_some(), "{reply}");
}

/// Older programs labelled a flow's watch with the repository's project. Only
/// that label goes: a person may have set another one by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_watch_loses_a_project_that_nobody_chose() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let ensure_watch = || {
        f.watch(
            ensure("outside/repo", 7, now + DAY),
            "flow-a",
            Some("agent-x"),
        )
    };
    let label = |source: &str| {
        let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
        db.execute(
            "UPDATE trigger_subscriptions SET project_id='old',project_source=?1",
            [source],
        )
        .unwrap();
    };
    let project = || {
        let mut watches = f.store.list_subscriptions(OWNER, None, None).unwrap();
        assert_eq!(watches.len(), 1);
        watches.pop().unwrap().project_id
    };
    let housekeep = || {
        plexus_core::github_watch::housekeeping_at_for_test(&f.runtime.runtime.engine, now).unwrap()
    };

    ensure_watch().await;
    label("hand");
    housekeep();
    assert_eq!(project().as_deref(), Some("old"));
    label("entorhinal");
    housekeep();
    assert_eq!(project(), None);

    // The flow ends its watch and makes it again later. It is the same row.
    label("entorhinal");
    f.watch(
        json!({"action":"end","repository":"outside/repo","kind":"issue","number":7}),
        "flow-a",
        Some("agent-x"),
    )
    .await;
    let again = ensure_watch().await;
    assert_eq!(again["result"]["watch"], "outside", "{again}");
    assert_eq!(project(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inconclusive_public_check_pauses_then_resumes() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let reply = f
        .watch(
            ensure("outside/repo", 7, now + 2 * DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    let hour = DAY / 24;
    let set_public_check = |when| {
        db.execute("UPDATE github_outside_watches SET last_public_check_at_ms=?1,last_public_attempt_at_ms=?1", [when]).unwrap()
    };
    let set_public_attempt = |when| {
        db.execute(
            "UPDATE github_outside_watches SET last_public_attempt_at_ms=?1",
            [when],
        )
        .unwrap()
    };
    set_public_check(now - 2 * hour);
    let housekeep = |at| {
        plexus_core::github_watch::housekeeping_at_for_test(&f.runtime.runtime.engine, at).unwrap()
    };
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::VendorError {
            code: "http_503".into(),
            message: "transient".into(),
        },
    );
    housekeep(now);
    let requests = f.mock.requests().len();
    housekeep(now + hour / 2);
    assert_eq!(
        requests,
        f.mock.requests().len(),
        "rechecks are at least 50 minutes apart per repo"
    );
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert_eq!(sub.status, "active");
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::NotEligible { .. }
    ));
    assert_eq!(
        requests,
        f.mock.requests().len(),
        "a stale proof must prevent even a vendor poll"
    );
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":false,"id":101})),
    );
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[]})),
    );
    // Housekeeping takes an explicit clock, while the poll reads the wall clock.
    // Age the last attempt rather than date the new proof in the future.
    set_public_attempt(now - 50 * 60 * 1000 + 1);
    housekeep(now);
    assert_eq!(f.mock.requests().len(), requests);
    housekeep(now + 1);
    assert_eq!(f.mock.requests().len(), requests + 1);
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed { .. }
    ));

    // The computer was off for three days, and at its start GitHub can't be
    // reached yet. The flow asked for the watch once and won't ask again.
    set_public_check(now - 3 * DAY);
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::VendorError {
            code: "http_503".into(),
            message: "transient".into(),
        },
    );
    let status = || {
        let watch = f.store.subscription(OWNER, &sub.subscription_id);
        watch.unwrap().unwrap().status
    };
    housekeep(now);
    assert_eq!(status(), "active");
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::NotEligible { .. }
    ));
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":false,"id":101})),
    );
    set_public_attempt(now - 50 * 60 * 1000);
    housekeep(now);
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed { .. }
    ));
    housekeep(now + 2 * DAY);
    assert_eq!(status(), "retired", "its own time is over");
}

/// Catches a repository that became private and is still read for a flow,
/// because the last answer that said public was dated a day ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_check_from_the_future_is_made_again() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let made = f
        .watch(
            ensure("outside/repo", 7, now + 2 * DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(made["result"]["watch"], "outside", "{made}");
    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    db.execute(
        "UPDATE github_outside_watches SET last_public_check_at_ms=?1,last_public_attempt_at_ms=?1",
        [now + DAY],
    )
    .unwrap();
    let id = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap()
        .subscription_id;
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert!(matches!(
        poller.poll_once(OWNER, &id),
        plexus_core::PollCycle::NotEligible { .. }
    ));
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":true,"id":101})),
    );
    plexus_core::github_watch::housekeeping_at_for_test(&f.runtime.runtime.engine, now).unwrap();
    let watch = f.store.subscription(OWNER, &id).unwrap().unwrap();
    assert_eq!(watch.status, "retired");
}

/// Catches a flow that waits forever for an event, because its watch was
/// deleted while the clock was a day ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_watch_outlives_a_clock_that_was_a_day_ahead() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let ends = now + DAY / 2;
    let made = f
        .watch(ensure("outside/repo", 7, ends), "flow-a", Some("agent-x"))
        .await;
    assert_eq!(made["result"]["watch"], "outside", "{made}");
    let id = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap()
        .subscription_id;
    let status = || f.store.subscription(OWNER, &id).unwrap().unwrap().status;
    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    let kept = || -> i64 {
        db.query_row("SELECT COUNT(*) FROM github_outside_watches", [], |row| {
            row.get(0)
        })
        .unwrap()
    };
    let housekeep = |at| {
        plexus_core::github_watch::housekeeping_at_for_test(&f.runtime.runtime.engine, at).unwrap()
    };
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());

    housekeep(now + DAY);
    assert_eq!((status().as_str(), kept()), ("retired", 1));
    let requests = f.mock.requests().len();
    assert!(!matches!(
        poller.poll_once(OWNER, &id),
        plexus_core::PollCycle::Completed { .. }
    ));
    assert_eq!(f.mock.requests().len(), requests, "nobody polls it");

    housekeep(now);
    assert_eq!((status().as_str(), kept()), ("active", 1));
    f.mock.set_response_for_method(
        "list_issues",
        "",
        MockResponse::Success(json!({"issues":[]})),
    );
    assert!(matches!(
        poller.poll_once(OWNER, &id),
        plexus_core::PollCycle::Completed { .. }
    ));

    housekeep(ends + 2 * DAY - 1);
    assert_eq!((status().as_str(), kept()), ("retired", 1));
    housekeep(ends + 2 * DAY);
    assert_eq!((status().as_str(), kept()), ("retired", 0));
}

/// A public recheck the scheduler sends is named in its leg watch while it is
/// on the wire, so shutdown can report the wait; a stop raised meanwhile
/// starts no recheck of the next repository.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_recheck_on_the_wire_is_named_and_a_stop_starts_no_further_one() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    for (repository, flow) in [("outside/one", "flow-a"), ("outside/two", "flow-b")] {
        let reply = f
            .watch(ensure(repository, 7, now + 2 * DAY), flow, Some("agent-x"))
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    }
    // Both repositories' public proofs are two hours old, so both are due.
    let db = rusqlite::Connection::open(f.scratch.as_ref() as &Path).unwrap();
    db.execute(
        "UPDATE github_outside_watches SET last_public_check_at_ms=?1,last_public_attempt_at_ms=?1",
        [now - DAY / 12],
    )
    .unwrap();
    let checks = || {
        f.mock
            .requests()
            .iter()
            .filter(|request| request.action == "get_repository")
            .count()
    };
    let before = checks();
    let hold = f.mock.hold_action("get_repository");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scheduler = plexus_core::Scheduler::new(f.runtime.runtime.engine.clone(), DAY)
        .with_stop_flag(Arc::clone(&stop));
    let legs = scheduler.vendor_leg_watch();
    let pass = std::thread::spawn(move || scheduler.run_pass(&[], plexus_core::now_ms()));
    assert!(
        hold.wait_entered(crate::bounded::HANG_GUARD),
        "the scheduler must recheck a repository"
    );
    let leg = legs
        .current()
        .expect("the recheck is named while on the wire");
    assert_eq!(
        (
            leg.purpose.as_str(),
            leg.connection_id.as_str(),
            leg.action.as_str()
        ),
        ("outside watch public check", ACTIONS, "get_repository")
    );
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    // Release both, so housekeeping that ignores the stop rechecks the
    // second repository instead of hanging on the hold.
    hold.release(2);
    pass.join().expect("the pass ends");
    assert_eq!(legs.current(), None, "the leg clears when it ends");
    assert_eq!(checks() - before, 1, "no recheck starts after the stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_local_poll_grant_does_not_remove_the_fleet_attachment() {
    let f = Fixture::new();
    let now = plexus_core::now_ms();
    let reply = f
        .watch(
            ensure("outside/repo", 7, now + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    f.store
        .revoke_grant(OWNER, &format!("{ISSUES}-{BASAL}"))
        .unwrap();
    plexus_core::github_watch::housekeeping_at_for_test(&f.runtime.runtime.engine, now + 100)
        .unwrap();
    assert!(f
        .store
        .pending_fleet_watch_edits(10)
        .unwrap()
        .iter()
        .any(|edit| {
            edit.key.starts_with("a.")
                && serde_json::from_str::<Value>(&edit.body).unwrap()["kind"] == "attachment"
        }));
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert!(
        matches!(poller.poll_once(OWNER, &sub.subscription_id), plexus_core::PollCycle::NotEligible { ref reason } if reason == "outside_watch_grant_missing")
    );
    assert!(!f
        .mock
        .requests()
        .iter()
        .any(|request| request.action == "list_issues"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_basal_selector_refuses_before_any_vendor_read() {
    let f = Fixture::new();
    f.store
        .revoke_grant(OWNER, &format!("{ISSUES}-{BASAL}"))
        .unwrap();
    fixture_grant(&f.store, ISSUES, BASAL, &["list_issues"]);
    let reply = f
        .watch(
            ensure("outside/repo", 7, plexus_core::now_ms() + DAY),
            "flow-a",
            Some("agent-x"),
        )
        .await;
    refused(&reply, "grant_missing");
    assert!(f.mock.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_vectors_match_the_flow_handler() {
    use std::fmt::Write as _;

    let mut f = Fixture::new();
    f.place(&[("project-1", "fleet", "repo")]);
    let expiry = plexus_core::now_ms() + DAY;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let directory = fixtures.join("github-watch-v1.1");
    let regenerate = std::env::var("PLEXUS_REGENERATE_GITHUB_WATCH_FIXTURES").as_deref() == Ok("1");
    let pinned: Option<Vec<Value>> = (!regenerate).then(|| {
        serde_json::from_slice(&std::fs::read(directory.join("vectors.json")).unwrap()).unwrap()
    });
    let mut vectors = Vec::new();
    async fn capture(
        vectors: &mut Vec<Value>,
        f: &Fixture,
        case: &str,
        args: Value,
        agent: Option<&str>,
    ) {
        let reply = f.watch(args.clone(), "flow-a", agent).await;
        vectors.push(json!({"case":case,"request":{"name":TOOL,"arguments":args},"reply":reply}));
    }
    let outside = ensure("Outside/Repo", 7, expiry);
    capture(
        &mut vectors,
        &f,
        "ensure_outside",
        outside.clone(),
        Some("agent-x"),
    )
    .await;
    assert_eq!(
        vectors[0]["reply"]["result"]["watch"], "outside",
        "{}",
        vectors[0]
    );
    let sub = f
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    // Replay the sample's update relative to its recorded expiry so that the
    // timestamp and derived event key stay stable. The live call still requires
    // a future expiry; move the stored watch start to before the sample update.
    let sample_expiry = pinned.as_ref().map_or(expiry, |vectors| {
        vectors[0]["reply"]["result"]["expires_at_ms"]
            .as_i64()
            .unwrap()
    });
    let update_at = sample_expiry - DAY;
    f.set_watch_created_at("flow-a", update_at - 1_000);
    f.mock.set_response_for_method("list_issues", "", MockResponse::Success(json!({"issues":[
        {"number":7,"created_at":iso_time(update_at - 2 * DAY),"updated_at":iso_time(update_at),"title":"watched","state":"open"}
    ]})));
    let poller = plexus_core::Poller::new(f.runtime.runtime.engine.clone());
    assert!(matches!(
        poller.poll_once(OWNER, &sub.subscription_id),
        plexus_core::PollCycle::Completed { inserted: 1, .. }
    ));
    let event = f
        .store
        .drain_event_outbox_version(10, 2)
        .unwrap()
        .pop()
        .unwrap();
    assert!(f
        .store
        .mark_event_version_published(&event.event_key, 2, plexus_core::now_ms())
        .unwrap());
    let mut body: Value = serde_json::from_str(event.envelope_v2.as_deref().unwrap()).unwrap();
    assert!(body["observed_at"].is_string());
    capture(
        &mut vectors,
        &f,
        "end",
        json!({"action":"end","repository":"outside/repo","kind":"issue","number":7}),
        Some("agent-x"),
    )
    .await;

    f.watch_whole(ISSUES, "list_issues", 0, "fleet", "repo");
    capture(
        &mut vectors,
        &f,
        "ensure_existing",
        ensure("fleet/repo", 7, expiry),
        Some("agent-x"),
    )
    .await;
    capture(
        &mut vectors,
        &f,
        "invalid_request",
        ensure("outside/repo", 7, expiry + 31 * DAY),
        Some("agent-x"),
    )
    .await;
    capture(
        &mut vectors,
        &f,
        "agent_identity_required",
        outside.clone(),
        None,
    )
    .await;
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":true,"id":101})),
    );
    capture(
        &mut vectors,
        &f,
        "repository_not_public",
        outside.clone(),
        Some("agent-x"),
    )
    .await;
    f.mock.set_response_for_method(
        "get_repository",
        "",
        MockResponse::Success(json!({"private":false,"id":101})),
    );
    for code in ["http_404", "mcp_tool_error"] {
        f.mock.set_response_for_method(
            "issue_read",
            "get",
            MockResponse::VendorError {
                code: code.into(),
                message: "mock vendor failure".into(),
            },
        );
        let case = if code == "http_404" {
            "item_not_found"
        } else {
            "read_dispatch_failed"
        };
        capture(&mut vectors, &f, case, outside.clone(), Some("agent-x")).await;
    }
    f.mock.set_response_for_method(
        "issue_read",
        "get",
        MockResponse::Success(json!({"number":7})),
    );
    for n in 0..5 {
        let reply = f
            .watch(outside.clone(), &format!("cap-{n}"), Some("agent-x"))
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    }
    capture(
        &mut vectors,
        &f,
        "outside_watch_limit",
        outside.clone(),
        Some("agent-x"),
    )
    .await;
    f.store
        .revoke_grant(OWNER, &format!("{ISSUES}-{BASAL}"))
        .unwrap();
    capture(
        &mut vectors,
        &f,
        "grant_missing",
        outside.clone(),
        Some("agent-x"),
    )
    .await;
    let f = non_holder();
    capture(
        &mut vectors,
        &f,
        "ensure_on_standby",
        outside,
        Some("agent-x"),
    )
    .await;
    assert_eq!(
        vectors.last().unwrap()["reply"]["result"]["watch"],
        "outside"
    );
    for vector in &vectors {
        if vector["reply"].get("error").is_some() {
            assert_eq!(vector["reply"]["error"]["code"], vector["case"], "{vector}");
            assert_eq!(
                vector["reply"]["error"]["transmission"], "not_sent",
                "{vector}"
            );
        }
    }
    if let Some(pinned) = pinned {
        // Real calls require a future expiry. Compare the live value to the
        // request, then substitute the recorded clock for the byte comparison.
        assert_eq!(vectors[0]["reply"]["result"]["expires_at_ms"], expiry);
        for (sample, pin) in vectors.iter_mut().zip(&pinned) {
            if sample["request"]["arguments"]
                .get("expires_at_ms")
                .is_some()
            {
                sample["request"]["arguments"]["expires_at_ms"] =
                    pin["request"]["arguments"]["expires_at_ms"].clone();
            }
            if sample["reply"]["result"]["expires_at_ms"].is_number() {
                assert_eq!(sample["reply"]["result"]["expires_at_ms"], expiry);
                sample["reply"]["result"]["expires_at_ms"] =
                    pin["request"]["arguments"]["expires_at_ms"].clone();
            }
        }
        let pinned_body: Value =
            serde_json::from_slice(&std::fs::read(directory.join("event-v2.json")).unwrap())
                .unwrap();
        body["observed_at"] = pinned_body["observed_at"].clone();
    }
    let mut sums = String::new();
    for (name, value) in [("event-v2.json", body), ("vectors.json", json!(vectors))] {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        writeln!(
            sums,
            "{}  {name}",
            plexus_core::jcs::sha256_hex(bytes.as_bytes())
        )
        .unwrap();
        if regenerate {
            std::fs::write(directory.join(name), bytes).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(directory.join(name)).unwrap(),
                bytes,
                "{name}"
            );
        }
    }
    if regenerate {
        std::fs::write(directory.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

fn non_holder() -> Fixture {
    let mut fixture = Fixture::new();
    Arc::get_mut(&mut fixture.runtime)
        .unwrap()
        .runtime
        .without_a_role();
    fixture
}
