use super::*;
use crate::credentials::{ResolvedCredential, StubCredentialSource};
use crate::governance::{GovernanceEngine, AUTHORITY_POLL};
use crate::poller::{iso8601, PollCycle, Poller};
use crate::storage::{CatalogActionInput, GrantInput, TriggerSubscription};
use crate::transport::{Transport, TransportRequest, TransportResponse};
use crate::Ceiling;
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

#[derive(Default)]
struct Registry {
    replies: Mutex<BTreeMap<(String, String), RemoteResolution>>,
    calls: Mutex<Vec<(String, String)>>,
    projects: Mutex<Value>,
}
impl Registry {
    fn empty() -> Self {
        Self {
            projects: Mutex::new(
                json!({"projects":[],"workspaces":[],"generation":0,"incarnation":"test"}),
            ),
            ..Default::default()
        }
    }
    fn answer(&self, owner: &str, repo: &str, reply: RemoteResolution) {
        self.replies
            .lock()
            .unwrap()
            .insert((owner.into(), repo.into()), reply);
    }
    /// The registry lists this project, with a folder on this computer or not.
    fn lists(&self, project: &str, folder_here: bool) {
        let mut entry = project_without_remotes(project);
        if !folder_here {
            entry["roots"] = json!([]);
            entry["rootRecords"] = json!([]);
        }
        let mut reply = self.projects.lock().unwrap();
        let projects = reply["projects"].as_array_mut().unwrap();
        projects.retain(|listed| listed["projectId"] != project);
        projects.push(entry);
    }
    fn own(&self, owner: &str, repo: &str) {
        self.answer(
            &owner.to_ascii_lowercase(),
            &repo.to_ascii_lowercase(),
            RemoteResolution::Found("project".into()),
        );
        *self.projects.lock().unwrap() = owned_enumeration(owner, repo);
    }
}
impl RepositoryRegistry for Registry {
    fn resolve_remote(&self, owner: &str, repo: &str) -> RemoteResolution {
        self.calls.lock().unwrap().push((owner.into(), repo.into()));
        self.replies
            .lock()
            .unwrap()
            .get(&(owner.into(), repo.into()))
            .cloned()
            .unwrap_or(RemoteResolution::Unavailable)
    }
    fn enumerate(&self) -> Option<EnumerateReply> {
        Some(serde_json::from_value(self.projects.lock().unwrap().clone()).unwrap())
    }
}

#[derive(Default)]
struct Github {
    items: Mutex<Vec<Value>>,
    requests: Mutex<Vec<TransportRequest>>,
}
impl Transport for Github {
    fn dispatch(&self, request: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
        let response = match request.action.as_str() {
            "list_issues" => {
                // Model GitHub's server-side since filter independently of the
                // cursor seed. Old items still exist, but are not on this page.
                let since = request
                    .args
                    .get("since")
                    .and_then(Value::as_str)
                    .and_then(iso8601::parse_to_millis);
                let items: Vec<_> = self
                    .items
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|item| {
                        since.is_none_or(|since| {
                            iso8601::parse_to_millis(item["updated_at"].as_str().unwrap()).unwrap()
                                >= since
                        })
                    })
                    .cloned()
                    .collect();
                json!({"issues":items,"pageInfo":{"hasNextPage":false}})
            }
            "list_pull_requests" => json!(self.items.lock().unwrap().clone()),
            "issue_read" | "pull_request_read" => json!([]),
            _ => json!({}),
        };
        self.requests.lock().unwrap().push(request);
        TransportResponse::success(response)
    }
}

type Engine = GovernanceEngine<StubCredentialSource, Github>;
fn fixture() -> (Arc<PlexusStore>, Engine, Arc<Github>) {
    static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let store = Arc::new(
        crate::test_scratch::open_store(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: format!(
                "ownership-tests-{}",
                ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: crate::test_scratch::store_path(),
            },
        })
        .unwrap(),
    );
    let source = subc_jsonc::jsonc_to_json(include_str!("../../../catalog/github.jsonc"))
        .expect("shipped catalog is valid JSONC");
    let manifest = crate::manifest::ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
    store
        .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    let credentials = Arc::new(StubCredentialSource::default());
    for (connection, action) in [
        ("conn-github", "list_issues"),
        ("conn-github-prs", "list_pull_requests"),
        ("conn-github-comments", "issue_read"),
        ("conn-github-pr-comments", "pull_request_read"),
    ] {
        store
            .insert_connection("direct", connection, "github", "pending", &json!({}))
            .unwrap();
        store.upsert_catalog_action(&CatalogActionInput {
            connection_id: connection.into(), principal: "direct".into(), name: action.into(), title: None,
            schema: json!({"type":"object","properties":{
                "owner":{"type":"string"},"repo":{"type":"string"},"since":{"type":"string"},
                "orderBy":{"type":"string"},"direction":{"type":"string"},"perPage":{"type":"integer"},"page":{"type":"integer"},
                "after":{"type":"string"},"sort":{"type":"string"},"state":{"type":"string"},
                "method":{"type":"string"},"issue_number":{"type":"integer"},"pullNumber":{"type":"integer"}},
                "required":["owner","repo"]}),
            schema_hash: format!("hash-{action}"), risk: "read".into(), severity: "S2".into(),
            ask_first: false, status: "active".into(), quarantine_reason: None, reconciliation: None,
        }).unwrap();
        let handle = format!("test:{connection}").into_bytes();
        let ticket = store
            .create_binding_ticket_bounded(
                "direct",
                connection,
                "credential_reference",
                &handle,
                &Ceiling::unrestricted_for_tests(),
            )
            .unwrap();
        store
            .connect_with_ticket("direct", &ticket.ticket_id)
            .unwrap()
            .unwrap();
        credentials.set_success(&handle, b"vendor-token".to_vec(), None, 1);
        store
            .insert_grant(&GrantInput {
                grant_id: format!("poll-{connection}"),
                principal: "direct".into(),
                connection_id: connection.into(),
                grantee_principal: "direct".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["*".into()],
                authority_kind: AUTHORITY_POLL.into(),
                expires_at: None,
            })
            .unwrap();
    }
    let github = Arc::new(Github::default());
    let engine = GovernanceEngine::new(store.clone(), credentials, github.clone());
    (store, engine, github)
}
fn bind(store: &PlexusStore, repository: &str) {
    store
        .insert_connection("direct", "bot", "github_rest", "pending", &json!({}))
        .unwrap();
    store
        .put_github_handle(&crate::storage::github_store::GithubHandle {
            app_handle_id: "handle".into(),
            agent_id: "agent".into(),
            app_id: 1,
            installation_id: None,
            credential_reference: "github_app:test".into(),
            credential_generation: 1,
            status: "enabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "bot".into(),
        })
        .unwrap();
    store.bind_github_repo(repository, "handle").unwrap();
}

fn watch(store: &PlexusStore, owner: &str, repo: &str) -> TriggerSubscription {
    store
        .subscribe_with_cursor_state(
            "direct",
            "conn-github",
            "list_issues",
            300,
            &json!({}),
            &json!({"owner":owner,"repo":repo}),
        )
        .unwrap()
        .unwrap()
}
fn project_without_remotes(project: &str) -> Value {
    json!({"projectId":project,"name":"test","roots":["/test"],"implicit":false,"refKind":"local"})
}

fn stamps(store: &PlexusStore) -> Vec<(String, Option<String>, Option<String>)> {
    store
        .repository_watches()
        .unwrap()
        .into_iter()
        .map(|w| (w.id, w.project_id, w.source))
        .collect()
}
fn audit_count(store: &PlexusStore) -> usize {
    store
        .list_audit("direct")
        .unwrap()
        .iter()
        .filter(|row| row.reason_code == "repository_ownership")
        .count()
}

#[test]
fn ambiguous_owner_clears_only_automatically_sourced_project_labels() {
    let (store, _, _) = fixture();
    watch(&store, "owner", "repo");
    let registry = Registry::empty();
    registry.lists("project", true);
    registry.answer("owner", "repo", RemoteResolution::Found("project".into()));
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    registry.answer("owner", "repo", RemoteResolution::Ambiguous);
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(stamps(&store)[0].1, None);
    assert_eq!(stamps(&store)[0].2, None);
}

#[test]
fn owned_remote_uses_the_watch_resolution_once_per_pass() {
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    watch(&store, "owner", "repo");
    let registry = Registry::empty();
    registry.own("owner", "repo");
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(registry.calls.lock().unwrap().len(), 1);
}

#[test]
fn ownership_pass_budget_resumes_after_the_last_processed_remote() {
    let (store, _, _) = fixture();
    watch(&store, "owner", "a");
    watch(&store, "owner", "z");
    let registry = Registry::empty();
    registry.answer("owner", "a", RemoteResolution::None);
    registry.answer("owner", "z", RemoteResolution::None);
    let mut progress = Progress::default();
    let mut pass = |now| {
        reconcile_with_budget(&store, &registry, now, &mut progress, || {
            std::time::Duration::from_secs(2)
        })
        .unwrap()
    };
    assert_eq!(
        pass(1).stopped,
        Some(Stopped {
            reason: StopReason::OutOfTime,
            at: Some(("owner".into(), "a".into())),
        })
    );
    assert_eq!(registry.calls.lock().unwrap().len(), 1);
    pass(2);
    assert_eq!(
        registry.calls.lock().unwrap()[1],
        ("owner".into(), "z".into())
    );
}

/// A bot bound to `owner/new` makes that repository eligible for watches. The
/// registry lists it beside `owner/a`, which has a watch already.
fn new_repository_beside_a_watched_one() -> (Arc<PlexusStore>, Registry) {
    let (store, _, _) = fixture();
    bind(&store, "owner/new");
    store.bind_github_repo("owner/a", "handle").unwrap();
    watch(&store, "owner", "a");
    let registry = Registry::empty();
    registry.own("owner", "new");
    registry.projects.lock().unwrap()["projects"][0]["rootRecords"][0]["remotes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"other","owner":"owner","repo":"a","owned":true}));
    (store, registry)
}

fn watched_actions(store: &PlexusStore, repo: &str) -> Vec<String> {
    store
        .repository_watches()
        .unwrap()
        .into_iter()
        .filter(|watch| watch.repo == repo)
        .map(|watch| watch.action)
        .collect()
}

/// The registry never answers for `owner/a`. It comes first both among the
/// watches and among the repositories of the project, so each list stops there
/// once before the new repository gets its turn.
#[test]
fn an_unanswered_watch_does_not_keep_a_new_repository_waiting() {
    let (store, registry) = new_repository_beside_a_watched_one();
    let mut progress = Progress::default();
    for now in 1..=4 {
        let report =
            reconcile_with_budget(&store, &registry, now, &mut progress, Default::default).unwrap();
        assert_eq!(
            report.stopped,
            Some(Stopped::unanswered(Some(("owner".into(), "a".into())))),
            "pass {now}"
        );
    }
    assert_eq!(watched_actions(&store, "new").len(), 2);
    assert_eq!(watched_actions(&store, "a"), ["list_issues"]);
}

/// Every request is answered, but each answer takes the whole budget. There are
/// two to ask for, and what was answered isn't asked again.
#[test]
fn slow_answers_do_not_keep_a_new_repository_waiting() {
    let (store, registry) = new_repository_beside_a_watched_one();
    registry.answer("owner", "a", RemoteResolution::Found("project".into()));
    let mut progress = Progress::default();
    for (now, reason) in [
        (1, Some(StopReason::OutOfTime)),
        (2, Some(StopReason::OutOfTime)),
        (3, None),
    ] {
        let report = reconcile_with_budget(&store, &registry, now, &mut progress, || {
            std::time::Duration::from_secs(2)
        })
        .unwrap();
        assert_eq!(
            report.stopped.map(|stopped| stopped.reason),
            reason,
            "pass {now}"
        );
    }
    assert_eq!(registry.calls.lock().unwrap().len(), 2);
    assert_eq!(watched_actions(&store, "new").len(), 2);
    assert_eq!(watched_actions(&store, "a").len(), 2);
}

#[test]
fn found_converts_even_equal_hand_stamp_and_audits_once() {
    let (store, _, _) = fixture();
    let watch = watch(&store, "Owner", "Repo");
    store
        .set_subscription_project("direct", &watch.subscription_id, Some("project"))
        .unwrap();
    let registry = Registry::empty();
    registry.answer("owner", "repo", RemoteResolution::Found("project".into()));
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .changed,
        1
    );
    assert_eq!(stamps(&store)[0].2.as_deref(), Some("entorhinal"));
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .changed,
        0
    );
    assert_eq!(audit_count(&store), 1);
}

#[test]
fn none_clears_only_entorhinal_and_reports_hand() {
    let (store, _, _) = fixture();
    let ento = watch(&store, "owner", "ento");
    let hand = watch(&store, "owner", "hand");
    store
        .set_subscription_project("direct", &hand.subscription_id, Some("manual"))
        .unwrap();
    let registry = Registry::empty();
    registry.lists("project", true);
    registry.answer("owner", "ento", RemoteResolution::Found("project".into()));
    registry.answer("owner", "hand", RemoteResolution::None);
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    registry.answer("owner", "ento", RemoteResolution::None);
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    let rows = stamps(&store);
    assert!(rows
        .iter()
        .any(|(id, p, s)| id == &ento.subscription_id && p.is_none() && s.is_none()));
    assert!(rows.iter().any(|(id, p, s)| id == &hand.subscription_id
        && p.as_deref() == Some("manual")
        && s.as_deref() == Some("hand")));
    assert_eq!(report.unconfirmed_hand, vec![hand.subscription_id]);
    assert_eq!(audit_count(&store), 2);
}

/// Watches are shared. After a handover the new watcher's registry lists the
/// other computers' projects but has no folders of them, so its "nobody owns
/// this repository" says nothing about their labels.
#[test]
fn a_label_naming_a_project_without_a_folder_here_stays() {
    for unowned in [RemoteResolution::None, RemoteResolution::Ambiguous] {
        let (store, _, _) = fixture();
        watch(&store, "owner", "repo");
        let other_computer = Registry::empty();
        other_computer.answer("owner", "repo", RemoteResolution::Found("theirs".into()));
        reconcile(&store, &other_computer, crate::now_ms()).unwrap();
        let labelled = stamps(&store);

        let here = Registry::empty();
        here.lists("ours", true);
        here.answer("owner", "repo", unowned.clone());
        for listed in [false, true] {
            if listed {
                here.lists("theirs", false);
            }
            assert_eq!(
                reconcile(&store, &here, crate::now_ms()).unwrap().changed,
                0,
                "{unowned:?}, listed {listed}"
            );
            assert_eq!(stamps(&store), labelled, "{unowned:?}, listed {listed}");
        }

        // With a folder of the project here, this registry's answer counts.
        here.lists("theirs", true);
        reconcile(&store, &here, crate::now_ms()).unwrap();
        assert_eq!(stamps(&store)[0].1, None, "{unowned:?}");
    }
}

#[test]
fn ambiguous_and_no_answer_leave_every_stamp_unchanged() {
    let (store, _, _) = fixture();
    let w = watch(&store, "owner", "repo");
    store
        .set_subscription_project("direct", &w.subscription_id, Some("manual"))
        .unwrap();
    let before = stamps(&store);
    let registry = Registry::empty();
    registry.answer("owner", "repo", RemoteResolution::Ambiguous);
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(stamps(&store), before);
    registry.answer("owner", "repo", RemoteResolution::Unavailable);
    assert!(reconcile(&store, &registry, crate::now_ms())
        .unwrap()
        .stopped
        .is_some());
    assert_eq!(stamps(&store), before);
    assert_eq!(audit_count(&store), 0);
}

#[test]
fn deliver_to_and_existing_cursor_and_connection_are_untouched() {
    let (store, _, _) = fixture();
    let w = watch(&store, "owner", "repo");
    store
        .set_subscription_deliver_to("direct", &w.subscription_id, Some("agent-override"))
        .unwrap();
    let registry = Registry::empty();
    registry.answer("owner", "repo", RemoteResolution::Found("project".into()));
    reconcile(&store, &registry, crate::now_ms()).unwrap();
    let after = store
        .subscription("direct", &w.subscription_id)
        .unwrap()
        .unwrap();
    assert_eq!(after.deliver_to.as_deref(), Some("agent-override"));
    assert_eq!(after.cursor_state, w.cursor_state);
    assert_eq!(after.connection_id, w.connection_id);
}

#[test]
fn case_insensitive_watches_resolve_once_per_remote() {
    let (store, _, _) = fixture();
    watch(&store, "Owner", "Repo");
    watch(&store, "OWNER", "REPO");
    let registry = Registry::empty();
    registry.answer("owner", "repo", RemoteResolution::Found("project".into()));
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .changed,
        2
    );
    assert_eq!(
        *registry.calls.lock().unwrap(),
        vec![("owner".into(), "repo".into())]
    );
}

#[test]
fn hourly_throttle_runs_on_scheduler_pass_and_defers_unanswered() {
    let (store, engine, _) = fixture();
    watch(&store, "owner", "repo");
    let registry = Arc::new(Registry::empty());
    let scheduler = crate::scheduler::Scheduler::new(engine, 604_800_000)
        .with_repository_registry(registry.clone());
    for now in [100, 101, RECONCILE_INTERVAL_MS + 99] {
        scheduler.run_pass(&[], now);
    }
    assert_eq!(registry.calls.lock().unwrap().len(), 1);
    scheduler.run_pass(&[], RECONCILE_INTERVAL_MS + 100);
    assert_eq!(registry.calls.lock().unwrap().len(), 2);
}

/// The clock was a day fast at the last pass. The next one doesn't wait for that
/// day to go by, neither the hourly pass nor the one that is due a minute after
/// a pass that ran out of time.
#[test]
fn a_pass_from_the_future_counts_as_long_ago() {
    let (store, engine, _) = fixture();
    let registry = Arc::new(Registry::empty());
    for repo in ["a", "z"] {
        watch(&store, "owner", repo);
        registry.answer("owner", repo, RemoteResolution::None);
    }
    let resume = Arc::new(OwnershipResume::default());
    let scheduler = crate::scheduler::Scheduler::new(engine, 604_800_000)
        .with_repository_registry(registry.clone())
        .with_ownership_resume(resume.clone());
    let tomorrow = 24 * RECONCILE_INTERVAL_MS;
    scheduler.run_pass(&[], tomorrow);
    assert_eq!(asked(&registry), ["a", "z"]);
    scheduler.run_pass(&[], 1_000);
    assert_eq!(asked(&registry), ["a", "z"]);
    scheduler.run_pass(&[], 2_000);
    assert_eq!(asked(&registry), Vec::<String>::new());

    slow_pass(&store, &registry, tomorrow, &resume);
    assert_eq!(asked(&registry), ["a"]);
    scheduler.run_pass(&[], 3_000);
    assert_eq!(asked(&registry), ["z", "a"]);
}

/// The pass in the middle is one that a change of the projects started.
#[test]
fn a_pass_that_ran_out_of_time_goes_on_after_a_minute() {
    let (store, engine, _) = fixture();
    let registry = Arc::new(Registry::empty());
    for repo in ["a", "z"] {
        watch(&store, "owner", repo);
        registry.answer("owner", repo, RemoteResolution::None);
    }
    let resume = Arc::new(OwnershipResume::default());
    let scheduler = crate::scheduler::Scheduler::new(engine, 604_800_000)
        .with_repository_registry(registry.clone())
        .with_ownership_resume(resume.clone());
    let asked = || -> Vec<String> {
        std::mem::take(&mut *registry.calls.lock().unwrap())
            .into_iter()
            .map(|(_, repo)| repo)
            .collect()
    };
    scheduler.run_pass(&[], 1_000);
    assert_eq!(asked(), ["a", "z"]);

    run_with_budget(&store, registry.as_ref(), 2_000, &resume, || {
        std::time::Duration::from_secs(2)
    });
    assert_eq!(asked(), ["a"]);
    scheduler.run_pass(&[], 61_999);
    assert_eq!(asked(), Vec::<String>::new());
    scheduler.run_pass(&[], 62_000);
    assert_eq!(asked(), ["z"], "the answer about the other one is known");
    // It got through, so the hour counts again.
    scheduler.run_pass(&[], 200_000);
    assert_eq!(asked(), Vec::<String>::new());
}

/// `owner/a` to `owner/d` are watched, and each answer takes the whole budget.
/// The registry was asked about the first one a minute after the start.
fn a_round_that_began() -> (Arc<PlexusStore>, Registry, OwnershipResume) {
    let (store, _, _) = fixture();
    let registry = Registry::empty();
    for repo in ["a", "b", "c", "d"] {
        watch(&store, "owner", repo);
        registry.answer("owner", repo, RemoteResolution::None);
    }
    let resume = OwnershipResume::default();
    slow_pass(&store, &registry, MINUTE, &resume);
    assert_eq!(asked(&registry), ["a"]);
    (store, registry, resume)
}

const MINUTE: i64 = 60_000;

fn slow_pass(store: &PlexusStore, registry: &Registry, now: i64, resume: &OwnershipResume) {
    run_with_budget(store, registry, now, resume, || {
        std::time::Duration::from_secs(2)
    });
}

fn asked(registry: &Registry) -> Vec<String> {
    std::mem::take(&mut *registry.calls.lock().unwrap())
        .into_iter()
        .map(|(_, repo)| repo)
        .collect()
}

/// No pass can ask about all repositories. Together they get through, and only
/// then the hour counts again.
#[test]
fn a_round_over_several_passes_ends() {
    let (store, registry, resume) = a_round_that_began();
    let mut now = MINUTE;
    for expected in [vec!["b"], vec!["c"], vec!["d"], vec![]] {
        now += MINUTE;
        assert!(resume.due(now), "before {expected:?}");
        slow_pass(&store, &registry, now, &resume);
        assert_eq!(asked(&registry), expected);
    }
    assert!(!resume.due(now + MINUTE));

    // The next round knows nothing any more.
    slow_pass(&store, &registry, now + RECONCILE_INTERVAL_MS, &resume);
    assert_eq!(asked(&registry), ["a"]);
}

#[test]
fn the_answers_of_a_round_count_until_the_projects_change_or_for_half_an_hour() {
    let half_an_hour = 31 * MINUTE;
    for (now, changed, expected) in [
        (half_an_hour - 1, false, vec!["b", "c", "d"]),
        (half_an_hour, false, vec!["b", "c", "d", "a"]),
        (2 * MINUTE, true, vec!["b", "c", "d", "a"]),
        // The clock was set back.
        (0, false, vec!["b", "c", "d", "a"]),
    ] {
        let (store, registry, resume) = a_round_that_began();
        if changed {
            resume.projects_changed();
        }
        run_with_budget(&store, &registry, now, &resume, Default::default);
        assert_eq!(asked(&registry), expected, "at {now}, changed: {changed}");
    }
}

/// A registry that is silent once doesn't make the round begin anew, and its
/// silence is no answer.
#[test]
fn a_silent_registry_does_not_end_a_round() {
    let (store, registry, resume) = a_round_that_began();
    registry.answer("owner", "b", RemoteResolution::Unavailable);
    slow_pass(&store, &registry, 2 * MINUTE, &resume);
    assert_eq!(asked(&registry), ["b"]);
    registry.answer("owner", "b", RemoteResolution::None);
    run_with_budget(&store, &registry, 3 * MINUTE, &resume, Default::default);
    assert_eq!(asked(&registry), ["c", "d", "b"]);
}

#[test]
fn a_replaced_repository_is_watched_again_on_the_next_pass() {
    let (store, engine, _) = fixture();
    bind(&store, "owner/repo");
    let registry = Arc::new(Registry::empty());
    registry.own("owner", "repo");
    let scheduler = crate::scheduler::Scheduler::new(engine, 604_800_000)
        .with_repository_registry(registry.clone());
    let active = || {
        store
            .list_subscriptions("direct", None, None)
            .unwrap()
            .iter()
            .filter(|row| row.status == "active")
            .count()
    };
    let now = crate::now_ms();
    scheduler.run_pass(&[], now);
    assert_eq!(active(), 2);
    store
        .record_repo_id_resolution("owner/repo", Some(101), now)
        .unwrap();
    store
        .record_repo_id_resolution("owner/repo", Some(202), now)
        .unwrap();
    assert_eq!(active(), 0);

    scheduler.run_pass(&[], now + 1_000);
    assert_eq!(active(), 2);

    // One replacement starts one pass; after it the hour counts again.
    registry.calls.lock().unwrap().clear();
    scheduler.run_pass(&[], now + 2_000);
    assert_eq!(*registry.calls.lock().unwrap(), vec![]);
    scheduler.run_pass(&[], now + 1_000 + RECONCILE_INTERVAL_MS);
    assert!(!registry.calls.lock().unwrap().is_empty());
}

#[test]
fn stop_at_first_unanswered_defers_remaining_and_enumeration() {
    let (store, _, _) = fixture();
    watch(&store, "owner", "a");
    watch(&store, "owner", "b");
    let registry = Registry::empty();
    registry.own("owner", "new");
    registry.answer("owner", "b", RemoteResolution::Found("project".into()));
    assert!(reconcile(&store, &registry, crate::now_ms())
        .unwrap()
        .stopped
        .is_some());
    assert_eq!(
        *registry.calls.lock().unwrap(),
        vec![("owner".into(), "a".into())]
    );
    assert_eq!(stamps(&store).len(), 2);
    assert!(stamps(&store)
        .iter()
        .all(|(_, p, s)| p.is_none() && s.is_none()));
}

#[test]
fn creates_missing_pair_with_reviewed_shape_and_no_duplicate_after_restart() {
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let registry = Registry::empty();
    registry.own("OWNER", "REPO");
    let now = crate::now_ms();
    assert_eq!(reconcile(&store, &registry, now).unwrap().created, 2);
    let rows = store.list_subscriptions("direct", None, None).unwrap();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.principal, "direct");
        assert_eq!(row.cadence_s, 300);
        assert_eq!(row.fixed_args, json!({"owner":"owner","repo":"repo"}));
        assert_eq!(row.cursor_state, json!({"watermark_ms":now}));
        assert_eq!(row.project_id.as_deref(), Some("project"));
        assert!(row.deliver_to.is_none());
        let actor = row.actor_source.as_ref().unwrap();
        if row.action == "list_issues" {
            assert_eq!(row.connection_id, "conn-github");
            assert_eq!(row.cursor_kind, "ordered_timestamp");
            assert_eq!(actor.connection_id, "conn-github-comments");
            assert_eq!(actor.action, "issue_read");
            assert_eq!(actor.methods, vec!["get_comments"]);
        } else {
            assert_eq!(row.action, "list_pull_requests");
            assert_eq!(row.connection_id, "conn-github-prs");
            assert_eq!(row.cursor_kind, "sorted_head");
            assert_eq!(actor.connection_id, "conn-github-pr-comments");
            assert_eq!(actor.action, "pull_request_read");
            assert_eq!(actor.methods, vec!["get_comments", "get_review_comments"]);
        }
    }
    assert!(stamps(&store)
        .iter()
        .all(|(_, _, s)| s.as_deref() == Some("entorhinal")));
    // A fresh throttle simulates a process restart. The watches already stored must stop the second pass from creating duplicates.
    assert_eq!(
        reconcile(&store, &registry, now + RECONCILE_INTERVAL_MS)
            .unwrap()
            .created,
        0
    );
    assert_eq!(
        store
            .list_subscriptions("direct", None, None)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(audit_count(&store), 2);
}

#[test]
fn missing_prerequisite_never_mints_half_a_pair() {
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    store
        .revoke_grant("direct", "poll-conn-github-prs")
        .unwrap();
    let registry = Registry::empty();
    registry.own("owner", "repo");
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .created,
        0
    );
    assert!(stamps(&store).is_empty());
    assert_eq!(audit_count(&store), 0);
}

#[test]
fn existing_issue_is_not_duplicated_when_only_pr_is_missing() {
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    watch(&store, "OWNER", "REPO");
    let registry = Registry::empty();
    registry.own("owner", "repo");
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .created,
        1
    );
    assert_eq!(stamps(&store).len(), 2);
}

fn item(number: i64, at: i64) -> Value {
    json!({"number":number,"updated_at":iso8601::format_millis(at),"user":{"login":"author"}})
}
#[test]
fn seeded_pair_real_poller_excludes_history_then_emits_later_activity() {
    let (store, engine, github) = fixture();
    bind(&store, "owner/repo");
    let registry = Registry::empty();
    registry.own("owner", "repo");
    let now = crate::now_ms();
    reconcile(&store, &registry, now).unwrap();
    let rows = store.list_subscriptions("direct", None, None).unwrap();
    let poller = Poller::new(engine);
    *github.items.lock().unwrap() = vec![item(1, now - 86_400_000)];
    for row in &rows {
        for _ in 0..2 {
            let cycle = poller.poll_once("direct", &row.subscription_id);
            assert!(matches!(cycle, PollCycle::Completed { .. }), "{cycle:?}");
            assert!(
                store
                    .list_events("direct", None, Some(&row.subscription_id))
                    .unwrap()
                    .is_empty(),
                "{} backfilled",
                row.action
            );
        }
    }
    *github.items.lock().unwrap() = vec![item(2, now + 60_000), item(1, now - 86_400_000)];
    for row in &rows {
        let cycle = poller.poll_once("direct", &row.subscription_id);
        assert!(matches!(cycle, PollCycle::Completed { .. }), "{cycle:?}");
        let events = store
            .list_events("direct", None, Some(&row.subscription_id))
            .unwrap();
        assert_eq!(events.len(), 1, "{}: {events:?}", row.action);
        assert_eq!(events[0].vendor_event_id.as_deref(), Some("2"));
    }
    let requests = github.requests.lock().unwrap();
    assert!(requests
        .iter()
        .any(|r| r.action == "list_issues" && r.args.get("since").is_some()));
}

/// The clock was a day fast when the watches were made and is right now. The
/// first poll brings them back, and later ones tell each change once.
#[test]
fn watches_made_with_a_fast_clock_hear_what_happens_after_the_first_poll() {
    let (store, engine, github) = fixture();
    bind(&store, "owner/repo");
    let registry = Registry::empty();
    registry.own("owner", "repo");
    let now = crate::now_ms();
    let tomorrow = now + 86_400_000;
    reconcile(&store, &registry, tomorrow).unwrap();
    let rows = store.list_subscriptions("direct", None, None).unwrap();
    assert_eq!(rows.len(), 2);
    let poller = Poller::new(engine);
    let poll = |row: &TriggerSubscription| {
        let cycle = poller.poll_once("direct", &row.subscription_id);
        let PollCycle::Completed { inserted, .. } = cycle else {
            panic!("{}: {cycle:?}", row.action);
        };
        inserted
    };
    for row in &rows {
        assert_eq!(row.created_at_ms, tomorrow);
        assert_eq!(poll(row), 0);
        let row = store
            .subscription("direct", &row.subscription_id)
            .unwrap()
            .unwrap();
        for time in [
            row.created_at_ms,
            row.cursor_state["watermark_ms"].as_i64().unwrap(),
        ] {
            assert!((now..now + 600_000).contains(&time), "{row:?}");
        }
    }
    // What happened before the first poll isn't told, and each watch says so once.
    let gaps: Vec<(String, i64)> = store.sql_for_test(|conn| {
        conn.prepare(
            "SELECT gap_reason, gap_to_ms - gap_from_ms FROM trigger_events WHERE kind='gap'",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
    });
    assert_eq!(gaps, vec![("clock_ahead".to_owned(), 86_400_000); 2]);
    *github.items.lock().unwrap() = vec![item(1, now + 300_000)];
    for row in &rows {
        assert_eq!(poll(row), 1, "{}", row.action);
        assert_eq!(poll(row), 0, "{}", row.action);
    }
}

type WireReply = Result<Value, crate::github_identity::PrefrontalRouteError>;

struct EntorhinalPeer {
    calls: Mutex<Vec<(String, Value)>>,
    remote: WireReply,
    enumeration: WireReply,
}
impl PrefrontalRoutePeer for EntorhinalPeer {
    fn call(&self, op: &str, params: Value) -> WireReply {
        self.calls.lock().unwrap().push((op.into(), params));
        match op {
            "resolve_remote" => self.remote.clone(),
            "enumerate" => self.enumeration.clone(),
            _ => panic!("unexpected management operation: {op}"),
        }
    }
}

fn wire_registry(
    remote: WireReply,
    enumeration: WireReply,
) -> (EntorhinalRepositoryRegistry, Arc<EntorhinalPeer>) {
    let peer = Arc::new(EntorhinalPeer {
        calls: Mutex::new(vec![]),
        remote,
        enumeration,
    });
    (EntorhinalRepositoryRegistry::new(peer.clone()), peer)
}

fn found_reply(project: &str) -> Value {
    json!({"result":{"status":"found","projectId":project,"root":"/root",
        "generation":2,"incarnation":"one"}})
}

fn owned_enumeration(owner: &str, repo: &str) -> Value {
    json!({"projects":[{"projectId":"project","name":"test","roots":["/test"],
        "implicit":false,"refKind":"local","rootRecords":[{"root":"/test",
        "identity":"unbound","approval":{"state":"unapproved"},
        "remotes":[{"name":"origin","owner":owner,"repo":repo,"owned":true},
            {"name":"upstream","owner":"other","repo":"not-owned","owned":false}]}]}],
        "workspaces":[],"generation":0,"incarnation":"test"})
}

fn assert_wire_resolution(reply: WireReply, expected: RemoteResolution, message: &str) {
    let mut enumeration = owned_enumeration("owner", "repo");
    if let RemoteResolution::Found(project) = &expected {
        enumeration["projects"][0]["projectId"] = json!(project);
    }
    enumeration["projects"]
        .as_array_mut()
        .unwrap()
        .push(project_without_remotes("old"));
    let (adapter, _) = wire_registry(reply, Ok(json!({"result":enumeration})));
    assert_eq!(
        adapter.resolve_remote("owner", "repo"),
        expected,
        "{message}"
    );

    let (store, _, _) = fixture();
    let watch = watch(&store, "owner", "repo");
    let seed = Registry::empty();
    seed.answer("owner", "repo", RemoteResolution::Found("old".into()));
    reconcile(&store, &seed, crate::now_ms()).unwrap();
    let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
    let (project, source) = match &expected {
        RemoteResolution::Found(project) => (Some(project.clone()), Some("entorhinal".into())),
        RemoteResolution::None | RemoteResolution::Ambiguous => (None, None),
        RemoteResolution::Unavailable => (Some("old".into()), Some("entorhinal".into())),
    };
    assert_eq!(
        stamps(&store),
        vec![(watch.subscription_id, project, source)],
        "{message}"
    );
    assert_eq!(
        report.stopped.is_some(),
        expected == RemoteResolution::Unavailable,
        "{message}"
    );

    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
    let creates_pair = matches!(expected, RemoteResolution::Found(_));
    assert_eq!(
        report.created,
        if creates_pair { 2 } else { 0 },
        "{message}"
    );
    assert_eq!(
        stamps(&store).len(),
        if creates_pair { 2 } else { 0 },
        "{message}"
    );
    assert_eq!(
        report.stopped.is_some(),
        expected == RemoteResolution::Unavailable,
        "{message}"
    );
}

#[test]
fn entorhinal_requests_keep_exact_management_params() {
    let (adapter, peer) = wire_registry(
        Ok(found_reply("project")),
        Ok(json!({"result":owned_enumeration("owner", "repo")})),
    );
    adapter.resolve_remote(" Owner/\"雪 ", "Repo\\Name");
    adapter.enumerate().unwrap();
    let calls = peer.calls.lock().unwrap();
    assert_eq!(calls[0].0, "resolve_remote");
    assert_eq!(
        serde_json::to_vec(&calls[0].1).unwrap(),
        r#"{"owner":" Owner/\"雪 ","repo":"Repo\\Name"}"#.as_bytes()
    );
    assert_eq!(calls[1].0, "enumerate");
    assert_eq!(serde_json::to_vec(&calls[1].1).unwrap(), b"{}");
}

#[test]
fn entorhinal_other_status_is_unanswered() {
    assert_wire_resolution(
        Ok(
            json!({"result":{"status":"future_value","projectId":"project","root":"/root","generation":2,"incarnation":"one"}}),
        ),
        RemoteResolution::Unavailable,
        "future status must remain unanswered",
    );
}

#[test]
fn entorhinal_refusals_are_unanswered() {
    for code in [
        "invalid_request",
        "invalid_params",
        "storage_unavailable",
        "store_unavailable",
        "storage_error",
        "encode_failed",
        "module_draining",
        "unknown_method",
    ] {
        assert_wire_resolution(
            Ok(json!({"code":code,"message":"refused","detail":{"reason":"test"}})),
            RemoteResolution::Unavailable,
            code,
        );
    }
}

#[test]
fn entorhinal_remote_decode_failures_are_unanswered() {
    for reply in [
        json!({}),
        json!({"result":null}),
        json!({"status":"found","projectId":"project"}),
        json!({"result":{"status":true}}),
    ] {
        assert_wire_resolution(
            Ok(reply),
            RemoteResolution::Unavailable,
            "malformed reply must remain unanswered",
        );
    }
    for field in ["projectId", "root", "generation", "incarnation"] {
        for replacement in [None, Some(Value::Null), Some(json!([]))] {
            let mut reply = found_reply("project");
            if let Some(value) = replacement {
                reply["result"][field] = value;
            } else {
                reply["result"].as_object_mut().unwrap().remove(field);
            }
            assert_wire_resolution(Ok(reply), RemoteResolution::Unavailable, field);
        }
    }
    assert_wire_resolution(
        Ok(json!({"result":{"status":"ambiguous","generation":2,"incarnation":"one"}})),
        RemoteResolution::Unavailable,
        "ambiguous requires projectIds",
    );
    for project in ["", " \t\n"] {
        assert_wire_resolution(
            Ok(found_reply(project)),
            RemoteResolution::Unavailable,
            "blank project must remain unanswered",
        );
    }
}

#[test]
fn entorhinal_remote_transport_error_is_unanswered() {
    assert_wire_resolution(
        Err(crate::github_identity::PrefrontalRouteError::Transport),
        RemoteResolution::Unavailable,
        "transport error must remain unanswered",
    );
}

#[test]
fn entorhinal_unknown_extra_members_do_not_change_found() {
    let mut reply = found_reply("project");
    reply["future_member"] = json!({"status":"future_value"});
    reply["result"]["future_member"] = json!([1, 2]);
    assert_wire_resolution(
        Ok(reply),
        RemoteResolution::Found("project".into()),
        "extra members must be ignored",
    );
}

fn assert_enumeration_unanswered(reply: WireReply) {
    let (adapter, _) = wire_registry(Ok(found_reply("project")), reply);
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
    assert!(
        report.stopped.is_some(),
        "unsafe enumeration must remain unanswered"
    );
    assert_eq!(report.created, 0);
    assert!(stamps(&store).is_empty());
}

#[test]
fn entorhinal_enumeration_ignores_unknown_extra_members() {
    let mut reply = owned_enumeration("OWNER", "REPO");
    reply["future_member"] = json!("future_value");
    reply["projects"][0]["future_member"] = json!({});
    reply["projects"][0]["rootRecords"][0]["future_member"] = json!(false);
    reply["projects"][0]["rootRecords"][0]["remotes"][0]["future_member"] = json!([]);
    let (adapter, _) = wire_registry(
        Ok(found_reply("project")),
        Ok(json!({"result":reply,"future_member":null})),
    );
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
    assert!(report.stopped.is_none());
    assert_eq!(report.created, 2);
    assert_eq!(stamps(&store).len(), 2);
}

#[test]
fn entorhinal_enumeration_ignores_unused_workspace_approval() {
    let baseline = owned_enumeration("owner", "repo");
    let expected: EnumerateReply = serde_json::from_value(baseline.clone()).unwrap();
    for approval in [json!({"state":"unapproved"}), json!(false)] {
        let mut reply = baseline.clone();
        reply["workspaces"] = json!([{
            "workspaceId":"workspace", "name":"test", "root":"/test", "approval":approval
        }]);
        let (adapter, _) = wire_registry(Ok(found_reply("project")), Ok(json!({"result":reply})));
        let decoded = adapter.enumerate().unwrap_or_else(|| {
            panic!("unused workspace approval must not reject projects: {approval}")
        });
        assert_eq!(decoded.projects, expected.projects);
        assert_eq!(decoded.workspaces[0].workspace_id, "workspace");
    }
}

#[test]
fn entorhinal_enumeration_refusal_is_unanswered() {
    for code in ["invalid_params", "future_value"] {
        assert_enumeration_unanswered(Ok(json!({"code":code,"message":"refused","detail":null})));
    }
}

#[test]
fn entorhinal_enumeration_transport_error_is_unanswered() {
    assert_enumeration_unanswered(Err(crate::github_identity::PrefrontalRouteError::Transport));
}

#[test]
fn entorhinal_enumeration_decode_failure_rejects_the_whole_snapshot() {
    for pointer in [
        "/workspaces",
        "/projects",
        "/generation",
        "/incarnation",
        "/projects/0/projectId",
        "/projects/0/name",
        "/projects/0/roots",
        "/projects/0/implicit",
        "/projects/0/refKind",
        "/projects/0/rootRecords",
        "/projects/0/rootRecords/0/root",
        "/projects/0/rootRecords/0/remotes",
        "/projects/0/rootRecords/0/identity",
        "/projects/0/rootRecords/0/approval",
        "/projects/0/rootRecords/0/remotes/0/name",
        "/projects/0/rootRecords/0/remotes/0/owner",
        "/projects/0/rootRecords/0/remotes/0/repo",
        "/projects/0/rootRecords/0/remotes/0/owned",
    ] {
        let mut reply = owned_enumeration("owner", "repo");
        *reply.pointer_mut(pointer).unwrap() = json!({});
        assert_enumeration_unanswered(Ok(json!({"result":reply})));
    }
    let mut reply = owned_enumeration("owner", "repo");
    reply["projects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"projectId":"malformed"}));
    assert_enumeration_unanswered(Ok(json!({"result":reply})));
    for reply in [
        json!({}),
        json!({"result":null}),
        json!({"result":{"projects":[]}}),
    ] {
        assert_enumeration_unanswered(Ok(reply));
    }
}

#[test]
fn entorhinal_enumeration_ignores_unknown_vocabulary() {
    let mut baseline = owned_enumeration("OWNER", "REPO");
    baseline["projects"][0]["rootRecords"][0]["rootKey"] = json!({"kind":"remote","rootKey":"key"});
    baseline["projects"][0]["rootRecords"][0]["incarnation"] =
        json!({"kind":"token","value":"token"});
    let fields = [
        "/projects/0/refKind",
        "/projects/0/rootRecords/0/identity",
        "/projects/0/rootRecords/0/approval/state",
        "/projects/0/rootRecords/0/rootKey/kind",
        "/projects/0/rootRecords/0/incarnation/kind",
    ];
    let expected = BTreeMap::from([(
        ("owner".into(), "repo".into()),
        BTreeSet::from(["project".into()]),
    )]);
    // Check known values, each unknown value independently, then all unknown values together.
    for changed in std::iter::once(vec![])
        .chain(fields.iter().map(|field| vec![*field]))
        .chain(std::iter::once(fields.to_vec()))
    {
        let mut reply = baseline.clone();
        for field in &changed {
            *reply.pointer_mut(field).unwrap() = json!("future_value");
        }
        let (adapter, _) = wire_registry(Ok(found_reply("project")), Ok(json!({"result":reply})));
        let ownership = adapter
            .enumerate()
            .map(|reply| claimed_repositories(&reply));
        assert_eq!(
            ownership,
            Some(expected.clone()),
            "ignored enumeration vocabulary must not change ownership: {changed:?}"
        );
        let (store, _, _) = fixture();
        bind(&store, "owner/repo");
        let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
        assert!(
            report.stopped.is_none(),
            "ignored metadata must remain answered: {changed:?}"
        );
        assert_eq!(report.created, 2);
        assert!(stamps(&store)
            .iter()
            .all(|(_, project, source)| project.as_deref() == Some("project")
                && source.as_deref() == Some("entorhinal")));
    }
}

#[test]
fn entorhinal_enumeration_skips_projects_without_root_records() {
    for roots in [None, Some(Value::Null)] {
        let mut reply = owned_enumeration("owner", "repo");
        let mut project = reply["projects"][0].clone();
        project["projectId"] = json!("without-roots");
        if let Some(roots) = roots {
            project["rootRecords"] = roots;
        } else {
            project.as_object_mut().unwrap().remove("rootRecords");
        }
        reply["projects"].as_array_mut().unwrap().insert(0, project);
        let (adapter, _) = wire_registry(Ok(found_reply("project")), Ok(json!({"result":reply})));
        assert_eq!(
            adapter
                .enumerate()
                .map(|reply| claimed_repositories(&reply)),
            Some(BTreeMap::from([(
                ("owner".into(), "repo".into()),
                BTreeSet::from(["project".into()]),
            )]))
        );
    }
}

#[test]
fn entorhinal_enumeration_keeps_empty_components_unowned() {
    for pointer in [
        "/projects/0/projectId",
        "/projects/0/rootRecords/0/remotes/0/owner",
        "/projects/0/rootRecords/0/remotes/0/repo",
    ] {
        let mut reply = owned_enumeration("owner", "repo");
        *reply.pointer_mut(pointer).unwrap() = json!("");
        let (adapter, _) = wire_registry(Ok(found_reply("project")), Ok(json!({"result":reply})));
        assert!(claimed_repositories(&adapter.enumerate().unwrap()).is_empty());
    }
}

#[test]
fn entorhinal_vendored_samples_replay_through_the_registry() {
    use sha2::{Digest, Sha256};
    let remote_bytes = include_bytes!("../tests/fixtures/project-resolve-v1/resolve-remote.json");
    let enumerate_bytes = include_bytes!("../tests/fixtures/project-resolve-v1/enumerate.json");
    assert_eq!(
        hex::encode(Sha256::digest(remote_bytes)),
        "e0504720dc0f4a81b532fbe4e0cfa4a43d0fa1b218f703cbc3efca5387e17cba"
    );
    assert_eq!(
        hex::encode(Sha256::digest(enumerate_bytes)),
        "89afedb88fa4ddec219f4932df22f26ca8395022c5c1dd399e3e50c9d50b94dd"
    );
    let samples: Vec<Value> = serde_json::from_slice(remote_bytes).unwrap();
    let expected = [
        (
            json!({"owner":"example-org","repo":"widgets"}),
            RemoteResolution::Found("pj-widgets".into()),
        ),
        (
            json!({"owner":"example-org","repo":"missing"}),
            RemoteResolution::None,
        ),
        (
            json!({"owner":"example-org","repo":"shared"}),
            RemoteResolution::Ambiguous,
        ),
        (
            json!({"owner":"EXAMPLE-ORG","repo":"WiDgEtS"}),
            RemoteResolution::Found("pj-widgets".into()),
        ),
        (
            json!({"owner":"example-org","repo":"hidden"}),
            RemoteResolution::Found("pj-unreadable".into()),
        ),
        (
            json!({"owner":"example-org","repo":"hidden"}),
            RemoteResolution::None,
        ),
        (
            json!({"owner":"example-org","repo":"widgets"}),
            RemoteResolution::Found("pj-widgets".into()),
        ),
        (json!({}), RemoteResolution::Unavailable),
    ];
    assert_eq!(
        samples.len(),
        expected.len(),
        "unrecognised resolve_remote sample"
    );
    for (sample, (params, decision)) in samples.iter().zip(expected) {
        assert_eq!(
            sample["request"],
            json!({"method":"resolve_remote","params":params}),
            "unrecognised resolve_remote sample"
        );
        let (adapter, peer) = wire_registry(
            Ok(sample["reply"].clone()),
            Ok(json!({"result":owned_enumeration("owner", "repo")})),
        );
        // The malformed-request vector supplies a refusal; Plexus always sends both params.
        let owner = params["owner"].as_str().unwrap_or("");
        let repo = params["repo"].as_str().unwrap_or("");
        assert_eq!(adapter.resolve_remote(owner, repo), decision);
        if params.get("owner").is_some() {
            assert_eq!(peer.calls.lock().unwrap()[0].1, params);
        }
        assert_wire_resolution(
            Ok(sample["reply"].clone()),
            decision,
            "vendored resolve_remote decision",
        );
    }
    let samples: Vec<Value> = serde_json::from_slice(enumerate_bytes).unwrap();
    assert_eq!(samples.len(), 1, "unrecognised enumerate sample");
    assert_eq!(
        samples[0]["request"],
        json!({"method":"enumerate","params":{}})
    );
    let (adapter, _) = wire_registry(Ok(found_reply("project")), Ok(samples[0]["reply"].clone()));
    let snapshot = adapter.enumerate().unwrap();
    assert_eq!(
        snapshot
            .projects
            .iter()
            .map(|p| p.project_id.as_str())
            .collect::<Vec<_>>(),
        vec!["pj-dashboard-editor", "pj-dashboard-terminal"]
    );
    assert!(claimed_repositories(&snapshot).is_empty());
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let report = reconcile(&store, &adapter, crate::now_ms()).unwrap();
    assert!(report.stopped.is_none());
    assert_eq!(report.created, 0);
    assert!(stamps(&store).is_empty());
}

/// Entorhinal's recorded lists, with `resolve_remote` answering as it does for
/// the folders in them: nothing about a checkout on another computer.
#[test]
fn a_checkout_on_another_computer_counts_as_the_projects_own() {
    let samples: Vec<Value> = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/projects-shared-repositories-v1/shared-repositories.json"
    ))
    .unwrap();
    let registry = Registry::empty();
    for (repo, project) in [("atlas", "pj-atlas"), ("field-notes", "pj-notes")] {
        registry.answer("octo", repo, RemoteResolution::Found(project.into()));
    }
    registry.answer("octo", "atlas-docs", RemoteResolution::None);
    registry.answer("cortexkit", "plexus", RemoteResolution::None);
    let show = |case: usize| {
        *registry.projects.lock().unwrap() = samples[case]["reply"]["result"].clone();
    };
    let of_atlas = || {
        let among = [
            "octo/atlas",
            "octo/atlas-docs",
            "octo/field-notes",
            "cortexkit/plexus",
        ];
        repositories_of(
            &registry.enumerate().unwrap(),
            &["pj-atlas".to_owned()].into(),
            &among.map(str::to_owned).into(),
        )
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>()
    };
    let (store, _, _) = fixture();
    bind(&store, "octo/atlas-docs");
    let labels = || {
        store
            .repository_watches()
            .unwrap()
            .into_iter()
            .map(|watch| (watch.repo, watch.project_id))
            .collect::<BTreeSet<_>>()
    };
    let label = |project: Option<&str>| [("atlas-docs".into(), project.map(str::to_owned))].into();

    show(0);
    assert_eq!(of_atlas(), ["octo/atlas", "octo/atlas-docs"]);
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(report.created, 2);
    assert_eq!(labels(), label(Some("pj-atlas")));
    // The others have no bot, whether their folder is here or elsewhere.
    assert_eq!(
        report.unbound_owned_remotes,
        ["cortexkit/plexus", "octo/atlas", "octo/field-notes"]
    );
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!((report.created, report.changed), (0, 0));

    // The other computer dropped its folder of the bot's repository. That looks
    // the same as one that hasn't reported yet, so the label waits three days.
    show(1);
    assert_eq!(of_atlas(), ["octo/atlas"]);
    let missing = crate::now_ms();
    for (days, expected) in [(0, Some("pj-atlas")), (2, Some("pj-atlas")), (3, None)] {
        reconcile(&store, &registry, missing + days * 86_400_000).unwrap();
        assert_eq!(labels(), label(expected), "day {days}");
    }
}

/// `resolve_remote` goes on naming the project with the folder here. A new
/// watch wouldn't be made then, so an old one must not keep its label.
#[test]
fn a_second_project_on_another_computer_takes_the_label_away() {
    let (store, _, _) = fixture();
    bind(&store, "owner/repo");
    let registry = Registry::empty();
    registry.own("owner", "repo");
    assert_eq!(
        reconcile(&store, &registry, crate::now_ms())
            .unwrap()
            .created,
        2
    );
    let mut other = project_without_remotes("other");
    other["roots"] = json!([]);
    other["rootRecords"] = json!([]);
    other["sharedRepositories"] = json!(["owner/repo"]);
    registry.projects.lock().unwrap()["projects"]
        .as_array_mut()
        .unwrap()
        .push(other);
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(report.changed, 2);
    assert_eq!(report.contested, ["owner/repo"]);
    let labels = stamps(&store);
    assert_eq!(labels.len(), 2, "the bot still watches it");
    assert!(labels.iter().all(|(_, project, _)| project.is_none()));
}

#[test]
fn owned_but_unbound_remote_creates_nothing_and_is_summarized_once() {
    let (store, _, _) = fixture();
    let registry = Registry::empty();
    registry.own("OWNER", "REPO");
    // Duplicate roots for the same remote must not duplicate the summary.
    let root = registry.projects.lock().unwrap()["projects"][0]["rootRecords"][0].clone();
    registry.projects.lock().unwrap()["projects"][0]["rootRecords"]
        .as_array_mut()
        .unwrap()
        .push(root);
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(report.created, 0);
    assert_eq!(report.unbound_owned_remotes, vec!["owner/repo"]);
    assert!(stamps(&store).is_empty());
    assert_eq!(audit_count(&store), 0);
}

#[test]
fn case_only_bot_binding_match_creates_owned_pair() {
    let (store, _, _) = fixture();
    bind(&store, "OwNeR/RePo");
    let registry = Registry::empty();
    registry.own("OWNER", "REPO");
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    assert_eq!(report.created, 2);
    assert!(report.unbound_owned_remotes.is_empty());
    assert_eq!(stamps(&store).len(), 2);
}

#[test]
fn unconfirmed_hand_watches_exclude_unanswered_and_unqueried_watches() {
    let (store, _, _) = fixture();
    let mut watches = Vec::new();
    for repo in ["a", "b", "c", "d"] {
        let row = watch(&store, "owner", repo);
        store
            .set_subscription_project("direct", &row.subscription_id, Some("manual"))
            .unwrap();
        watches.push(row);
    }
    let before = stamps(&store);
    let registry = Registry::empty();
    registry.answer("owner", "a", RemoteResolution::None);
    registry.answer("owner", "b", RemoteResolution::Ambiguous);
    registry.answer("owner", "c", RemoteResolution::Unavailable);
    registry.answer("owner", "d", RemoteResolution::Found("not-queried".into()));
    let report = reconcile(&store, &registry, crate::now_ms()).unwrap();
    let mut unconfirmed = vec![
        watches[0].subscription_id.clone(),
        watches[1].subscription_id.clone(),
    ];
    unconfirmed.sort();
    let mut deferred = vec![
        watches[2].subscription_id.clone(),
        watches[3].subscription_id.clone(),
    ];
    deferred.sort();
    assert_eq!(
        report.unconfirmed_hand, unconfirmed,
        "only answered non-Found watches are unconfirmed"
    );
    assert_eq!(report.deferred_hand, deferred);
    assert_eq!(
        report.stopped,
        Some(Stopped::unanswered(Some(("owner".into(), "c".into()))))
    );
    assert_eq!(registry.calls.lock().unwrap().len(), 3);
    assert_eq!(stamps(&store), before);
}

#[path = "app_repository_ownership_tests.rs"]
mod app;
