//! Coverage and `events_get` are asked on the same route with the same store, so
//! that the promise made here is checked against what a Fonso can then read.
use super::*;
use crate::events_get_projects_tests::Fleet;
use crate::events_get_tests::{basal_flow_scope, seed_agent_binding, seed_test_events};
use plexus_core::{
    agent_projects::AgentProjects,
    github_identity::{PrefrontalRouteError, PrefrontalRoutePeer},
    repository_ownership::EntorhinalRepositoryRegistry,
    test_scratch::Scratch,
};
use std::sync::Mutex;

const ALPHA: &str = "example-org/alpha";

/// Agents and Projects, listing which project has a folder of which repository.
pub(crate) struct Folders(Mutex<FolderState>);

#[derive(Default)]
struct FolderState {
    /// `(project, owner, name)`
    remotes: Vec<(String, String, String)>,
    unreadable: Option<String>,
    down: bool,
    asked: usize,
}

impl Folders {
    /// Each folder is `(project, owner, name)`.
    pub(crate) fn of(remotes: &[(&str, &str, &str)]) -> Arc<Self> {
        let remotes = remotes
            .iter()
            .map(|(project, owner, repo)| {
                (
                    (*project).to_owned(),
                    (*owner).to_owned(),
                    (*repo).to_owned(),
                )
            })
            .collect();
        Arc::new(Self(Mutex::new(FolderState {
            remotes,
            ..Default::default()
        })))
    }

    pub(crate) fn set_down(&self, down: bool) {
        self.0.lock().unwrap().down = down;
    }
}

impl PrefrontalRoutePeer for Folders {
    fn call(&self, operation: &str, _: Value) -> Result<Value, PrefrontalRouteError> {
        assert_eq!(operation, "enumerate");
        let mut state = self.0.lock().unwrap();
        state.asked += 1;
        if state.down {
            return Err(PrefrontalRouteError::NotSent);
        }
        let projects: Vec<Value> = ["project-1", "project-2"]
            .iter()
            .map(|project| {
                let remotes: Vec<Value> = state
                    .remotes
                    .iter()
                    .filter(|(of, ..)| of == project)
                    .map(|(_, owner, repo)| {
                        json!({"name": "origin", "owner": owner, "repo": repo, "owned": true})
                    })
                    .collect();
                let identity = if state.unreadable.as_deref() == Some(*project) {
                    "unverifiable"
                } else {
                    "unbound"
                };
                json!({"projectId": project, "name": project, "roots": ["/synthetic"],
                    "implicit": false, "refKind": "local", "rootRecords": [{"root": "/synthetic",
                    "identity": identity, "approval": {"state": "unapproved"}, "remotes": remotes}]})
            })
            .collect();
        Ok(
            json!({"result": {"projects": projects, "workspaces": [], "generation": 1,
            "incarnation": "synthetic"}}),
        )
    }
}

struct Fixture {
    scratch: Scratch,
    state: Arc<ModuleState>,
    fleet: Arc<Fleet>,
    folders: Arc<Folders>,
    event: String,
}

impl Fixture {
    /// Ada's `project-1` has a folder of `example-org/alpha`, whose watches are
    /// active and have found an event. Lin works in `project-2`.
    fn new() -> Self {
        let scratch = Scratch::database("github_repository_coverage");
        let store = Arc::new(crate::test_support::open_file_store(scratch.path()));
        let (event, _) = seed_test_events(scratch.path(), &store);
        let fleet = Fleet::of(&[
            ("ada", "head", "project-1", "workspace-1"),
            ("lin", "head", "project-2", "workspace-1"),
            ("boss", "workspace_head", "", "workspace-1"),
            ("ivy", "assistant", "", ""),
        ]);
        let folders = Arc::new(Folders(Mutex::default()));
        let mut runtime = runtime_for_test(store);
        runtime.agent_projects = AgentProjects::new(Some(fleet.clone()));
        runtime.repository_registry =
            Some(Arc::new(EntorhinalRepositoryRegistry::new(folders.clone())));
        // Looking up a flow's audience would fail: nothing here may need it.
        runtime.flow_audiences = flow_audience::FlowAudiences::new(None);
        let fixture = Self {
            scratch,
            state: Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            fleet,
            folders,
            event,
        };
        fixture.run(
            "UPDATE trigger_subscriptions SET fixed_args='{\"owner\":\"Example-Org\",\"repo\":\"Alpha\"}'",
        );
        fixture.run("UPDATE event_outbox SET repo='example-org/alpha'");
        fixture.watch_under(Some("project-1"));
        fixture.claim("project-1", "Example-Org", "Alpha");
        fixture
    }

    fn run(&self, sql: &str) {
        rusqlite::Connection::open(self.scratch.path())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn claim(&self, project: &str, owner: &str, repo: &str) {
        self.folders
            .0
            .lock()
            .unwrap()
            .remotes
            .push((project.into(), owner.into(), repo.into()));
    }

    /// Label the watches with a project, and the event as a poll stores it.
    fn watch_under(&self, project: Option<&str>) {
        let source = if project.is_some() {
            "'entorhinal'"
        } else {
            "NULL"
        };
        let project = project.map_or("NULL".into(), |project| format!("'{project}'"));
        self.run(&format!(
            "UPDATE trigger_subscriptions SET project_id={project}, project_source={source},
                other_projects=NULL;
             UPDATE event_outbox SET project={project}, other_projects=NULL"
        ));
    }

    /// `project-2` joins the watches of `project-1`, and the event is one from
    /// after that.
    fn project_2_joins(&self) {
        for table in [
            "trigger_subscriptions",
            "github_app_watches",
            "event_outbox",
        ] {
            self.run(&format!(
                "UPDATE {table} SET other_projects='[\"project-2\"]'"
            ));
        }
    }

    /// GitHub refused the repository five times, as `retry_stopped_watches`
    /// and health find it.
    fn refuse(&self) {
        self.run(
            "UPDATE trigger_subscriptions SET status='suspended', consecutive_vendor_failures=5,
                suspended_reason='circuit_breaker_vendor_failures';
             INSERT OR REPLACE INTO github_repo_id_cache(repo,last_attempt_at_ms,refused_at_ms)
                VALUES ('example-org/alpha',1,1)",
        );
        assert_eq!(
            self.state.store().unreadable_repositories().unwrap(),
            [ALPHA]
        );
    }

    /// CortexKit's GitHub app is connected and may see these repositories. Those
    /// with a project have a watch.
    fn connect_app(&self, repositories: &[(&str, Option<&str>)]) {
        self.run(
            "DELETE FROM github_app_repositories; DELETE FROM github_app_watches;
             INSERT OR REPLACE INTO github_app_state(id,read_at_ms) VALUES (1,1)",
        );
        for (id, (name, project)) in repositories.iter().enumerate() {
            self.run(&format!(
                "INSERT INTO github_app_repositories VALUES ({id},'{name}',1)"
            ));
            if let Some(project) = project {
                self.run(&format!(
                    "INSERT INTO github_app_watches
                         VALUES ({id},'{name}','{project}','github-app:{id}',1,NULL,NULL)"
                ));
            }
        }
    }

    /// `example-org/alpha` is called `example-org/omega` since the app's last list,
    /// and `project-1` still has the folder with the old address. Without a
    /// `project` nothing watches it yet.
    fn rename_alpha(&self, project: Option<&str>) {
        self.connect_app(&[("Example-Org/Omega", project)]);
        self.run("INSERT OR REPLACE INTO github_former_names VALUES ('example-org/alpha',0,1)");
    }

    fn end_app_installation(
        &self,
        reason: Option<plexus_core::storage::github_app::AppDisconnection>,
    ) {
        use plexus_core::storage::github_app::EndedInstallation;
        self.state
            .store()
            .replace_github_app_repositories(
                &[],
                &[EndedInstallation {
                    installation_id: 1,
                    account_login: "example-org".into(),
                    reason,
                    ended_at_ms: 1_798_390_800_000,
                }],
                1_798_390_801_000,
            )
            .unwrap();
    }

    fn another_account_holds_the_organization(&self) {
        use plexus_core::storage::github_app::HeldInstallation;
        let held = HeldInstallation {
            installation_id: 1,
            account_login: "example-org".into(),
        };
        let store = self.state.store();
        store.replace_github_app_list(&[], &[], &[held], 1).unwrap();
    }

    /// Another computer holds `watch.github`; this one has no GitHub key.
    fn watch_elsewhere(&mut self) {
        struct Elsewhere;
        impl crate::role_lease::RolePeer for Elsewhere {
            fn call(&self, _: &str, _: Value) -> Result<Value, ErrorBody> {
                Ok(
                    json!({"role": "watch.github", "epoch": 1, "known": true, "held_here": false,
                    "held_elsewhere": true, "stale": false, "holder": "peer",
                    "holder_name": "Synthetic computer", "source": "claim"}),
                )
            }
        }
        let role = crate::role_lease::RoleLease::new(Arc::new(Elsewhere));
        role.refresh().unwrap();
        assert!(role.held_elsewhere());
        Arc::get_mut(&mut self.state).unwrap().runtime.watch_github = Arc::new(role);
        self.run("DELETE FROM connections");
    }

    async fn call(&self, module: &str, scope: Option<CallScope>, name: &str, args: Value) -> Value {
        crate::test_support::send_tool_call(
            &self.state,
            Principal::Reserved {
                module_id: module.into(),
            },
            scope,
            None,
            name,
            args,
        )
        .await
    }

    async fn ask(&self, agent: &str, repository: &str) -> Value {
        self.call(
            "basal",
            Some(basal_flow_scope(Some(agent))),
            manifest::GITHUB_READ_TOOL,
            json!({"action": ACTION, "repository": repository}),
        )
        .await
    }

    async fn event(&self, agent: &str) -> Value {
        self.call(
            "basal",
            Some(basal_flow_scope(Some(agent))),
            manifest::EVENTS_GET_TOOL,
            json!({"event_key": self.event, "event_name": "github_issue_changed"}),
        )
        .await
    }

    /// `(action, agent, reason)` of the audit rows, and nothing else spent.
    fn audited(&self) -> Vec<(String, Option<String>, String)> {
        let db = rusqlite::Connection::open(self.scratch.path()).unwrap();
        for table in ["github_bot_read_ledger", "reservations"] {
            let spent: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(spent, 0, "a store read must not charge or reserve: {table}");
        }
        let mut rows = db
            .prepare(
                "SELECT action,agent_id,reason_code FROM audit_journal
                 WHERE gate='github_control' ORDER BY rowid",
            )
            .unwrap();
        let rows = rows
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }
}

fn covered() -> Value {
    json!({"result": {"covered": true}})
}

fn refusal(agent_projects: &Value) {
    assert_eq!(
        agent_projects["error"],
        json!({
            "code": "agent_projects_unavailable",
            "message": "could not check which projects this Fonso belongs to; try again later",
            "retryable": true,
        }),
        "{agent_projects}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn covered_means_that_the_same_route_reads_the_repositorys_events() {
    let f = Fixture::new();
    for agent in ["ada", "boss"] {
        for repository in [ALPHA, "Example-Org/Alpha", "EXAMPLE-ORG/alpha"] {
            assert_eq!(f.ask(agent, repository).await, covered(), "{repository}");
        }
        assert_eq!(f.event(agent).await["result"]["repo"], ALPHA);
    }
    for agent in ["lin", "ivy", "retired"] {
        assert_eq!(f.ask(agent, ALPHA).await, not_covered("not_your_project"));
        assert_eq!(f.event(agent).await["error"]["code"], "event_not_visible");
    }
}

/// The project on the watches' label, and whether `project-2` stands beside it.
const LABELS: [(Option<&str>, bool); 5] = [
    (None, false),
    (Some(""), false),
    (Some("project-1"), false),
    (Some("project-1"), true),
    (Some("project-2"), false),
];

/// The promise holds exactly when `events_get` shows an event of the watch,
/// whatever project the watch has and whoever's bot is bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_never_disagrees_with_events_get() {
    let f = Fixture::new();
    let mut seen = BTreeSet::new();
    for bot in [None, Some("ada"), Some("lin")] {
        f.run("DELETE FROM github_repo_binding; DELETE FROM github_app_handle");
        if let Some(agent) = bot {
            seed_agent_binding(f.scratch.path(), agent, ALPHA);
        }
        for (project, joined) in LABELS {
            f.watch_under(project);
            if joined {
                f.project_2_joins();
            }
            for agent in ["ada", "lin", "boss", "ivy"] {
                let reply = f.ask(agent, ALPHA).await;
                let promised = reply["result"]["covered"].as_bool().unwrap();
                let read = f.event(agent).await.get("result").is_some();
                assert_eq!(
                    promised, read,
                    "{agent} {project:?} {joined} {bot:?}: {reply}"
                );
                seen.insert(promised);
            }
        }
    }
    assert_eq!(seen.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_nobody_has_is_not_your_project() {
    let f = Fixture::new();
    for name in ["example-org/alhpa", "example-org/alpha.", "other-org/alpha"] {
        assert_eq!(f.ask("ada", name).await, not_covered("not_your_project"));
    }
}

/// The Fonsos of both projects hear about a repository that both have. The ones
/// of a project that has just got it wait until the watches know it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repository_of_several_projects_is_covered_for_each() {
    let f = Fixture::new();
    f.claim("project-2", "example-org", "alpha");
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    assert_eq!(f.ask("lin", ALPHA).await, not_covered("not_watched_yet"));
    assert_eq!(f.row(ALPHA).await["projects"], json!(["project-1"]));

    f.project_2_joins();
    for agent in ["ada", "lin", "boss"] {
        assert_eq!(f.ask(agent, ALPHA).await, covered(), "{agent}");
        assert_eq!(f.event(agent).await["result"]["repo"], ALPHA, "{agent}");
    }
    assert_eq!(
        f.row(ALPHA).await,
        json!({"repository": ALPHA, "covered": true, "projects": ["project-1", "project-2"]})
    );
    assert_eq!(f.ask("ivy", ALPHA).await, not_covered("not_your_project"));
    f.run("UPDATE connections SET status='auth_required'");
    for agent in ["ada", "lin"] {
        assert_eq!(f.ask(agent, ALPHA).await, not_covered("no_github_sign_in"));
    }
    assert!(f.row(ALPHA).await.get("projects").is_none());
}

/// The reasons are checked in this order, so each one hides the later ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_reason_is_named_before_the_later_ones() {
    let f = Fixture::new();
    f.refuse();
    f.run("UPDATE connections SET status='auth_required'");
    assert_eq!(f.ask("lin", ALPHA).await, not_covered("not_your_project"));
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("no_github_sign_in"));
    f.run("DELETE FROM connections");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("no_github_sign_in"));
    let f = Fixture::new();
    f.refuse();
    assert_eq!(
        f.ask("ada", ALPHA).await,
        not_covered("repository_not_readable")
    );
    // Another repository on the same sign-in is still fine.
    f.claim("project-1", "example-org", "beta");
    assert_eq!(
        f.ask("ada", "example-org/beta").await,
        not_covered("not_watched_yet")
    );
    // A pass that failed for another reason isn't a refusal by GitHub.
    f.run("DELETE FROM github_repo_id_cache");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("not_watched_yet"));
    f.run("UPDATE trigger_subscriptions SET status='retired'");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("not_watched_yet"));
}

/// The app needs no key, and it can bring what the key can't read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_github_app_brings_is_covered() {
    use plexus_core::storage::github_app::AppSignIn;
    let (beta, gamma) = ("example-org/beta", "example-org/gamma");
    let f = Fixture::new();
    f.claim("project-1", "example-org", "beta");
    f.claim("project-1", "example-org", "gamma");
    // The spelling of the app's list doesn't matter.
    f.connect_app(&[("Example-Org/Alpha", Some("project-1")), (gamma, None)]);
    let both = async |repository: &str| {
        let told = f.ask("ada", repository).await;
        assert_eq!(
            verdict(&told["result"]),
            verdict(&f.row(repository).await),
            "{told}"
        );
        told
    };

    // Without a key, or with one that needs a new sign-in, the app is all there is.
    for change in [
        "UPDATE connections SET status='auth_required'",
        "DELETE FROM connections",
    ] {
        f.run(change);
        assert_eq!(both(ALPHA).await, covered());
        assert_eq!(both(beta).await, not_covered("repository_not_chosen"));
        assert_eq!(both(gamma).await, not_covered("not_watched_yet"));
    }
    // The key's watch still has the project from before. Nobody polls it, so
    // it promises nothing to that project.
    f.watch_under(Some("project-2"));
    f.folders(|folders| folders.remotes.retain(|(_, _, name)| name != "Alpha"));
    f.claim("project-2", "example-org", "alpha");
    assert_eq!(f.ask("lin", ALPHA).await, not_covered("not_watched_yet"));

    f.state
        .store()
        .set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
    for repository in [ALPHA, beta, gamma] {
        assert_eq!(
            verdict(&f.row(repository).await),
            (Some(false), Some("no_github_sign_in".into()))
        );
    }

    // With a key that works, the key could read what wasn't chosen for the app.
    let f = Fixture::new();
    f.claim("project-1", "example-org", "beta");
    f.connect_app(&[]);
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    assert_eq!(f.ask("ada", beta).await, not_covered("not_watched_yet"));
    f.refuse();
    assert_eq!(
        f.ask("ada", ALPHA).await,
        not_covered("repository_not_readable")
    );
    f.connect_app(&[(ALPHA, None)]);
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("not_watched_yet"));
    f.connect_app(&[(ALPHA, Some("project-1"))]);
    assert_eq!(f.ask("ada", ALPHA).await, covered());
}

/// Every computer reads the app's list by itself. So one that leaves watching
/// GitHub to another computer still knows what wasn't chosen, as long as nobody
/// polls with a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_does_not_watch_knows_what_the_app_brings() {
    let beta = "example-org/beta";
    let mut f = Fixture::new();
    f.claim("project-1", "example-org", "beta");
    f.connect_app(&[(ALPHA, Some("project-1"))]);
    f.watch_elsewhere();
    assert_eq!(f.ask("ada", beta).await, not_covered("not_watched_yet"));
    f.run("UPDATE trigger_subscriptions SET status='retired'");
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    assert_eq!(
        f.ask("ada", beta).await,
        not_covered("repository_not_chosen")
    );
}

/// The folder's address keeps the name from before the rename. Both names get
/// the same answer, and the old one also gets the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_former_name_is_answered_like_the_present_one() {
    use plexus_core::storage::github_app::AppSignIn;
    let omega = "example-org/omega";
    let f = Fixture::new();
    f.run("DELETE FROM connections; UPDATE trigger_subscriptions SET status='retired'");
    let renamed = |mut answer: Value| {
        answer["result"]["current_name"] = json!(omega);
        answer
    };

    f.rename_alpha(Some("project-1"));
    assert_eq!(f.ask("ada", ALPHA).await, renamed(covered()));
    assert_eq!(f.ask("ada", "EXAMPLE-ORG/Omega").await, covered());
    assert_eq!(
        f.rows(&["Example-Org/Alpha", omega]).await,
        [
            json!({"repository": "Example-Org/Alpha", "covered": true, "current_name": omega}),
            json!({"repository": omega, "covered": true}),
        ]
    );
    // Whose it isn't hears nothing about it, also not its name.
    for name in [ALPHA, omega] {
        assert_eq!(f.ask("lin", name).await, not_covered("not_your_project"));
    }

    // Nothing watches it yet, and the folder says whose it is.
    f.rename_alpha(None);
    let not_yet = not_covered("not_watched_yet");
    assert_eq!(f.ask("ada", ALPHA).await, renamed(not_yet.clone()));
    assert_eq!(f.ask("ada", omega).await, not_yet);
    for name in [ALPHA, omega] {
        assert_eq!(
            verdict(&f.row(name).await),
            (Some(false), Some("not_watched_yet".into()))
        );
    }

    // Another project has a folder with the new address.
    f.rename_alpha(Some("project-1"));
    f.claim("project-2", "example-org", "omega");
    assert_eq!(f.ask("ada", ALPHA).await, renamed(covered()));
    assert_eq!(f.ask("lin", omega).await, not_covered("not_watched_yet"));
    f.project_2_joins();
    for agent in ["ada", "lin"] {
        assert_eq!(f.ask(agent, ALPHA).await, renamed(covered()));
        assert_eq!(f.ask(agent, omega).await, covered());
    }
    for row in f.rows(&[ALPHA, omega]).await {
        assert_eq!(row["projects"], json!(["project-1", "project-2"]));
    }

    // Another repository has the name now, and the old folder means that one.
    f.connect_app(&[(omega, Some("project-2")), (ALPHA, Some("project-1"))]);
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    assert_eq!(f.ask("lin", omega).await, covered());

    // Without the app nobody knows the new name.
    f.rename_alpha(Some("project-1"));
    f.state
        .store()
        .set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("no_github_sign_in"));
}

/// Another flow's watch of one item tells this Fonso nothing about the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flows_own_watch_is_no_coverage() {
    let f = Fixture::new();
    f.run("UPDATE trigger_subscriptions SET outside_github_watch=1");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("not_watched_yet"));
    assert_eq!(f.ask("lin", ALPHA).await, not_covered("not_your_project"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_does_not_watch_answers_from_the_shared_watches() {
    let mut f = Fixture::new();
    f.watch_elsewhere();
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    assert!(f.event("ada").await.get("result").is_some());
    assert_eq!(f.ask("lin", ALPHA).await, not_covered("not_your_project"));
    // The other computer shares that it stopped the watches, but not that
    // GitHub refused the repository.
    f.run(
        "UPDATE trigger_subscriptions SET status='suspended',
            suspended_reason='circuit_breaker_vendor_failures'",
    );
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("not_watched_yet"));
}

/// While the other computer is off, nobody is confirmed to watch. Its shared
/// watches still show that a sign-in exists, unless they were made here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_watches_of_a_computer_that_is_off_still_count() {
    let mut f = Fixture::new();
    Arc::get_mut(&mut f.state).unwrap().runtime.without_a_role();
    f.run("DELETE FROM connections");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("no_github_sign_in"));
    f.run(
        "INSERT INTO fleet_watch_seen(key,revision,body) VALUES
         ('s.issue-sub-1','1','{\"kind\":\"subscription\",\"status\":\"active\",\"outside\":0}')",
    );
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    f.run("INSERT INTO github_key_connections VALUES ('conn-github','key_gone',1)");
    assert_eq!(f.ask("ada", ALPHA).await, not_covered("no_github_sign_in"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_question_is_refused_and_never_a_no() {
    let f = Fixture::new();
    f.fleet.set_down(true);
    for agent in ["ada", "lin"] {
        let reply = f.ask(agent, ALPHA).await;
        refusal(&reply);
        assert_eq!(reply["error"], f.event(agent).await["error"]);
    }
    // The Fonso's own bot is enough, as it is for `events_get`.
    seed_agent_binding(f.scratch.path(), "lin", ALPHA);
    f.fleet.asked();
    assert_eq!(f.ask("lin", ALPHA).await, covered());
    assert!(f.event("lin").await.get("result").is_some());
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());
    assert_eq!(f.folders.0.lock().unwrap().asked, 0);

    // The projects are known, but not what is in them.
    f.fleet.set_down(false);
    f.folders.0.lock().unwrap().down = true;
    assert_eq!(f.ask("ada", ALPHA).await, covered());
    refusal(&f.ask("ada", "example-org/beta").await);
    {
        let mut folders = f.folders.0.lock().unwrap();
        folders.down = false;
        folders.unreadable = Some("project-1".into());
    }
    refusal(&f.ask("ada", "example-org/beta").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_calls_are_refused_and_every_call_is_audited_once() {
    let f = Fixture::new();
    let bare = json!({"action": ACTION});
    let mut calls = vec![(bare.clone(), "repository")];
    for repository in [
        json!("alpha"),
        json!("example-org/"),
        json!("/alpha"),
        json!("example-org/alpha/tree"),
        json!("example org/alpha"),
        json!("example-org/.."),
        json!([ALPHA]),
        json!(null),
    ] {
        let mut args = bare.clone();
        args["repository"] = repository;
        calls.push((args, "repository"));
    }
    for field in ["args", "agent_id", "action_digest", "token"] {
        let mut args = bare.clone();
        args["repository"] = json!(ALPHA);
        args[field] = json!({});
        calls.push((args, field));
    }
    let expected = calls.len();
    for (args, field) in calls {
        let reply = f
            .call(
                "basal",
                Some(basal_flow_scope(Some("ada"))),
                manifest::GITHUB_READ_TOOL,
                args,
            )
            .await;
        assert_eq!(reply["error"]["code"], "invalid_request", "{reply}");
        assert_eq!(reply["error"]["field"], field, "{reply}");
    }
    f.ask("ada", ALPHA).await;
    f.fleet.set_down(true);
    f.ask("ada", ALPHA).await;
    let row = |reason: &str| (ACTION.to_owned(), Some("ada".to_owned()), reason.to_owned());
    let mut rows = vec![row("invalid_request"); expected];
    rows.extend([row("allowed"), row("agent_projects_unavailable")]);
    assert_eq!(f.audited(), rows);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_flow_that_runs_as_a_fonso_may_ask() {
    let f = Fixture::new();
    let mut head = basal_flow_scope(Some("ada"));
    head.flow_id = None;
    for (module, scope) in [
        ("basal", Some(basal_flow_scope(None))),
        ("prefrontal", Some(head.clone())),
        ("prefrontal", None),
        ("aft", Some(head)),
    ] {
        let reply = f
            .call(
                module,
                scope,
                manifest::GITHUB_READ_TOOL,
                json!({"action": ACTION, "repository": ALPHA}),
            )
            .await;
        assert_eq!(
            reply["error"]["code"], "events_get_carrier_refused",
            "{reply}"
        );
        assert_eq!(reply["error"]["retryable"], false);
    }
    let refused = (
        ACTION.to_owned(),
        None,
        "events_get_carrier_refused".to_owned(),
    );
    assert_eq!(f.audited(), vec![refused; 4]);
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());
}

/// `(covered, reason)` of one row or one reply of `github.repository.coverage`.
fn verdict(answer: &Value) -> (Option<bool>, Option<String>) {
    (
        answer["covered"].as_bool(),
        answer["reason"].as_str().map(str::to_owned),
    )
}

impl Fixture {
    /// The reply of `github.coverage` on the Alfonso app's own route.
    async fn app(&self, repositories: Value) -> (FrameType, Value) {
        crate::connections_app_tests::AppRoute::desktop(&self.state)
            .await
            .call(
                connections_app::GITHUB_COVERAGE,
                json!({"repositories": repositories}),
            )
            .await
    }

    async fn rows(&self, repositories: &[&str]) -> Vec<Value> {
        let (kind, reply) = self.app(json!(repositories)).await;
        assert_eq!(kind, FrameType::Response, "{reply}");
        assert_eq!(reply.as_object().unwrap().len(), 1);
        serde_json::from_value(reply["repositories"].clone()).unwrap()
    }

    async fn row(&self, repository: &str) -> Value {
        self.rows(&[repository]).await.remove(0)
    }

    fn folders(&self, change: impl FnOnce(&mut FolderState)) {
        change(&mut self.folders.0.lock().unwrap());
    }
}

/// Ada is in `project-1` and Lin in `project-2`, neither has a bot. What the app
/// shows for a repository is what the Fonsos of its project are told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_and_a_fonso_are_told_the_same() {
    let mut seen = BTreeSet::new();
    for sign_in in ["active", "auth_required"] {
        for watches in ["active", "refused", "retired"] {
            let f = Fixture::new();
            match watches {
                "refused" => f.refuse(),
                "retired" => f.run("UPDATE trigger_subscriptions SET status='retired'"),
                _ => {}
            }
            f.run(&format!("UPDATE connections SET status='{sign_in}'"));
            for (label, joined) in LABELS {
                f.watch_under(label);
                if joined {
                    f.project_2_joins();
                }
                for claimants in [&[][..], &["project-1"], &["project-1", "project-2"]] {
                    f.folders(|folders| folders.remotes.clear());
                    for project in claimants {
                        f.claim(project, "Example-Org", "alpha");
                    }
                    let ada = verdict(&f.ask("ada", ALPHA).await["result"]);
                    let lin = verdict(&f.ask("lin", ALPHA).await["result"]);
                    let row = f.row(ALPHA).await;
                    let case =
                        format!("{sign_in} {watches} {label:?} {joined} {claimants:?}: {row}");
                    let app = verdict(&row);
                    let stranger = (Some(false), Some("not_your_project".to_owned()));
                    match claimants.len() {
                        0 if app.1.as_deref() == Some("no_project") => {
                            assert_eq!((&ada, &lin), (&stranger, &stranger), "{case}");
                        }
                        // Nobody claims it now, but the watch still has the
                        // projects from before.
                        0 => {
                            let told = [ada, lin];
                            let told: Vec<_> =
                                told.iter().filter(|told| **told != stranger).collect();
                            assert_eq!(told.len(), if joined { 2 } else { 1 }, "{case}");
                            assert!(told.iter().all(|told| **told == app), "{case}");
                        }
                        1 => assert_eq!(app, ada, "{case}"),
                        _ => {
                            let hearing: Vec<_> = [(&ada, "project-1"), (&lin, "project-2")]
                                .into_iter()
                                .filter(|(told, _)| told.0 == Some(true))
                                .map(|(_, project)| project)
                                .collect();
                            if hearing.is_empty() {
                                assert_eq!((&app, &app), (&ada, &lin), "{case}");
                            } else {
                                assert_eq!(app.0, Some(true), "{case}");
                                assert_eq!(row["projects"], json!(hearing), "{case}");
                            }
                        }
                    }
                    assert_eq!(
                        row.get("projects").is_some(),
                        claimants.len() > 1 && app.0 == Some(true),
                        "{case}"
                    );
                    seen.insert(app.1);
                }
            }
        }
    }
    let seen: Vec<_> = seen.iter().map(|reason| reason.as_deref()).collect();
    assert_eq!(
        seen,
        [
            None,
            Some("no_github_sign_in"),
            Some("no_project"),
            Some("not_watched_yet"),
            Some("repository_not_readable"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_agents_and_projects_cannot_say_is_unknown_for_that_repository_only() {
    let unknown = (None, Some("unknown".to_owned()));
    let beta = "example-org/beta";
    let f = Fixture::new();
    f.folders(|folders| folders.down = true);
    let rows = f.rows(&[ALPHA, beta]).await;
    assert_eq!(verdict(&rows[0]), (Some(true), None));
    assert_eq!(verdict(&rows[1]), unknown);
    assert_eq!(rows[1]["covered"], Value::Null);
    refusal(&f.ask("ada", beta).await);
    // A watch that no Fonso hears of promises nothing.
    f.watch_under(None);
    assert_eq!(verdict(&f.row(ALPHA).await), unknown);
    f.watch_under(Some("project-1"));

    // Of a folder that can't be read, only the repositories are missing that
    // no other folder has.
    f.claim("project-2", "example-org", "gamma");
    f.folders(|folders| {
        folders.down = false;
        folders.unreadable = Some("project-1".into());
    });
    let rows = f.rows(&[ALPHA, beta, "example-org/gamma"]).await;
    assert_eq!(verdict(&rows[0]), (Some(true), None));
    assert_eq!(verdict(&rows[1]), unknown);
    assert_eq!(
        verdict(&rows[2]),
        (Some(false), Some("not_watched_yet".into()))
    );
    // Without anybody to ask it is the same.
    let mut f = Fixture::new();
    Arc::get_mut(&mut f.state)
        .unwrap()
        .runtime
        .repository_registry = None;
    assert_eq!(verdict(&f.row(beta).await), unknown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_gets_one_row_per_name_in_its_order_from_one_look() {
    let f = Fixture::new();
    f.claim("project-2", "example-org", "twice");
    f.claim("project-1", "Example-Org", "Twice");
    let asked = [
        "example-org/unknown",
        "Example-Org/ALPHA",
        "not a name",
        "example-org/twice",
        "",
        ALPHA,
        "example-org/unknown",
    ];
    let rows = f.rows(&asked).await;
    let answered: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row["repository"].as_str().unwrap(),
                row["reason"].as_str().unwrap_or("covered"),
            )
        })
        .collect();
    let reasons = [
        "no_project",
        "covered",
        "invalid_name",
        "not_watched_yet",
        "invalid_name",
        "covered",
        "no_project",
    ];
    assert_eq!(answered, asked.into_iter().zip(reasons).collect::<Vec<_>>());
    assert!(rows[3].get("projects").is_none(), "nobody hears about it");
    assert_eq!(f.folders.0.lock().unwrap().asked, 1);
    // Whose Fonsos work in the projects isn't the app's question, and a read
    // leaves no trace.
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());
    assert!(f.audited().is_empty());

    f.rows(&["no name", "example-org/"]).await;
    assert_eq!(f.folders.0.lock().unwrap().asked, 1, "nothing to ask for");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_asks_for_1_to_100_names() {
    let f = Fixture::new();
    for count in [1, 100] {
        assert_eq!(f.rows(&vec![ALPHA; count]).await.len(), count);
    }
    f.folders(|folders| folders.asked = 0);
    for repositories in [
        json!([]),
        json!(vec![ALPHA; 101]),
        json!(ALPHA),
        json!([1]),
        json!([null]),
        Value::Null,
    ] {
        let (kind, reply) = f.app(repositories).await;
        assert_eq!(kind, FrameType::Error);
        assert_eq!(reply["code"], "invalid_request", "{reply}");
    }
    assert_eq!(f.folders.0.lock().unwrap().asked, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_replies_omit_an_unknown_disconnection_reason_and_keep_working_polls_covered() {
    let f = Fixture::new();
    f.end_app_installation(None);
    assert_eq!(
        f.app(json!([ALPHA])).await.1["repositories"][0],
        json!({
            "repository": ALPHA, "covered": true,
        })
    );
    let coverage = || {
        f.call(
            "basal",
            Some(basal_flow_scope(Some("ada"))),
            manifest::GITHUB_READ_TOOL,
            json!({"action": ACTION, "repository": ALPHA}),
        )
    };
    assert_eq!(coverage().await, json!({"result":{"covered":true}}));

    f.run("DELETE FROM connections");
    assert_eq!(
        coverage().await,
        json!({"result": {
            "covered": false, "reason": "github_account_disconnected", "account": "example-org",
        }})
    );
    assert_eq!(
        f.app(json!([ALPHA])).await.1["repositories"][0],
        json!({
            "repository": ALPHA, "covered": false, "reason": "github_account_disconnected",
            "account": "example-org",
        })
    );
}

/// The replies that the Alfonso app is built against.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_samples_match_the_handlers_replies() {
    use plexus_core::storage::github_app::AppDisconnection;
    let watched = Fixture::new();
    for (project, repo) in [
        ("project-1", "beta"),
        ("project-1", "shared"),
        ("project-2", "shared"),
    ] {
        watched.claim(project, "example-org", repo);
    }
    // The app brings the notices of the repository that two projects have.
    watched.connect_app(&[("example-org/shared", Some("project-1"))]);
    watched.run("UPDATE github_app_watches SET other_projects='[\"project-2\"]'");
    let signed_out = Fixture::new();
    signed_out.run("UPDATE connections SET status='auth_required'");
    let refused = Fixture::new();
    refused.refuse();
    let app_alone = Fixture::new();
    app_alone.run("DELETE FROM connections");
    app_alone.claim("project-1", "example-org", "beta");
    app_alone.connect_app(&[(ALPHA, Some("project-1"))]);
    let disconnected = Fixture::new();
    disconnected.run("DELETE FROM connections");
    disconnected.claim("project-1", "another-org", "beta");
    disconnected.end_app_installation(Some(AppDisconnection::AdminLeft));
    let held = Fixture::new();
    held.run("DELETE FROM connections");
    held.another_account_holds_the_organization();
    let renamed = Fixture::new();
    renamed.run("DELETE FROM connections");
    renamed.rename_alpha(Some("project-1"));
    let unanswered = Fixture::new();
    unanswered.folders(|folders| folders.down = true);
    let many = [
        ALPHA,
        "example-org/beta",
        "Example-Org/Shared",
        "example-org/nobodys",
        "example-org",
        ALPHA,
    ];
    let mut samples = Vec::new();
    for (name, fixture, repositories, expected) in [
        (
            "several-repositories.json",
            &watched,
            &many[..],
            &[
                "covered",
                "not_watched_yet",
                "covered",
                "no_project",
                "invalid_name",
                "covered",
            ][..],
        ),
        (
            "no-github-sign-in.json",
            &signed_out,
            &[ALPHA],
            &["no_github_sign_in"],
        ),
        (
            "repository-not-readable.json",
            &refused,
            &[ALPHA],
            &["repository_not_readable"],
        ),
        (
            "account-disconnected.json",
            &disconnected,
            &[ALPHA, "another-org/beta"],
            &["github_account_disconnected", "repository_not_chosen"],
        ),
        (
            "account-held-elsewhere.json",
            &held,
            &[ALPHA],
            &["github_account_held_elsewhere"],
        ),
        (
            "repository-not-chosen.json",
            &app_alone,
            &[ALPHA, "example-org/beta"],
            &["covered", "repository_not_chosen"],
        ),
        (
            "renamed.json",
            &renamed,
            &[ALPHA, "example-org/omega"],
            &["covered", "covered"],
        ),
        (
            "unknown.json",
            &unanswered,
            &[ALPHA, "example-org/beta"],
            &["covered", "unknown"],
        ),
        ("refused-empty-list.json", &watched, &[], &[]),
    ] {
        let (kind, body) = fixture.app(json!(repositories)).await;
        let rows = body["repositories"].as_array().cloned().unwrap_or_default();
        let answers: Vec<_> = rows
            .iter()
            .map(|row| row["reason"].as_str().unwrap_or("covered"))
            .collect();
        assert_eq!(answers, expected, "{name}: {body}");
        let request = json!({"method": connections_app::GITHUB_COVERAGE,
            "params": {"repositories": repositories}});
        let reply = json!({"type": format!("{kind:?}"), "body": body});
        samples.push((name, json!({"request": request, "reply": reply})));
    }
    crate::test_fixtures::check_captured_samples(
        "github-coverage-v1",
        "PLEXUS_REGENERATE_GITHUB_COVERAGE_SAMPLES",
        samples,
    );
}

/// The replies that Automations replays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn samples_match_the_handlers_replies() {
    use plexus_core::storage::github_app::AppDisconnection;
    use std::fmt::Write;
    let regenerate =
        std::env::var_os("PLEXUS_REGENERATE_GITHUB_REPOSITORY_COVERAGE_SAMPLES").is_some();
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/github-repository-coverage-v1");
    let watched = Fixture::new();
    watched.claim("project-1", "example-org", "beta");
    let signed_out = Fixture::new();
    signed_out.run("UPDATE connections SET status='auth_required'");
    let refused = Fixture::new();
    refused.refuse();
    let app_alone = Fixture::new();
    app_alone.run("DELETE FROM connections");
    app_alone.connect_app(&[]);
    let disconnected = Fixture::new();
    disconnected.run("DELETE FROM connections");
    disconnected.end_app_installation(Some(AppDisconnection::AdminLeft));
    let held = Fixture::new();
    held.run("DELETE FROM connections");
    held.another_account_holds_the_organization();
    let shared = Fixture::new();
    shared.claim("project-2", "example-org", "alpha");
    shared.project_2_joins();
    let renamed = Fixture::new();
    renamed.run("DELETE FROM connections");
    renamed.rename_alpha(Some("project-1"));
    let unanswered = Fixture::new();
    unanswered.fleet.set_down(true);

    let mut sums = String::new();
    for (name, fixture, agent, repository, expected) in [
        (
            "account-disconnected",
            &disconnected,
            Some("ada"),
            ALPHA,
            "github_account_disconnected",
        ),
        (
            "account-held-elsewhere",
            &held,
            Some("ada"),
            ALPHA,
            "github_account_held_elsewhere",
        ),
        ("covered", &watched, Some("ada"), ALPHA, "true"),
        (
            "no-github-sign-in",
            &signed_out,
            Some("ada"),
            ALPHA,
            "no_github_sign_in",
        ),
        (
            "not-watched-yet",
            &watched,
            Some("ada"),
            "example-org/beta",
            "not_watched_yet",
        ),
        (
            "not-your-project",
            &watched,
            Some("ada"),
            "example-org/alpha.",
            "not_your_project",
        ),
        (
            "refused-needs-fonso",
            &watched,
            None,
            ALPHA,
            "events_get_carrier_refused",
        ),
        (
            "refused-projects-unavailable",
            &unanswered,
            Some("ada"),
            ALPHA,
            "agent_projects_unavailable",
        ),
        ("renamed", &renamed, Some("ada"), ALPHA, "true"),
        (
            "repository-not-chosen",
            &app_alone,
            Some("ada"),
            ALPHA,
            "repository_not_chosen",
        ),
        (
            "repository-not-readable",
            &refused,
            Some("ada"),
            ALPHA,
            "repository_not_readable",
        ),
        ("several-projects", &shared, Some("lin"), ALPHA, "true"),
    ] {
        let scope = basal_flow_scope(agent);
        let arguments = json!({"action": ACTION, "repository": repository});
        let route =
            json!({"carrier": "reserved:basal", "flow_id": scope.flow_id, "agent_id": agent});
        let reply = fixture
            .call(
                "basal",
                Some(scope),
                manifest::GITHUB_READ_TOOL,
                arguments.clone(),
            )
            .await;
        let answer = ["/error/code", "/result/reason", "/result/covered"]
            .iter()
            .find_map(|member| reply.pointer(member))
            .map(|member| member.as_str().map_or(member.to_string(), str::to_owned));
        assert_eq!(answer.as_deref(), Some(expected), "{name}: {reply}");
        let sample = json!({
            "route": route,
            "request": {"name": manifest::GITHUB_READ_TOOL, "arguments": arguments},
            "reply": reply,
        });
        let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
        writeln!(
            sums,
            "{}  {name}.json",
            plexus_core::jcs::sha256_hex(bytes.as_bytes())
        )
        .unwrap();
        let file = directory.join(format!("{name}.json"));
        if regenerate {
            std::fs::write(&file, &bytes).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), bytes, "{name}");
    }
    let readme = std::fs::read(directory.join("README.md")).unwrap();
    writeln!(sums, "{}  README.md", plexus_core::jcs::sha256_hex(&readme)).unwrap();
    let file = directory.join("SHA256SUMS");
    if regenerate {
        std::fs::write(&file, &sums).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), sums);
}
