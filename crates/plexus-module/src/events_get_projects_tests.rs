//! `events_get` for a flow that runs as a Fonso: which stored events its
//! projects let it read, through the real store and the tool call path.
use super::*;
use crate::events_get_tests::{basal_flow_scope, seed_agent_binding, seed_test_events};
use plexus_core::{
    agent_projects::AgentProjects,
    github_identity::{PrefrontalRouteError, PrefrontalRoutePeer},
    test_scratch::Scratch,
};
use std::sync::Mutex;

/// Agents and Projects, answering `agent.fleet_identity` from the recorded
/// replies of the real handler with the test's own Fonsos in the list.
pub(super) struct Fleet(Mutex<FleetState>);

struct FleetState {
    agents: Vec<Value>,
    generation: u64,
    /// How many of the next questions get no answer.
    down: usize,
    asked: Vec<Value>,
}

impl Fleet {
    /// Each Fonso is `(id, role, project, workspace)`; "" leaves that
    /// placement out, as the handler does.
    pub(super) fn of(agents: &[(&str, &str, &str, &str)]) -> Arc<Self> {
        let fleet = Self(Mutex::new(FleetState {
            agents: Vec::new(),
            generation: 6,
            down: 0,
            asked: Vec::new(),
        }));
        fleet.place(agents);
        Arc::new(fleet)
    }

    fn place(&self, agents: &[(&str, &str, &str, &str)]) {
        let row = recorded(0)["result"]["agents"][0].clone();
        let mut state = self.0.lock().unwrap();
        state.generation += 1;
        state.agents = agents
            .iter()
            .map(|(id, role, project, workspace)| {
                let mut row = row.clone();
                row["agentId"] = json!(id);
                row["role"] = json!(role);
                for (member, id) in [("project", project), ("workspace", workspace)] {
                    if id.is_empty() {
                        row.as_object_mut().unwrap().remove(member);
                    } else {
                        row[member] = json!({"id": id, "name": id});
                    }
                }
                row
            })
            .collect();
    }

    pub(super) fn set_down(&self, down: bool) {
        self.set_down_for(if down { usize::MAX } else { 0 });
    }

    pub(super) fn set_down_for(&self, questions: usize) {
        self.0.lock().unwrap().down = questions;
    }

    /// The params of every call since the last look.
    pub(super) fn asked(&self) -> Vec<Value> {
        std::mem::take(&mut self.0.lock().unwrap().asked)
    }
}

fn recorded(index: usize) -> Value {
    let records: Value = serde_json::from_str(include_str!(
        "../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json"
    ))
    .unwrap();
    records[index]["reply"].clone()
}

impl PrefrontalRoutePeer for Fleet {
    fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
        assert_eq!(operation, "agent.fleet_identity");
        let mut state = self.0.lock().unwrap();
        state.asked.push(params.clone());
        if state.down > 0 {
            state.down -= 1;
            return Err(PrefrontalRouteError::NotSent);
        }
        if params
            .as_object()
            .is_none_or(|params| params.keys().any(|key| key != "token"))
        {
            return Ok(recorded(2));
        }
        let token = format!("0123456789abcdef:{}", state.generation);
        let unchanged = params.get("token") == Some(&json!(token));
        let mut reply = recorded(usize::from(unchanged));
        reply["result"]["token"] = json!(token);
        reply["result"]["generation"] = json!(state.generation);
        if !unchanged {
            reply["result"]["agents"] = json!(state.agents);
        }
        Ok(reply)
    }
}

const ISSUE: &str = "github_issue_changed";
const CI: &str = "github_ci_run_completed";
const UNKNOWN_KEY: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

struct Fixture {
    scratch: Scratch,
    state: Arc<ModuleState>,
    fleet: Arc<Fleet>,
    issue: String,
    ci: String,
}

impl Fixture {
    /// An issue event and a CI event of `owner/repo`, both stored under
    /// `project-1`. No bot is set up.
    fn new(agents: &[(&str, &str, &str, &str)]) -> Self {
        let scratch = Scratch::database("events_get_projects");
        let store = Arc::new(crate::test_support::open_file_store(scratch.path()));
        let (issue, ci) = seed_test_events(scratch.path(), &store);
        let fleet = Fleet::of(agents);
        let mut runtime = runtime_for_test(store);
        runtime.agent_projects = AgentProjects::new(Some(fleet.clone()));
        Self {
            scratch,
            state: Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            fleet,
            issue,
            ci,
        }
    }

    fn store_under(&self, key: &str, project: Option<&str>) {
        assert_eq!(
            self.sql()
                .execute(
                    "UPDATE event_outbox SET project=?2 WHERE event_key=?1",
                    rusqlite::params![key, project],
                )
                .unwrap(),
            1
        );
    }

    fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.scratch.path()).unwrap()
    }

    async fn get(&self, agent: &str, key: &str, name: &str, version: u8) -> Value {
        crate::test_support::send_tool_call(
            &self.state,
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(basal_flow_scope(Some(agent))),
            None,
            manifest::EVENTS_GET_TOOL,
            json!({"event_key": key, "event_name": name, "version": version}),
        )
        .await
    }

    async fn reads(&self, agent: &str, key: &str, name: &str) -> bool {
        let reply = self.get(agent, key, name, 1).await;
        if reply.get("result").is_some() {
            return true;
        }
        assert_not_visible(&reply);
        false
    }
}

fn assert_not_visible(reply: &Value) {
    assert_eq!(reply["error"]["code"], "event_not_visible", "{reply}");
    assert_eq!(reply["error"]["retryable"], false, "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_fonso_without_a_bot_reads_its_own_projects_events_only() {
    let f = Fixture::new(&[
        ("ada", "head", "project-1", "workspace-1"),
        ("hal", "hiree", "project-1", "workspace-1"),
        ("lin", "head", "project-2", "workspace-1"),
        ("future", "reviewer", "project-1", "workspace-1"),
    ]);
    for agent in ["ada", "hal", "future"] {
        for version in [1, 2] {
            let reply = f.get(agent, &f.issue, ISSUE, version).await;
            assert_eq!(reply["result"]["event_key"], f.issue, "{agent}: {reply}");
            assert_eq!(reply["result"]["repo"], "owner/repo");
            assert!(!reply["result"]["body"].as_str().unwrap().is_empty());
        }
        assert!(f.reads(agent, &f.ci, CI).await);
    }
    for version in [1, 2] {
        assert_not_visible(&f.get("lin", &f.issue, ISSUE, version).await);
    }
    // A Fonso that is retired isn't listed, just like one that never was.
    assert!(!f.reads("retired", &f.issue, ISSUE).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workspace_head_reads_every_project_of_its_workspace() {
    let f = Fixture::new(&[
        ("boss", "workspace_head", "", "workspace-1"),
        ("ada", "head", "project-1", "workspace-1"),
        ("lin", "head", "project-2", "workspace-1"),
        ("sam", "head", "project-3", "workspace-2"),
    ]);
    f.store_under(&f.ci, Some("project-2"));
    assert!(f.reads("boss", &f.issue, ISSUE).await);
    assert!(f.reads("boss", &f.ci, CI).await);
    f.store_under(&f.ci, Some("project-3"));
    assert!(!f.reads("boss", &f.ci, CI).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_assistant_reads_no_projects_events() {
    let f = Fixture::new(&[
        ("ivy", "assistant", "", ""),
        // The registry places no assistant, but a placement wouldn't count.
        ("ivo", "assistant", "project-1", "workspace-1"),
    ]);
    for agent in ["ivy", "ivo"] {
        assert!(!f.reads(agent, &f.issue, ISSUE).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_without_a_project_belongs_to_nobody() {
    let f = Fixture::new(&[
        ("ada", "head", "project-1", "workspace-1"),
        ("unplaced", "head", "", ""),
        ("blank", "head", " ", " "),
    ]);
    for project in [None, Some(""), Some(" ")] {
        f.store_under(&f.issue, project);
        for agent in ["ada", "unplaced", "blank"] {
            assert!(
                !f.reads(agent, &f.issue, ISSUE).await,
                "{agent} {project:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bot_binding_neither_limits_nor_needs_the_projects() {
    let f = Fixture::new(&[
        ("ada", "head", "project-1", "workspace-1"),
        ("lin", "head", "project-2", "workspace-1"),
    ]);
    // The repository is bound to Lin's bot, but it is Ada's project's.
    seed_agent_binding(f.scratch.path(), "lin", "owner/repo");
    assert!(f.reads("ada", &f.issue, ISSUE).await);
    assert_eq!(f.fleet.asked().len(), 1);

    // Lin's bot is enough. Agents and Projects isn't asked, so it may be down.
    f.fleet.set_down(true);
    assert!(f.reads("lin", &f.issue, ISSUE).await);
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_item_the_flow_watches_needs_no_project() {
    let f = Fixture::new(&[]);
    let now = plexus_core::now_ms();
    let sql = f.sql();
    sql.execute(
        "UPDATE event_outbox SET hub_item_number=7 WHERE event_key=?1",
        [&f.issue],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO github_outside_watches VALUES
         ('flow-100','ada','owner/repo','issue',7,?1,'issue-sub-1',?2,?3,?3,101)",
        [now + 3_600_000, now - 3_600_000, now],
    )
    .unwrap();
    f.fleet.set_down(true);
    assert!(f.reads("ada", &f.issue, ISSUE).await);
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());

    // The same flow running as another Fonso doesn't have this watch.
    f.fleet.set_down(false);
    assert!(!f.reads("lin", &f.issue, ISSUE).await);
    assert_eq!(f.fleet.asked().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_and_foreign_events_cannot_be_told_apart() {
    let f = Fixture::new(&[("lin", "head", "project-2", "workspace-1")]);
    for version in [1, 2] {
        for down in [false, true] {
            f.fleet.set_down(down);
            let foreign = f.get("lin", &f.issue, ISSUE, version).await;
            assert_eq!(f.fleet.asked().len(), 1);
            let unknown = f.get("lin", UNKNOWN_KEY, ISSUE, version).await;
            assert_eq!(f.fleet.asked().len(), 1);
            assert_eq!(foreign, unknown);
            if !down {
                assert_not_visible(&foreign);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_question_is_retryable_and_then_readable() {
    let f = Fixture::new(&[("ada", "head", "project-1", "workspace-1")]);
    let refusal = json!({
        "code": "agent_projects_unavailable",
        "message": "could not check which projects this Fonso belongs to; try again later",
        "retryable": true,
    });
    f.fleet.set_down(true);
    assert_eq!(f.get("ada", &f.issue, ISSUE, 1).await["error"], refusal);
    f.fleet.set_down(false);
    assert!(f.reads("ada", &f.issue, ISSUE).await);
    // An earlier answer doesn't stand in for a missing one.
    f.fleet.set_down(true);
    assert_eq!(f.get("ada", &f.issue, ISSUE, 1).await["error"], refusal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_moved_out_of_a_project_stops_reading_at_once() {
    let f = Fixture::new(&[("ada", "head", "project-1", "workspace-1")]);
    assert!(f.reads("ada", &f.issue, ISSUE).await);
    assert!(f.reads("ada", &f.issue, ISSUE).await);
    f.fleet
        .place(&[("ada", "head", "project-2", "workspace-1")]);
    assert!(!f.reads("ada", &f.issue, ISSUE).await);
    // Every read asked, and sent the token of the last complete reply.
    assert_eq!(
        f.fleet.asked(),
        [
            json!({}),
            json!({"token": "0123456789abcdef:7"}),
            json!({"token": "0123456789abcdef:7"}),
        ]
    );
}

/// Only a flow stamped with a Fonso reads by project: a flow without one and
/// Agent Coordination, even on a route that names a Fonso, read as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_callers_never_read_by_project() {
    let f = Fixture::new(&[("ada", "head", "project-1", "workspace-1")]);
    let mut coordination = basal_flow_scope(Some("ada"));
    coordination.flow_id = None;
    for (module, scope) in [
        ("basal", basal_flow_scope(None)),
        ("prefrontal", coordination),
    ] {
        let reply = crate::test_support::send_tool_call(
            &f.state,
            Principal::Reserved {
                module_id: module.into(),
            },
            Some(scope),
            None,
            manifest::EVENTS_GET_TOOL,
            json!({"event_key": f.ci, "event_name": CI}),
        )
        .await;
        assert_not_visible(&reply);
    }
    assert_eq!(f.fleet.asked(), Vec::<Value>::new());
}
