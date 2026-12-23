//! Which projects a Fonso belongs to, as the agent registry (module
//! `entorhinal`) places it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use cortexkit_agent_identity::{
    AgentFleetIdentityParams, AgentFleetIdentityReply, FleetAgentIdentity, FleetAgentRole, Outcome,
    Presence,
};
use serde_json::Value;

use crate::github_identity::{AnswerFailure, PrefrontalRoutePeer};

const FLEET_IDENTITY_OPERATION: &str = "agent.fleet_identity";

/// The registry couldn't be asked, refused, or gave no usable answer. That says
/// nothing about the Fonso, so a caller must not treat it as "no projects".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectsUnavailable;

/// Every live Fonso's projects, from one complete registry reply.
struct Fleet {
    token: String,
    projects: BTreeMap<String, BTreeSet<String>>,
}

/// Asks the registry on every read. The last complete reply is kept only so
/// that the registry can answer "unchanged" to its token instead of listing
/// every Fonso again; it is never an answer by itself, because a Fonso that
/// was moved out of a project must lose access at once.
pub struct AgentProjects {
    peer: Option<Arc<dyn PrefrontalRoutePeer>>,
    last: Mutex<Option<Arc<Fleet>>>,
}

impl AgentProjects {
    /// Without a peer every read is [`ProjectsUnavailable`]. The peer must
    /// bound its calls itself.
    pub fn new(peer: Option<Arc<dyn PrefrontalRoutePeer>>) -> Self {
        Self {
            peer,
            last: Mutex::new(None),
        }
    }

    /// A registry that answers and knows no Fonso.
    #[cfg(any(test, feature = "test-support"))]
    pub fn without_agents() -> Self {
        struct Nobody;
        impl PrefrontalRoutePeer for Nobody {
            fn call(
                &self,
                _operation: &str,
                _params: Value,
            ) -> Result<Value, crate::github_identity::PrefrontalRouteError> {
                Ok(serde_json::json!({"result": {
                    "generation": 0, "incarnation": "nobody", "logPosition": 0,
                    "token": "nobody:0", "unchanged": false, "agents": []
                }}))
            }
        }
        Self::new(Some(Arc::new(Nobody)))
    }

    /// The ids of the projects `agent_id` belongs to now. A retired, unknown
    /// or missing Fonso has none.
    pub fn of(&self, agent_id: &str) -> Result<BTreeSet<String>, ProjectsUnavailable> {
        let fleet = self.fleet().map_err(|reason| {
            tracing::warn!(
                target: "governance",
                %reason,
                "could not read which projects a Fonso belongs to"
            );
            ProjectsUnavailable
        })?;
        Ok(fleet.projects.get(agent_id).cloned().unwrap_or_default())
    }

    fn fleet(&self) -> Result<Arc<Fleet>, String> {
        let peer = self.peer.as_ref().ok_or("the route is not configured")?;
        // Copy the last reply out, so the lock is free during the call and
        // simultaneous reads each ask by themselves. An "unchanged" answer is
        // about the token this call sent, not about whatever another read may
        // have stored meanwhile.
        let last = self.last.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let token = last.as_ref().map_or(Presence::Missing, |fleet| {
            Presence::Present(fleet.token.clone().into())
        });
        let params = serde_json::to_value(AgentFleetIdentityParams::new(token))
            .map_err(|error| error.to_string())?;
        let reply = peer
            .call_answered(FLEET_IDENTITY_OPERATION, params)
            .map_err(|failure| match failure {
                AnswerFailure::NoAnswer => "no answer".to_owned(),
                AnswerFailure::Refused(code) => refused(code.as_deref().unwrap_or("no code")),
            })?;
        let reply = decode(reply)?;
        match (reply.unchanged, reply.agents, last) {
            (true, Presence::Missing, Some(last)) if last.token == reply.token => Ok(last),
            (false, Presence::Present(agents), _) => {
                let fleet = Arc::new(Fleet {
                    token: reply.token,
                    projects: projects_by_agent(&agents)?,
                });
                *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&fleet));
                Ok(fleet)
            }
            _ => Err("the reply contradicts itself or the token sent".to_owned()),
        }
    }
}

fn refused(code: &str) -> String {
    format!("refused: {}", crate::text::refusal_echo(code))
}

fn decode(mut reply: Value) -> Result<AgentFleetIdentityReply, String> {
    // The registry omits a placement a Fonso doesn't have. Read a null one, or
    // one with a null id, the same way: it places that Fonso nowhere and is no
    // reason to refuse the reply for all the others.
    if let Some(agents) = reply
        .pointer_mut("/result/agents")
        .and_then(Value::as_array_mut)
    {
        for agent in agents.iter_mut().filter_map(Value::as_object_mut) {
            for placement in ["project", "workspace"] {
                if agent.get(placement).is_some_and(|placement| {
                    placement.is_null() || placement.get("id").is_some_and(Value::is_null)
                }) {
                    agent.remove(placement);
                }
            }
        }
    }
    match serde_json::from_value::<Outcome<AgentFleetIdentityReply>>(reply) {
        Ok(Outcome::Success(reply)) => Ok(reply.result),
        Ok(Outcome::Refusal(refusal)) => Err(refused(&String::from(refusal.code))),
        _ => Err("the reply could not be decoded".to_owned()),
    }
}

/// A blank id names nothing, so it can't match another blank one.
fn named(id: &str) -> Option<&str> {
    (!id.trim().is_empty()).then_some(id)
}

fn project(agent: &FleetAgentIdentity) -> Option<&str> {
    match &agent.project {
        Presence::Present(project) => named(&project.id),
        _ => None,
    }
}

fn workspace(agent: &FleetAgentIdentity) -> Option<&str> {
    match &agent.workspace {
        Presence::Present(workspace) => named(&workspace.id),
        _ => None,
    }
}

fn projects_by_agent(
    agents: &[FleetAgentIdentity],
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let mut by_workspace: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (workspace, project) in agents
        .iter()
        .filter_map(|agent| workspace(agent).zip(project(agent)))
    {
        by_workspace
            .entry(workspace)
            .or_default()
            .insert(project.to_owned());
    }
    let mut by_agent = BTreeMap::new();
    for agent in agents {
        let projects = match &agent.role {
            // An assistant works for the person, not for a project.
            FleetAgentRole::Assistant => BTreeSet::new(),
            FleetAgentRole::WorkspaceHead => workspace(agent)
                .and_then(|workspace| by_workspace.get(workspace))
                .cloned()
                .unwrap_or_default(),
            // An unfamiliar role gets no more than the project it is placed
            // in, like a project's own Fonsos.
            _ => project(agent).map(str::to_owned).into_iter().collect(),
        };
        if by_agent.insert(agent.agent_id.clone(), projects).is_some() {
            return Err("the reply lists a Fonso twice".to_owned());
        }
    }
    Ok(by_agent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github_identity::PrefrontalRouteError;
    use serde_json::json;

    /// Answers each call with the next scripted reply and records its params.
    #[derive(Default)]
    struct Script {
        replies: Mutex<Vec<Result<Value, PrefrontalRouteError>>>,
        asked: Mutex<Vec<Value>>,
    }

    impl PrefrontalRoutePeer for Script {
        fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
            assert_eq!(operation, "agent.fleet_identity");
            self.asked.lock().unwrap().push(params);
            self.replies.lock().unwrap().remove(0)
        }
    }

    fn scripted(replies: Vec<Result<Value, PrefrontalRouteError>>) -> (AgentProjects, Arc<Script>) {
        let script = Arc::new(Script {
            replies: Mutex::new(replies),
            ..Script::default()
        });
        (AgentProjects::new(Some(script.clone())), script)
    }

    fn recorded(index: usize) -> Value {
        let records: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/agent-identity-reads-v1/fleet-identity.json"
        ))
        .unwrap();
        records[index]["reply"].clone()
    }

    /// The recorded complete reply, listing `agents` as
    /// `(id, role, project, workspace)` instead.
    fn listing(agents: Value) -> Value {
        let mut reply = recorded(0);
        let row = reply["result"]["agents"][0].clone();
        reply["result"]["agents"] = agents
            .as_array()
            .unwrap()
            .iter()
            .map(|agent| {
                let mut row = row.clone();
                row["agentId"] = agent[0].clone();
                row["role"] = agent[1].clone();
                for (member, id) in [("project", &agent[2]), ("workspace", &agent[3])] {
                    if id == "omitted" {
                        row.as_object_mut().unwrap().remove(member);
                    } else {
                        row[member]["id"] = id.clone();
                    }
                }
                row
            })
            .collect();
        reply
    }

    fn ids(projects: Result<BTreeSet<String>, ProjectsUnavailable>) -> Vec<String> {
        projects
            .expect("the registry answered")
            .into_iter()
            .collect()
    }

    #[test]
    fn a_role_decides_which_projects_count() {
        let reply = listing(json!([
            ["head", "head", "p1", "w1"],
            ["hiree", "hiree", "p2", "w1"],
            ["other-head", "head", "p3", "w2"],
            ["unplaced-head", "head", "p4", "omitted"],
            ["workspace-head", "workspace_head", "omitted", "w1"],
            ["lost-workspace-head", "workspace_head", "p1", "omitted"],
            ["assistant", "assistant", "p1", "w1"],
            ["future", "reviewer", "p3", "w1"],
        ]));
        for (agent, expected) in [
            ("head", vec!["p1"]),
            ("hiree", vec!["p2"]),
            ("unplaced-head", vec!["p4"]),
            ("workspace-head", vec!["p1", "p2", "p3"]),
            ("lost-workspace-head", vec![]),
            ("assistant", vec![]),
            ("future", vec!["p3"]),
            ("retired-or-unknown", vec![]),
        ] {
            let (projects, _) = scripted(vec![Ok(reply.clone())]);
            assert_eq!(ids(projects.of(agent)), expected, "{agent}");
        }
    }

    #[test]
    fn null_and_blank_ids_place_a_fonso_nowhere() {
        for blank in [json!(null), json!(""), json!(" ")] {
            let mut reply = listing(json!([
                ["head", "head", blank, "w1"],
                ["workspace-head", "workspace_head", "omitted", "w1"],
                ["blank-workspace-head", "workspace_head", "omitted", blank],
                ["blank-workspace", "head", "p1", blank],
                ["null-placement", "head", "p2", "w2"],
            ]));
            reply["result"]["agents"][4]["project"] = Value::Null;
            let (projects, _) = scripted(vec![Ok(reply.clone()); 5]);
            for (agent, expected) in [
                ("head", vec![]),
                ("workspace-head", vec![]),
                ("blank-workspace-head", vec![]),
                ("null-placement", vec![]),
                ("blank-workspace", vec!["p1"]),
            ] {
                assert_eq!(ids(projects.of(agent)), expected, "{agent} with {blank}");
            }
        }
    }

    #[test]
    fn the_token_is_sent_back_and_an_unchanged_reply_keeps_the_projects() {
        const ADA: &str = "agent_0000000000000001";
        let (projects, script) = scripted(vec![
            Ok(recorded(0)),
            Ok(recorded(1)),
            Err(PrefrontalRouteError::NotSent),
            Ok(recorded(1)),
        ]);
        assert_eq!(ids(projects.of(ADA)), ["served-project"]);
        assert_eq!(ids(projects.of(ADA)), ["served-project"]);
        // The kept reply is not an answer while the registry gives none.
        assert_eq!(projects.of(ADA), Err(ProjectsUnavailable));
        assert_eq!(ids(projects.of(ADA)), ["served-project"]);
        let token = json!({"token": "0123456789abcdef:6"});
        assert_eq!(
            *script.asked.lock().unwrap(),
            [json!({}), token.clone(), token.clone(), token]
        );
    }

    #[test]
    fn unusable_replies_are_unavailable_not_empty() {
        let changed = |member: &str, value: Value| {
            let mut reply = recorded(0);
            reply["result"][member] = value;
            reply
        };
        let mut without_agents = recorded(0);
        without_agents["result"]
            .as_object_mut()
            .unwrap()
            .remove("agents");
        for (case, reply) in [
            ("a recorded refusal", recorded(2)),
            ("unchanged without a token sent", recorded(1)),
            ("unchanged with a list", changed("unchanged", json!(true))),
            ("changed without a list", without_agents),
            (
                "a malformed list",
                changed("agents", json!([{"agentId": 1}])),
            ),
            (
                "a Fonso listed twice",
                listing(json!([["a", "head", "p1", "w"], ["a", "head", "p2", "w"]])),
            ),
            ("no envelope", json!({})),
        ] {
            let (projects, _) = scripted(vec![Ok(reply)]);
            assert_eq!(projects.of("a"), Err(ProjectsUnavailable), "{case}");
        }
        assert_eq!(AgentProjects::new(None).of("a"), Err(ProjectsUnavailable));
    }

    #[test]
    fn an_unchanged_reply_for_another_token_is_unavailable() {
        let mut other = recorded(1);
        other["result"]["token"] = json!("0123456789abcdef:7");
        let (projects, _) = scripted(vec![Ok(recorded(0)), Ok(other)]);
        assert!(projects.of("a").is_ok());
        assert_eq!(projects.of("a"), Err(ProjectsUnavailable));
    }

    #[test]
    fn simultaneous_reads_each_ask_without_waiting_for_the_other() {
        /// Answers only once both reads are asking at the same time.
        struct Both(std::sync::Barrier);
        impl PrefrontalRoutePeer for Both {
            fn call(&self, _: &str, _: Value) -> Result<Value, PrefrontalRouteError> {
                self.0.wait();
                Ok(recorded(0))
            }
        }
        let projects = Arc::new(AgentProjects::new(Some(Arc::new(Both(
            std::sync::Barrier::new(2),
        )))));
        let (done, finished) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let (projects, done) = (Arc::clone(&projects), done.clone());
            std::thread::spawn(move || {
                done.send(projects.of("agent_0000000000000001")).unwrap();
            });
        }
        for _ in 0..2 {
            let read = finished
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("a lock held during the call would keep the reads apart");
            assert_eq!(ids(read), ["served-project"]);
        }
    }
}
