//! Identity and residence reads against Entorhinal's shared agent registry.
//!
//! Delivery routing needs an existence check when an operator changes a
//! subscription, but polling must not pay for that check. This module keeps the
//! set-time route seam independent from the consumer's delivery interpretation.

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;

use cortexkit_agent_identity::{AgentResolveReply, AgentStatus, GoneReason};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::github_identity::{AnswerFailure, PrefrontalRoutePeer};

/// The Entorhinal management operation that resolves an agent registry id.
pub const AGENT_RESOLVE_OPERATION: &str = "agent.resolve";

const AGENT_WHERE_OPERATION: &str = "agent.where";

const NODE_SELF_OPERATION: &str = "node.self";

/// A confirmed, non-local residence. The box id names the computer and stays
/// the same even when that computer's pairing keys are replaced, while the
/// residence epoch changes on every move, including a move back to a box.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentResidence {
    pub holder_box: String,
    pub epoch: u64,
}

/// A fresh residence verdict for work which must run on the holder's computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residence {
    Local,
    Remote,
    Archived,
    Unknown,
}

/// A fresh location for deciding whether this computer can use a Fonso's bot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotResidence {
    Local,
    Remote(Option<AgentResidence>),
    Archived(Option<String>),
    Moving,
    /// Entorhinal definitely doesn't place the Fonso on this computer, but names
    /// no other place: it was deleted, its id is unknown, or its holder has no
    /// box id.
    NotHere,
    /// Entorhinal couldn't be asked, refused, or gave no usable answer.
    Unavailable,
}

/// Entorhinal didn't answer: it wasn't reached, or the call timed out. Asking
/// about another Fonso right away would most likely wait as long again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoAnswer;

/// The registry's set-time verdict for a requested delivery agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentLookup {
    /// The registry has a live agent with this id.
    Known,
    /// The shared identity log has not seen this id; it may not have caught up.
    Unknown,
    /// The id was a registry entry that has since been retired.
    Retired,
    /// The registry could not be consulted or returned an unrecognized reply.
    Unavailable,
}

/// Resolves delivery targets at subscription changes and identifies retired
/// agents during periodic scheduler maintenance, not during event dispatch.
pub trait AgentRegistry: Send + Sync {
    fn lookup(&self, agent_id: &str) -> AgentLookup;

    fn residence(&self, _agent_id: &str) -> Residence {
        Residence::Unknown
    }

    /// Read confirmed remote residence uncached. Missing, stale, local, or
    /// unavailable residence cannot authorize remote work.
    fn remote_residence(&self, _agent_id: &str) -> Option<AgentResidence> {
        None
    }

    /// [`Self::lookup`] for a pass over many Fonsos, which stops at the first
    /// call that brings no answer.
    fn try_lookup(&self, agent_id: &str) -> Result<AgentLookup, NoAnswer> {
        Ok(self.lookup(agent_id))
    }

    /// [`Self::bot_residence`] for a pass over many Fonsos, which stops at the
    /// first call that brings no answer.
    fn try_bot_residence(&self, agent_id: &str) -> Result<BotResidence, NoAnswer> {
        Ok(self.bot_residence(agent_id))
    }

    fn bot_residence(&self, agent_id: &str) -> BotResidence {
        match self.residence(agent_id) {
            Residence::Local => BotResidence::Local,
            Residence::Remote => BotResidence::Remote(self.remote_residence(agent_id)),
            Residence::Archived => BotResidence::Archived(None),
            Residence::Unknown => self
                .remote_residence(agent_id)
                .map_or(BotResidence::Unavailable, |remote| {
                    BotResidence::Remote(Some(remote))
                }),
        }
    }
}

/// In-memory registry stub for tests that need explicit registry verdicts.
#[cfg(any(test, feature = "test-support"))]
pub struct StubAgentRegistry {
    default_response: Mutex<AgentLookup>,
    responses: Mutex<HashMap<String, AgentLookup>>,
    requests: Mutex<Vec<String>>,
    bots_are_local: bool,
    bot_residences: Mutex<HashMap<String, BotResidence>>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for StubAgentRegistry {
    fn default() -> Self {
        Self {
            default_response: Mutex::new(AgentLookup::Unavailable),
            responses: Mutex::new(HashMap::new()),
            requests: Mutex::new(Vec::new()),
            bots_are_local: false,
            bot_residences: Mutex::new(HashMap::new()),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl StubAgentRegistry {
    pub fn with_local_bots(mut self) -> Self {
        self.bots_are_local = true;
        self
    }

    /// Place one Fonso, whatever `with_local_bots` says about the others.
    pub fn set_bot_residence(&self, agent_id: impl Into<String>, residence: BotResidence) {
        self.bot_residences
            .lock()
            .expect("agent registry residences lock")
            .insert(agent_id.into(), residence);
    }

    pub fn with_default_response(response: AgentLookup) -> Self {
        Self {
            default_response: Mutex::new(response),
            ..Self::default()
        }
    }

    pub fn set_default_response(&self, response: AgentLookup) {
        *self
            .default_response
            .lock()
            .expect("agent registry default response lock") = response;
    }

    pub fn set_response(&self, agent_id: impl Into<String>, response: AgentLookup) {
        self.responses
            .lock()
            .expect("agent registry responses lock")
            .insert(agent_id.into(), response);
    }

    /// Agent ids requested from this stub, in call order.
    pub fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .expect("agent registry requests lock")
            .clone()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl AgentRegistry for StubAgentRegistry {
    fn bot_residence(&self, agent_id: &str) -> BotResidence {
        if let Some(residence) = self
            .bot_residences
            .lock()
            .expect("agent registry residences lock")
            .get(agent_id)
        {
            return residence.clone();
        }
        if self.bots_are_local {
            BotResidence::Local
        } else {
            BotResidence::Unavailable
        }
    }

    fn lookup(&self, agent_id: &str) -> AgentLookup {
        self.requests
            .lock()
            .expect("agent registry requests lock")
            .push(agent_id.to_string());
        self.responses
            .lock()
            .expect("agent registry responses lock")
            .get(agent_id)
            .copied()
            .unwrap_or_else(|| {
                *self
                    .default_response
                    .lock()
                    .expect("agent registry default response lock")
            })
    }
}

/// Production fail-closed registry used when the Entorhinal route is unavailable.
pub struct FailClosedAgentRegistry;

impl AgentRegistry for FailClosedAgentRegistry {
    fn lookup(&self, _agent_id: &str) -> AgentLookup {
        AgentLookup::Unavailable
    }
}

/// [`AgentRegistry`] adapter for Entorhinal's management surface.
pub struct EntorhinalAgentRegistry<P> {
    peer: Arc<P>,
}

impl<P> Clone for EntorhinalAgentRegistry<P> {
    fn clone(&self) -> Self {
        Self {
            peer: Arc::clone(&self.peer),
        }
    }
}

impl<P> EntorhinalAgentRegistry<P> {
    pub fn new(peer: Arc<P>) -> Self {
        Self { peer }
    }
}

impl<P: PrefrontalRoutePeer + 'static> AgentRegistry for EntorhinalAgentRegistry<P> {
    fn lookup(&self, agent_id: &str) -> AgentLookup {
        self.try_lookup(agent_id)
            .unwrap_or(AgentLookup::Unavailable)
    }

    fn try_lookup(&self, agent_id: &str) -> Result<AgentLookup, NoAnswer> {
        match self.peer.call_answered(
            AGENT_RESOLVE_OPERATION,
            serde_json::json!({ "agent_id": agent_id }),
        ) {
            Ok(reply) => Ok(resolve_agent_lookup_reply(agent_id, &reply)),
            Err(AnswerFailure::NoAnswer) => Err(NoAnswer),
            Err(AnswerFailure::Refused(_)) => Ok(AgentLookup::Unavailable),
        }
    }

    fn remote_residence(&self, agent_id: &str) -> Option<AgentResidence> {
        self.where_reply(agent_id)?.remote()
    }

    fn residence(&self, agent_id: &str) -> Residence {
        match self.where_reply(agent_id) {
            Some(row) if row.known && !row.stale => {
                if row.archived_on.is_some() {
                    Residence::Archived
                } else if row.status == "held_here"
                    || (row.unclaimed() && self.shares_with_no_other() == Ok(true))
                {
                    Residence::Local
                } else if row.remote().is_some() {
                    Residence::Remote
                } else {
                    Residence::Unknown
                }
            }
            _ => Residence::Unknown,
        }
    }

    fn bot_residence(&self, agent_id: &str) -> BotResidence {
        self.try_bot_residence(agent_id)
            .unwrap_or(BotResidence::Unavailable)
    }

    fn try_bot_residence(&self, agent_id: &str) -> Result<BotResidence, NoAnswer> {
        let reply = match self.peer.call_answered(
            AGENT_WHERE_OPERATION,
            serde_json::json!({"agent_id": agent_id}),
        ) {
            Ok(reply) => reply,
            Err(AnswerFailure::NoAnswer) => return Err(NoAnswer),
            Err(AnswerFailure::Refused(code)) => {
                return Ok(refused_residence(code.as_deref()));
            }
        };
        if ResidenceRow::decode(&reply).is_some_and(|row| row.unclaimed())
            && self.shares_with_no_other()?
        {
            return Ok(BotResidence::Local);
        }
        Ok(decode_bot_residence(&reply))
    }
}

/// Entorhinal answers `agent.where` with a refusal, not a location, for an
/// agent that was deleted and for an id its identity log doesn't have. An agent
/// this computer holds is always in its log, so both say it isn't here.
fn refused_residence(code: Option<&str>) -> BotResidence {
    match code {
        Some("gone" | "unknown_agent") => BotResidence::NotHere,
        _ => BotResidence::Unavailable,
    }
}

fn decode_bot_residence(reply: &Value) -> BotResidence {
    if let Some(code) = reply.get("error").unwrap_or(reply).get("code") {
        return refused_residence(code.as_str());
    }
    let Some(row) = ResidenceRow::decode(reply).filter(|row| row.known && !row.stale) else {
        return BotResidence::Unavailable;
    };
    match row.status.as_str() {
        "held_here" => BotResidence::Local,
        "held_elsewhere" => row.remote().map_or(BotResidence::NotHere, |remote| {
            BotResidence::Remote(Some(remote))
        }),
        "archived" => BotResidence::Archived(row.archive_id),
        "moving" => BotResidence::Moving,
        _ => BotResidence::Unavailable,
    }
}

impl<P: PrefrontalRoutePeer> EntorhinalAgentRegistry<P> {
    fn where_reply(&self, agent_id: &str) -> Option<ResidenceRow> {
        let reply = self
            .peer
            .call(
                AGENT_WHERE_OPERATION,
                serde_json::json!({"agent_id": agent_id}),
            )
            .ok()?;
        ResidenceRow::decode(&reply)
    }

    /// Whether this computer keeps its Fonsos to itself, so that every Fonso it
    /// knows lives here. Anything but Entorhinal's clear "disabled" is a no.
    fn shares_with_no_other(&self) -> Result<bool, NoAnswer> {
        match self
            .peer
            .call_answered(NODE_SELF_OPERATION, serde_json::json!({}))
        {
            Ok(reply) => {
                Ok(reply.pointer("/result/sharing").and_then(Value::as_str) == Some("disabled"))
            }
            Err(AnswerFailure::NoAnswer) => Err(NoAnswer),
            Err(AnswerFailure::Refused(_)) => Ok(false),
        }
    }
}

#[derive(Deserialize)]
struct ResidenceRow {
    status: String,
    known: bool,
    stale: bool,
    epoch: Option<u64>,
    holder: Option<Value>,
    holder_box: Option<String>,
    moving: Option<Value>,
    archived_on: Option<Value>,
    archive_id: Option<String>,
}

impl ResidenceRow {
    fn decode(reply: &Value) -> Option<Self> {
        if reply.get("error").is_some() || reply.get("code").is_some() {
            return None;
        }
        serde_json::from_value(reply.get("result")?.clone()).ok()
    }

    /// Entorhinal's fresh "unclaimed": there is no record of where the Fonso
    /// lives. Only on a computer that shares with no other does that mean "here".
    /// With sharing on, every computer can get this answer for the same Fonso.
    /// Before the shared state is read, the row is unknown or stale.
    fn unclaimed(&self) -> bool {
        self.status == "unclaimed"
            && self.known
            && !self.stale
            && self.epoch == Some(0)
            && self.holder.is_none()
            && self.holder_box.is_none()
            && self.moving.is_none()
    }

    fn remote(self) -> Option<AgentResidence> {
        let holder_box = self.holder_box?;
        let epoch = self.epoch?;
        // `holder` can name the writer of the record rather than a daemon box.
        // Check only `holder_box`, and use `stale` instead of the wall clock.
        (self.status == "held_elsewhere"
            && self.known
            && !self.stale
            && epoch > 0
            && holder_box.len() == 32
            && holder_box.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(AgentResidence { holder_box, epoch })
    }
}

/// Decode Entorhinal's registry reply without performing I/O.
///
/// An unfamiliar success shape fails closed: accepting it as a known target
/// would silently route work to an id whose existence was never established.
pub fn resolve_agent_lookup_reply(agent_id: &str, reply: &Value) -> AgentLookup {
    if reply.get("error").is_some() || reply.get("code").is_some() {
        return AgentLookup::Unavailable;
    }
    let Some(body) = reply.get("result") else {
        return AgentLookup::Unavailable;
    };
    if [
        "agent_id",
        "generation",
        "gone",
        "incarnation",
        "merged_into",
        "status",
    ]
    .iter()
    .any(|key| body.get(key).is_none())
    {
        return AgentLookup::Unavailable;
    }
    let Ok(reply) = serde_json::from_value::<AgentResolveReply>(body.clone()) else {
        return AgentLookup::Unavailable;
    };
    if reply.agent.agent_id != agent_id {
        return AgentLookup::Unavailable;
    }
    // The shared types preserve unfamiliar strings and do not validate writer
    // invariants. Plexus must require a complete tombstone before destroying
    // authority, and must never transfer grants to a merge destination.
    match reply.agent.status {
        AgentStatus::Live => AgentLookup::Known,
        AgentStatus::Unknown => AgentLookup::Unknown,
        AgentStatus::Retired | AgentStatus::Merged
            if reply.agent.gone.as_ref().is_some_and(|gone| {
                gone.at >= 0 && matches!(gone.reason, GoneReason::Deleted | GoneReason::Merged)
            }) =>
        {
            AgentLookup::Retired
        }
        _ => AgentLookup::Unavailable,
    }
}

#[cfg(test)]
pub(crate) fn entorhinal_reply(agent_id: &str, status: &str) -> Value {
    let gone = match status {
        "retired" => serde_json::json!({"at":1,"reason":"deleted"}),
        "merged" => serde_json::json!({"at":1,"reason":"merged","into_agent_id":"survivor"}),
        _ => Value::Null,
    };
    serde_json::json!({"result":{
        "agent_id":agent_id,"status":status,"gone":gone,
        "merged_into":if status == "merged" {Some("survivor")} else {None},
        "generation":7,"incarnation":"0123456789abcdef"
    }})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github_identity::PrefrontalRouteError;

    struct MockRoutePeer {
        calls: Mutex<Vec<(String, Value)>>,
        reply: Mutex<Result<Value, PrefrontalRouteError>>,
        node_self: Mutex<Result<Value, PrefrontalRouteError>>,
    }

    impl PrefrontalRoutePeer for MockRoutePeer {
        fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
            self.calls
                .lock()
                .expect("route calls lock")
                .push((operation.to_string(), params));
            if operation == NODE_SELF_OPERATION {
                return self.node_self.lock().expect("node reply lock").clone();
            }
            self.reply.lock().expect("route reply lock").clone()
        }
    }

    impl Default for MockRoutePeer {
        fn default() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                reply: Mutex::new(Ok(entorhinal_reply("agent-1", "live"))),
                node_self: Mutex::new(Err(PrefrontalRouteError::Refused)),
            }
        }
    }

    #[test]
    fn route_registry_uses_entorhinal_agent_resolve() {
        let peer = Arc::new(MockRoutePeer::default());
        let registry = EntorhinalAgentRegistry::new(Arc::clone(&peer));

        assert_eq!(registry.lookup("agent-1"), AgentLookup::Known);
        assert_eq!(
            peer.calls.lock().expect("route calls lock").as_slice(),
            &[(
                AGENT_RESOLVE_OPERATION.to_string(),
                serde_json::json!({"agent_id": "agent-1"}),
            )]
        );
    }

    #[test]
    fn malformed_residence_rows_cannot_authorize_a_remote_caller() {
        let confirmed_remote_residence = |reply: &Value| ResidenceRow::decode(reply)?.remote();
        let valid = serde_json::json!({"result": {
            "status":"held_elsewhere", "known":true, "stale":false, "epoch":1,
            "holder_box":"0123456789abcdef0123456789abcdef", "ignored":{}
        }});
        assert!(confirmed_remote_residence(&valid).is_some());
        for (field, concrete) in [
            ("status", serde_json::json!("future_state")),
            ("known", serde_json::json!(false)),
            ("stale", serde_json::json!("false")),
            ("epoch", serde_json::json!(1.5)),
            ("epoch", serde_json::json!(-1)),
            ("holder_box", serde_json::json!(["a"])),
            ("holder_box", serde_json::json!("not-a-box-id")),
        ] {
            let mut reply = valid.clone();
            reply["result"][field] = concrete;
            assert_eq!(confirmed_remote_residence(&reply), None, "{reply}");
        }
        let mut ambiguous = valid;
        ambiguous["error"] = serde_json::json!({"code":"unavailable"});
        assert_eq!(confirmed_remote_residence(&ambiguous), None);
    }

    #[test]
    fn residence_distinguishes_local_remote_archived_and_unknown() {
        use serde_json::json;

        let peer = Arc::new(MockRoutePeer::default());
        let registry = EntorhinalAgentRegistry::new(Arc::clone(&peer));
        // Entorhinal's recorded replies (agent-sessions-v1.20).
        let recorded = |name: &str| -> serde_json::Value {
            let text = match name {
                "held_here" => include_str!(
                    "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where-held-here-hub.json"
                ),
                _ => include_str!(
                    "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where-archived.json"
                ),
            };
            let exchanges: serde_json::Value = serde_json::from_str(text).unwrap();
            exchanges[0]["reply"].clone()
        };
        let local = recorded("held_here");
        *peer.reply.lock().unwrap() = Ok(local.clone());
        assert_eq!(registry.residence("agent-1"), Residence::Local);
        assert_eq!(registry.remote_residence("agent-1"), None);

        let remote = json!({"result": {
            "status":"held_elsewhere", "known":true, "stale":false, "epoch":2,
            "holder_box":"0123456789abcdef0123456789abcdef"
        }});
        *peer.reply.lock().unwrap() = Ok(remote.clone());
        assert_eq!(registry.residence("agent-1"), Residence::Remote);
        assert_eq!(registry.remote_residence("agent-1").unwrap().epoch, 2);

        *peer.reply.lock().unwrap() = Ok(recorded("archived"));
        assert_eq!(registry.residence("agent-1"), Residence::Archived);

        // An archive marker wins even beside a confirmed remote holder.
        let mut archived = remote;
        archived["result"]["archived_on"] = json!("fedcba9876543210fedcba9876543210");
        *peer.reply.lock().unwrap() = Ok(archived);
        assert_eq!(registry.residence("agent-1"), Residence::Archived);
        assert_eq!(registry.remote_residence("agent-1").unwrap().epoch, 2);

        for (field, value) in [
            ("stale", json!(true)),
            ("known", json!(false)),
            ("status", json!("future_status")),
        ] {
            let mut reply = local.clone();
            reply["result"][field] = value;
            *peer.reply.lock().unwrap() = Ok(reply);
            assert_eq!(registry.residence("agent-1"), Residence::Unknown);
        }
        *peer.reply.lock().unwrap() = Err(PrefrontalRouteError::Transport);
        assert_eq!(registry.residence("agent-1"), Residence::Unknown);
    }

    /// Only silence says nothing about the Fonso. A deleted or unknown Fonso and
    /// one held elsewhere definitely aren't on this computer.
    #[test]
    fn a_definite_absence_is_told_apart_from_no_answer() {
        use serde_json::json;

        struct Answers(Result<Value, AnswerFailure>);
        impl PrefrontalRoutePeer for Answers {
            fn call(&self, _: &str, _: Value) -> Result<Value, PrefrontalRouteError> {
                unreachable!("the registry asks for the refusal code")
            }
            fn call_answered(&self, _: &str, _: Value) -> Result<Value, AnswerFailure> {
                self.0.clone()
            }
        }
        let place = |answer| {
            let registry = EntorhinalAgentRegistry::new(Arc::new(Answers(answer)));
            let placed = registry.try_bot_residence("agent-1");
            assert_eq!(
                registry.bot_residence("agent-1"),
                placed.clone().unwrap_or(BotResidence::Unavailable)
            );
            placed
        };
        let recorded: Value = serde_json::from_str(include_str!(
            "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where.json"
        ))
        .unwrap();
        let unknown_agent = recorded[1]["reply"].clone();
        assert_eq!(unknown_agent["code"], "unknown_agent");
        let hub: Value = serde_json::from_str(include_str!(
            "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where-hub.json"
        ))
        .unwrap();
        let without_a_box = hub[1]["reply"].clone();
        assert_eq!(without_a_box["result"]["status"], "held_elsewhere");
        assert!(without_a_box["result"].get("holder_box").is_none());

        for absent in [
            Ok(unknown_agent),
            Ok(json!({"error":{"code":"gone","message":"gone"}})),
            Ok(without_a_box.clone()),
            Err(AnswerFailure::Refused(Some("gone".into()))),
            Err(AnswerFailure::Refused(Some("unknown_agent".into()))),
        ] {
            assert_eq!(
                place(absent.clone()),
                Ok(BotResidence::NotHere),
                "{absent:?}"
            );
        }
        let mut stale = without_a_box;
        stale["result"]["stale"] = json!(true);
        for unclear in [
            Ok(stale),
            Ok(recorded[0]["reply"].clone()),
            Ok(json!({"result":"unreadable"})),
            Err(AnswerFailure::Refused(Some("unavailable".into()))),
            Err(AnswerFailure::Refused(None)),
        ] {
            assert_eq!(
                place(unclear.clone()),
                Ok(BotResidence::Unavailable),
                "{unclear:?}"
            );
        }
        assert_eq!(place(Err(AnswerFailure::NoAnswer)), Err(NoAnswer));

        for (answer, looked_up) in [
            (Err(AnswerFailure::NoAnswer), Err(NoAnswer)),
            (
                Err(AnswerFailure::Refused(None)),
                Ok(AgentLookup::Unavailable),
            ),
        ] {
            let registry = EntorhinalAgentRegistry::new(Arc::new(Answers(answer)));
            assert_eq!(registry.try_lookup("agent-1"), looked_up);
            assert_eq!(registry.lookup("agent-1"), AgentLookup::Unavailable);
        }
    }

    #[test]
    fn a_verified_unclaimed_fonso_lives_on_a_computer_that_shares_with_no_other() {
        use serde_json::json;

        let recorded = |text: &str| -> Value {
            serde_json::from_str::<Value>(text).unwrap()[0]["reply"].clone()
        };
        // Entorhinal's recorded node.self: sharing off, then on.
        let nodes: Value = serde_json::from_str(include_str!(
            "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/node-self.json"
        ))
        .unwrap();
        assert_eq!(nodes[0]["reply"]["result"]["sharing"], "disabled");
        assert_eq!(nodes[1]["reply"]["result"]["sharing"], "enabled");
        let sharing_off = recorded(include_str!(
            "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where-sharing-off.json"
        ));
        let starting_up = recorded(include_str!(
            "../../plexus-module/tests/fixtures/entorhinal-agent-sessions/agent-sessions-v1/where.json"
        ));
        assert_eq!(sharing_off["result"]["status"], "unclaimed");
        assert_eq!(starting_up["result"]["status"], "unclaimed");

        let peer = Arc::new(MockRoutePeer::default());
        *peer.node_self.lock().unwrap() = Ok(nodes[0]["reply"].clone());
        let registry = EntorhinalAgentRegistry::new(Arc::clone(&peer));
        let place = |reply: Value| {
            *peer.reply.lock().unwrap() = Ok(reply);
            (
                registry.bot_residence("agent-1"),
                registry.residence("agent-1"),
            )
        };
        assert_eq!(
            place(sharing_off.clone()),
            (BotResidence::Local, Residence::Local)
        );
        let unclear = (BotResidence::Unavailable, Residence::Unknown);
        assert_eq!(place(starting_up), unclear);
        for (field, value) in [
            ("stale", json!(true)),
            ("known", json!(false)),
            ("epoch", json!(1)),
            ("epoch", Value::Null),
            ("holder", json!("0123456789abcdef0123456789abcdef")),
            ("holder_box", json!("0123456789abcdef0123456789abcdef")),
            ("moving", json!({"side":"source","step":"published"})),
        ] {
            let mut reply = sharing_off.clone();
            reply["result"][field] = value.clone();
            assert_eq!(place(reply), unclear, "{field}: {value}");
        }

        // The same answer about the Fonso says nothing on a computer that shares.
        for node in [
            Ok(nodes[1]["reply"].clone()),
            Ok(json!({"result":{"sharing":"later"}})),
            Ok(json!({"result":{}})),
            Err(PrefrontalRouteError::Refused),
        ] {
            *peer.node_self.lock().unwrap() = node.clone();
            assert_eq!(place(sharing_off.clone()), unclear, "{node:?}");
        }
        *peer.node_self.lock().unwrap() = Err(PrefrontalRouteError::NotSent);
        assert_eq!(registry.try_bot_residence("agent-1"), Err(NoAnswer));
    }

    #[test]
    fn registry_rejects_reply_echoing_a_different_agent() {
        let peer = Arc::new(MockRoutePeer::default());
        *peer.reply.lock().unwrap() = Ok(entorhinal_reply("someone-else", "retired"));
        assert_eq!(
            EntorhinalAgentRegistry::new(peer).lookup("requested-agent"),
            AgentLookup::Unavailable
        );
    }

    #[test]
    fn entorhinal_samples_replay_through_real_adapter() {
        let mut count = 0;
        for source in [
            include_str!("../tests/fixtures/agent-identity-reads-v1/agent-resolve.json"),
            include_str!("../tests/fixtures/agent-identity-reads-v1/agent-resolve-merged.json"),
        ] {
            let records: Vec<Value> = serde_json::from_str(source).unwrap();
            for record in records {
                assert_eq!(record["op"], "agent.resolve");
                let id = record["request"]["agent_id"].as_str().unwrap_or("");
                let expected = match record["reply"]["result"]["status"].as_str() {
                    Some("live") => AgentLookup::Known,
                    Some("retired" | "merged") => AgentLookup::Retired,
                    Some("unknown") => AgentLookup::Unknown,
                    _ => AgentLookup::Unavailable,
                };
                let peer = Arc::new(MockRoutePeer::default());
                *peer.reply.lock().unwrap() = Ok(record["reply"].clone());
                assert_eq!(
                    EntorhinalAgentRegistry::new(peer).lookup(id),
                    expected,
                    "{record}"
                );
                count += 1;
            }
        }
        assert_eq!(count, 9);
    }

    #[test]
    fn entorhinal_fixture_bytes_match_verified_manifest() {
        use sha2::{Digest, Sha256};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent-identity-reads-v1");
        let sums = include_bytes!("../tests/fixtures/agent-identity-reads-v1/SHA256SUMS");
        assert_eq!(
            format!("{:x}", Sha256::digest(sums)),
            "18c544afce7d40c8fc7e44dcbcee8ece5dac9a157c356a7c6002e34fa202fa62"
        );
        for line in std::str::from_utf8(sums).unwrap().lines() {
            let (digest, name) = line.split_once("  ").unwrap();
            assert_eq!(
                format!(
                    "{:x}",
                    Sha256::digest(std::fs::read(root.join(name)).unwrap())
                ),
                digest,
                "{name}"
            );
        }
    }

    #[test]
    fn malformed_entorhinal_replies_and_transport_fail_closed() {
        let valid = entorhinal_reply("agent-1", "retired");
        let mut bad = vec![
            serde_json::json!({}),
            serde_json::json!({"error":{"code":"unknown_agent"}}),
        ];
        for (key, value) in [
            ("status", serde_json::json!("future")),
            ("agent_id", serde_json::json!("other")),
            ("gone", Value::Null),
            ("gone", serde_json::json!({"at":1})),
            ("gone", serde_json::json!({"reason":"deleted"})),
            ("gone", serde_json::json!({"reason":"future","at":1})),
            ("gone", serde_json::json!({"reason":"deleted","at":-1})),
            ("gone", serde_json::json!({"reason":"deleted","at":1.5})),
        ] {
            let mut reply = valid.clone();
            reply["result"][key] = value;
            bad.push(reply);
        }
        for reply in bad {
            assert_eq!(
                resolve_agent_lookup_reply("agent-1", &reply),
                AgentLookup::Unavailable,
                "{reply}"
            );
        }
        let peer = Arc::new(MockRoutePeer::default());
        *peer.reply.lock().unwrap() = Err(PrefrontalRouteError::Transport);
        assert_eq!(
            EntorhinalAgentRegistry::new(peer).lookup("agent-1"),
            AgentLookup::Unavailable
        );
    }
}
