//! A Fonso's GitHub bot is set up only on the computer where the Fonso lives.
//!
//! App keys can be in the vaults of several computers. If each of them imported
//! the App and filed cards for its repositories, a person would get the same
//! card more than once. A Fonso lives on one computer at a time, so asking
//! where it lives leaves one computer to do the work.
//!
//! While a bot is moving, neither computer sets it up. The old one has frozen
//! or released it. The new one keeps it staged until the move is activated or
//! aborted, and refuses setup until then even though Agents and Projects may
//! already place the Fonso there. This store's own record of the move decides
//! that on both sides.

use std::{
    cell::Cell,
    collections::BTreeSet,
    sync::{Mutex, PoisonError},
};

use plexus_core::{
    agent_registry::BotResidence, storage::github_store::agent_move::BotMoveGate, Denial,
};
use serde_json::{json, Value};

use crate::{
    facade::{bot_move_refusal, residence_refusal},
    manifest,
    replies::denial_response,
    ModuleState,
};

/// The refusal for a command that sets up the bot of a Fonso who doesn't live
/// here, or can't be placed. Ask before the person verifies it's them, and
/// again afterwards, because the Fonso can move while the prompt is open.
pub(crate) fn refusal(state: &ModuleState, agent: &str) -> Option<Value> {
    let mut not_here = false;
    let mut refusal = match state.store().github_bot_setup_gate(agent) {
        Ok(Some(gate)) => bot_move_refusal(&gate),
        Ok(None) => {
            let residence = state.runtime.agent_registry.bot_residence(agent);
            not_here = residence == BotResidence::NotHere;
            residence_refusal(residence)?
        }
        Err(_) => denial_response(&Denial::StoreFailure),
    };
    let error = &mut refusal["error"];
    let message = match error["code"].as_str() {
        Some("stale_authority") if not_here => {
            "Agents and Projects doesn't list this Fonso on this computer, so nothing was changed."
        }
        Some("stale_authority") => {
            "Agents and Projects can't say where this Fonso lives right now, so nothing was changed. Try again in a moment."
        }
        Some("agent_moved") if error["detail"]["archive"].is_null() => {
            "This Fonso lives on another computer. Set up its GitHub bot there."
        }
        _ => return Some(refusal),
    };
    error["message"] = json!(message);
    Some(refusal)
}

/// [`refusal`] for the manual handle import, probe and bind. A request that
/// names no known handle passes, so the operation itself can refuse it.
pub(crate) fn operation_refusal(
    state: &ModuleState,
    method: &str,
    params: &Value,
) -> Option<Value> {
    let agents = match method {
        manifest::GITHUB_IMPORT_OP => serde_json::from_value::<
            plexus_core::github::control::Inventory,
        >(params["inventory"].clone())
        .map(|inventory| {
            inventory
                .handles
                .into_iter()
                .map(|handle| handle.agent_id)
                .collect()
        })
        .unwrap_or_default(),
        manifest::GITHUB_PROBE_OP | manifest::GITHUB_BIND_OP => {
            match state
                .store()
                .github_handle_and_bindings(params["app_handle_id"].as_str().unwrap_or_default())
            {
                Ok(handle) => handle
                    .map(|(handle, _)| handle.agent_id)
                    .into_iter()
                    .collect(),
                Err(error) => {
                    return Some(crate::wire::store_failure(
                        "github handle read",
                        "the GitHub handle could not be read",
                        &error,
                    ))
                }
            }
        }
        _ => Vec::new(),
    };
    agents.iter().find_map(|agent| refusal(state, agent))
}

/// Which bots background work has skipped, so each skip is logged once and not
/// on every pass.
#[derive(Default)]
pub(crate) struct SkipLog(Mutex<BTreeSet<(&'static str, String)>>);

/// What background work does with one Fonso's bot now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    /// Set it up.
    Here,
    /// It belongs to another computer, or its Fonso is gone. Only a move or a
    /// change of agents can alter that.
    Elsewhere,
    /// It is moving, or nobody can say where it lives. Look again soon.
    Later,
}

/// Where the Fonsos of one background pass live. After the first call that
/// Agents and Projects doesn't answer, the rest of the pass skips every other
/// bot without asking, so a silent Entorhinal costs one call timeout and not
/// one per Fonso.
pub(crate) struct Placements<'a> {
    state: &'a ModuleState,
    work: &'static str,
    unanswered: Cell<bool>,
}

impl<'a> Placements<'a> {
    pub(crate) fn new(state: &'a ModuleState, work: &'static str) -> Self {
        Self {
            state,
            work,
            unanswered: Cell::new(false),
        }
    }

    /// Whether a call in this pass brought no answer.
    pub(crate) fn unanswered(&self) -> bool {
        self.unanswered.get()
    }

    /// Another call of this pass to Agents and Projects brought no answer.
    pub(crate) fn note_unanswered(&self) {
        self.unanswered.set(true);
    }

    pub(crate) fn residence(&self, agent: &str) -> BotResidence {
        if self.unanswered() {
            return BotResidence::Unavailable;
        }
        self.state
            .runtime
            .agent_registry
            .try_bot_residence(agent)
            .unwrap_or_else(|_| {
                self.note_unanswered();
                BotResidence::Unavailable
            })
    }

    /// Place this Fonso's bot. The first skip of a bot is logged; a later one
    /// only after the bot was admitted again.
    pub(crate) fn place(&self, agent: &str) -> Placement {
        let gated = || match self.state.store().github_bot_setup_gate(agent) {
            Ok(None) => None,
            Ok(Some(gate @ BotMoveGate::Moving)) => Some((Placement::Later, gate.code())),
            Ok(Some(gate)) => Some((Placement::Elsewhere, gate.code())),
            Err(_) => Some((Placement::Later, "store_failure")),
        };
        let skipped = gated().or_else(|| match self.residence(agent) {
            // The answer can take seconds, and a move can start meanwhile.
            BotResidence::Local => gated(),
            BotResidence::Remote(_) | BotResidence::Archived(_) => {
                Some((Placement::Elsewhere, "agent_moved"))
            }
            BotResidence::NotHere => Some((Placement::Elsewhere, "agent_not_here")),
            BotResidence::Moving => Some((Placement::Later, "agent_moving")),
            BotResidence::Unavailable => {
                crate::bot_permissions::residence_missing(self.state, agent);
                Some((Placement::Later, "stale_authority"))
            }
        });
        note(
            self.state,
            self.work,
            agent,
            skipped.map(|(_, reason)| reason),
        );
        skipped.map_or(Placement::Here, |(placement, _)| placement)
    }

    pub(crate) fn admits(&self, agent: &str) -> bool {
        self.place(agent) == Placement::Here
    }
}

/// A move ended here. Everything that skipped the bot meanwhile looks again.
pub(crate) fn move_settled(state: &ModuleState) {
    state.runtime.app_import_wake.notify_one();
    state.runtime.manifest_binding_wake.notify_one();
    // Reading the vault's grants view also applies the bot policy.
    state.health.bot_permissions_wakes.read.notify_one();
}

/// Record that `work` skipped this Fonso's bot for a reason, or admitted it.
/// Returns whether this skip was logged.
pub(crate) fn note(
    state: &ModuleState,
    work: &'static str,
    agent: &str,
    skipped_because: Option<&str>,
) -> bool {
    let mut skipped = state
        .runtime
        .bot_skips
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let key = (work, agent.to_owned());
    let Some(reason) = skipped_because else {
        skipped.remove(&key);
        return false;
    };
    let first = skipped.insert(key);
    if first {
        tracing::info!(
            target: "governance",
            %work,
            agent_id = %agent,
            detail = %reason,
            "bot skipped on this computer"
        );
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;
    use plexus_core::agent_registry::{
        AgentLookup, AgentRegistry, NoAnswer, Residence, StubAgentRegistry,
    };
    use std::sync::Arc;

    fn state(name: &str, registry: impl AgentRegistry + 'static) -> ModuleState {
        let mut runtime =
            crate::runtime_for_test(Arc::new(crate::test_support::open_memory_store(name)));
        runtime.agent_registry = Arc::new(registry);
        ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime,
        }
    }

    #[test]
    fn a_skip_is_logged_once_per_bot_and_work_until_the_bot_is_admitted() {
        let state = state("bot-skip-log", StubAgentRegistry::default());
        let skip = |work, agent| note(&state, work, agent, Some("agent_moved"));
        assert!(skip("App import", "one"));
        assert!(!skip("App import", "one"));
        assert!(skip("App import", "two"));
        assert!(skip("repository binding", "one"));
        assert!(!note(&state, "App import", "one", None));
        assert!(skip("App import", "one"));
    }

    #[test]
    fn a_pass_places_bots_by_residence_and_by_this_stores_moves() {
        let registry = StubAgentRegistry::default().with_local_bots();
        for (agent, residence) in [
            ("remote", BotResidence::Remote(None)),
            ("archived", BotResidence::Archived(None)),
            ("deleted", BotResidence::NotHere),
            ("moving", BotResidence::Moving),
            ("refused", BotResidence::Unavailable),
        ] {
            registry.set_bot_residence(agent, residence);
        }
        let state = state("bot-placement", registry);
        crate::test_support::stage_arriving_bot(state.store(), "arriving");
        let pass = Placements::new(&state, "test");
        for (agent, placement) in [
            ("remote", Placement::Elsewhere),
            ("archived", Placement::Elsewhere),
            ("deleted", Placement::Elsewhere),
            ("moving", Placement::Later),
            // One refused answer doesn't end the pass.
            ("refused", Placement::Later),
            ("arriving", Placement::Later),
            ("local", Placement::Here),
        ] {
            assert_eq!(pass.place(agent), placement, "{agent}");
        }
        assert!(!pass.unanswered());
        crate::test_support::abort_arriving_bot(state.store(), "arriving");
        assert_eq!(pass.place("arriving"), Placement::Here);
    }

    #[test]
    fn a_pass_stops_asking_after_the_first_call_without_an_answer() {
        struct Silent(Arc<Mutex<Vec<String>>>);
        impl AgentRegistry for Silent {
            fn lookup(&self, _: &str) -> AgentLookup {
                AgentLookup::Known
            }
            fn residence(&self, _: &str) -> Residence {
                unreachable!("a pass must notice a missing answer")
            }
            fn try_bot_residence(&self, agent: &str) -> Result<BotResidence, NoAnswer> {
                self.0.lock().unwrap().push(agent.into());
                match agent {
                    "answered" => Ok(BotResidence::Local),
                    _ => Err(NoAnswer),
                }
            }
        }
        let asked = Arc::default();
        let state = state("bot-placement-silent", Silent(Arc::clone(&asked)));
        let pass = Placements::new(&state, "test");
        for (agent, placement) in [
            ("answered", Placement::Here),
            ("silent", Placement::Later),
            ("next", Placement::Later),
            ("last", Placement::Later),
        ] {
            assert_eq!(pass.place(agent), placement, "{agent}");
        }
        assert!(pass.unanswered());
        assert_eq!(*asked.lock().unwrap(), ["answered", "silent"]);
        // The next pass asks again.
        Placements::new(&state, "test").place("next");
        assert_eq!(asked.lock().unwrap().len(), 3);
    }

    #[test]
    fn acting_refuses_the_same_way_for_a_deleted_fonso_as_for_an_unknown_home() {
        assert_eq!(
            residence_refusal(BotResidence::NotHere),
            residence_refusal(BotResidence::Unavailable)
        );
        assert!(residence_refusal(BotResidence::NotHere).is_some());
    }
}
