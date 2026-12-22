//! A Fonso's GitHub bot is set up only on the computer where the Fonso lives.
//!
//! App keys can be in the vaults of several computers. If each of them imported
//! the App and filed cards for its repositories, a person would get the same
//! card more than once. A Fonso lives on one computer at a time, so asking
//! where it lives leaves one computer to do the work. While a bot is moving it
//! is frozen or released on the old computer and not yet active on the new one,
//! and neither sets it up.

use std::{collections::BTreeSet, sync::Mutex};

use serde_json::{json, Value};

use crate::{facade::bot_residence_refusal, manifest, ModuleState};

/// The refusal for a command that sets up the bot of a Fonso who doesn't live
/// here, or can't be placed. Ask before the person verifies it's them, and
/// again afterwards, because the Fonso can move while the prompt is open.
pub(crate) fn refusal(state: &ModuleState, agent: &str) -> Option<Value> {
    let mut refusal = bot_residence_refusal(state, agent)?;
    let error = &mut refusal["error"];
    let message = match error["code"].as_str() {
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

/// Whether background `work` may set up this Fonso's bot here now. The first
/// skip of a bot is logged; a later one only after the bot was admitted again.
pub(crate) fn admits(state: &ModuleState, work: &'static str, agent: &str) -> bool {
    let refusal = bot_residence_refusal(state, agent);
    let reason = refusal
        .as_ref()
        .map(|refusal| refusal["error"]["code"].as_str().unwrap_or("refused"));
    note(state, work, agent, reason);
    refusal.is_none()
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
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = (work, agent.to_owned());
    let Some(reason) = skipped_because else {
        skipped.remove(&key);
        return false;
    };
    let first = skipped.insert(key);
    if first {
        plexus_core::diag!(info governance: "{work} skips the bot of Fonso {agent} on this computer: {reason}");
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skip_is_logged_once_per_bot_and_work_until_the_bot_is_admitted() {
        let state = ModuleState {
            health: std::sync::Arc::new(crate::health::HealthState::new()),
            runtime: crate::runtime_for_test(std::sync::Arc::new(
                crate::test_support::open_memory_store("bot-skip-log"),
            )),
        };
        let skip = |work, agent| note(&state, work, agent, Some("agent_moved"));
        assert!(skip("App import", "one"));
        assert!(!skip("App import", "one"));
        assert!(skip("App import", "two"));
        assert!(skip("repository binding", "one"));
        assert!(!note(&state, "App import", "one", None));
        assert!(skip("App import", "one"));
    }
}
