//! `github.repository.coverage`: whether a Fonso will ever get GitHub notices
//! for a repository. Automations asks when a Fonso starts an automation for one,
//! because an automation for a mistyped name would otherwise wait forever.

use super::*;
use plexus_core::repository_ownership::{claim_on, Claim};
use plexus_core::storage::repository_coverage::{shown_to, Unwatched};
use std::collections::BTreeSet;

pub(super) const ACTION: &str = "github.repository.coverage";

/// The reply, with one audit row. It decides about the caller itself and has to
/// run before a flow's audience is looked up: that would ask another module on
/// behalf of a flow that is refused here anyway.
pub(super) fn reply(
    state: &ModuleState,
    principal: &str,
    arguments: &serde_json::Map<String, Value>,
    scope: Option<&CallScope>,
) -> Value {
    let agent = plexus_core::scope::basal_flow_read_agent(principal, scope);
    let answer = match agent {
        Some(agent) => {
            blocking_section(|| coverage(&state.runtime, agent, arguments)).unwrap_or_else(|e| e)
        }
        // Coverage is a promise about `events_get`, so whoever can't read events
        // as a Fonso there gets the same refusal here.
        None => tool_error(
            "events_get_carrier_refused",
            "github.repository.coverage is restricted to reserved:basal on a flow route that names a Fonso",
        ),
    };
    let mut response = with_event_get_retryable(answer);
    if let Err(error) = state.store().audit_github_control(
        principal,
        agent,
        None,
        ACTION,
        &fresh_request_id(),
        response.pointer("/error/code").and_then(Value::as_str),
    ) {
        warn_audit_failed(&mut response, ACTION, &error);
    }
    response
}

fn coverage(
    runtime: &ModuleRuntime,
    agent: &str,
    arguments: &serde_json::Map<String, Value>,
) -> Result<Value, Value> {
    let invalid = |field: &str| {
        json!({"error": {
            "code": "invalid_request",
            "field": plexus_core::text::refusal_echo(field),
            "message": "github.repository.coverage requires only action and repository (owner/name)",
        }})
    };
    if let Some(field) = arguments
        .keys()
        .find(|field| !matches!(field.as_str(), "action" | "repository"))
    {
        return Err(invalid(field));
    }
    let repository = arguments
        .get("repository")
        .and_then(Value::as_str)
        .and_then(plexus_core::github::repository_name)
        .ok_or_else(|| invalid("repository"))?;
    let store = &runtime.store;
    let failed = |error| {
        crate::wire::store_failure(
            "repository coverage read",
            "the watches of this repository could not be read",
            &error,
        )
    };
    let own_bot = store
        .github_bot_covers(&repository, agent)
        .map_err(failed)?;
    let projects = if own_bot {
        None
    } else {
        Some(agent_projects(runtime, agent)?)
    };
    let watching = store.github_watching().map_err(failed)?;
    let shown = shown_to(watching.projects(&repository), own_bot, projects.as_ref());
    let mut several_projects = false;
    if let Some(projects) = &projects {
        match claim(runtime, projects, &repository) {
            Some(Claim::Several) => several_projects = true,
            Some(Claim::Theirs) => {}
            // `events_get` goes by the watch's project, which follows the
            // registry an hour later. What it shows now is covered now, also
            // while a folder can't be looked into.
            _ if shown => {}
            Some(Claim::NotTheirs) => return Ok(not_covered("not_your_project")),
            None => return Err(agent_projects_unavailable()),
        }
    }
    let watched = watching.check(
        &repository,
        several_projects,
        runtime.watch_github.held_elsewhere(),
    );
    Ok(match watched {
        Err(reason) => not_covered(reason.code()),
        Ok(()) if shown => json!({"result": {"covered": true}}),
        // The watches still have another project's label.
        Ok(()) => not_covered(Unwatched::NotYet.code()),
    })
}

fn not_covered(reason: &str) -> Value {
    json!({"result": {"covered": false, "reason": reason}})
}

/// Whose the repository is, as the registry lists it now, or `None` when it
/// can't say.
fn claim(runtime: &ModuleRuntime, projects: &BTreeSet<String>, repository: &str) -> Option<Claim> {
    if projects.is_empty() {
        return Some(Claim::NotTheirs);
    }
    claim_on(
        runtime.repository_registry.as_deref()?,
        projects,
        repository,
    )
}

#[cfg(test)]
#[path = "github_repository_coverage_tests.rs"]
mod tests;
