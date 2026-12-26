//! Whether anyone gets GitHub notices for a repository, and if not, why.
//!
//! `github.repository.coverage` answers for one Fonso. Automations asks when a
//! Fonso starts an automation, because one for a mistyped name would otherwise
//! wait forever. `github.coverage` answers for the Fonsos of a project, on the
//! project's page in the Alfonso app. Both are in this file, and both take their
//! verdict from [`watched`], so that they can't contradict each other. So does
//! `github_watch`, when a flow wants to follow one item: with `existing` it
//! promises that the flow needs no watch of its own ([`hears`]).

use super::*;
use cortexkit_store::StoreError;
use plexus_core::github_watch::{Hears, WatchError, WatchKind};
use plexus_core::repository_ownership::{claim_on, Claim, RepositoryClaims};
use plexus_core::storage::repository_coverage::{shown_to, GithubWatching, Unwatched};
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
    match for_fonso(runtime, agent, &repository, None) {
        Ok(Ok(())) => Ok(json!({"result": {"covered": true}})),
        Ok(Err(reason)) => Ok(not_covered(reason)),
        Err(NoVerdict::Projects) => Err(agent_projects_unavailable()),
        Err(NoVerdict::Store(error)) => Err(crate::wire::store_failure(
            "repository coverage read",
            "the watches of this repository could not be read",
            &error,
        )),
    }
}

/// Whether `events_get` shows this Fonso all events of `kind` in the
/// repository, a lowercase `owner/name`. It may ask Agents and Projects.
pub(super) fn hears(
    runtime: &ModuleRuntime,
    agent: &str,
    repository: &str,
    kind: WatchKind,
) -> Result<Hears, WatchError> {
    match blocking_section(|| for_fonso(runtime, agent, repository, Some(kind))) {
        Ok(Ok(())) => Ok(Hears::Yes),
        Ok(Err(_)) => Ok(Hears::No),
        Err(NoVerdict::Projects) => Ok(Hears::Unknown),
        Err(NoVerdict::Store(error)) => Err(error.into()),
    }
}

/// Why nobody can say whether a repository is covered.
enum NoVerdict {
    /// Agents and Projects didn't say what belongs to the Fonso.
    Projects,
    Store(StoreError),
}

/// Whether the notices for the repository reach this Fonso, or the reason why
/// not. With a `kind` only the watches that bring this kind count.
fn for_fonso(
    runtime: &ModuleRuntime,
    agent: &str,
    repository: &str,
    kind: Option<WatchKind>,
) -> Result<Result<(), &'static str>, NoVerdict> {
    let store = &runtime.store;
    let own_bot = store
        .github_bot_covers(repository, agent)
        .map_err(NoVerdict::Store)?;
    let projects = if own_bot {
        None
    } else {
        Some(agent_projects(runtime, agent).map_err(|_| NoVerdict::Projects)?)
    };
    let watching = store.github_watching().map_err(NoVerdict::Store)?;
    let shown_to_them = |watches: &[Option<String>]| shown_to(watches, own_bot, projects.as_ref());
    let shown = shown_to_them(&watching.projects(repository, kind));
    let mut several_projects = false;
    if let Some(projects) = &projects {
        match claim(runtime, projects, repository) {
            Some(Claim::Several) => several_projects = true,
            Some(Claim::Theirs) => {}
            // `events_get` goes by the watch's project, which follows the
            // registry an hour later. What it shows now is covered now, also
            // while a folder can't be looked into.
            _ if shown => {}
            Some(Claim::NotTheirs) => return Ok(Err("not_your_project")),
            None => return Err(NoVerdict::Projects),
        }
    }
    let elsewhere = runtime.watch_github.held_elsewhere();
    let verdict = watched(
        &watching,
        repository,
        kind,
        several_projects,
        shown_to_them,
        elsewhere,
    );
    Ok(verdict.map_err(Unwatched::code))
}

fn not_covered(reason: &str) -> Value {
    json!({"result": {"covered": false, "reason": reason}})
}

/// Whether notices for the repository reach the Fonsos in question. `shown_to_them`
/// says whether `events_get` shows them the events of one of these watches.
fn watched(
    watching: &GithubWatching,
    repository: &str,
    kind: Option<WatchKind>,
    several_projects: bool,
    shown_to_them: impl Fn(&[Option<String>]) -> bool,
    watched_elsewhere: bool,
) -> Result<(), Unwatched> {
    let working = watching.check(repository, kind, several_projects, watched_elsewhere)?;
    // A watch that isn't shown to them still has another project's label.
    shown_to_them(&working)
        .then_some(())
        .ok_or(Unwatched::NotYet)
}

/// The most repositories in one `github.coverage` call.
pub(super) const MAX_REPOSITORIES: usize = 100;

/// Why the app hears that a repository isn't covered, or may not be.
enum Reason {
    /// Not of the form `owner/name`.
    InvalidName,
    NoProject,
    /// Agents and Projects didn't say whose it is.
    Unknown,
    Unwatched(Unwatched),
}

impl Reason {
    fn code(&self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::NoProject => "no_project",
            Self::Unknown => "unknown",
            Self::Unwatched(reason) => reason.code(),
        }
    }
}

/// The reply of `github.coverage`: one row for each name in `asked`, in the same
/// order. It asks Agents and Projects once and reads the store once.
pub(super) fn for_app(runtime: &ModuleRuntime, asked: &[String]) -> Result<Value, StoreError> {
    let names: Vec<_> = asked
        .iter()
        .map(|name| (name, plexus_core::github::repository_name(name)))
        .collect();
    let registry = runtime.repository_registry.as_deref();
    let claims = registry
        .filter(|_| names.iter().any(|(_, name)| name.is_some()))
        .and_then(RepositoryClaims::read);
    let watching = runtime.store.github_watching()?;
    let elsewhere = runtime.watch_github.held_elsewhere();
    let row = |(asked, name): &(&String, Option<String>)| {
        let Some(name) = name else {
            return app_row(asked, Err(Reason::InvalidName));
        };
        let claimants = claims.as_ref().and_then(|claims| claims.of(name));
        let verdict = app_verdict(&watching, name, claimants.as_ref(), elsewhere);
        let several = matches!(verdict, Err(Reason::Unwatched(Unwatched::SeveralProjects)));
        let mut row = app_row(asked, verdict);
        if several {
            row["projects"] = json!(claimants);
        }
        row
    };
    Ok(json!({"repositories": names.iter().map(row).collect::<Vec<_>>()}))
}

fn app_row(asked: &str, verdict: Result<(), Reason>) -> Value {
    match verdict {
        Ok(()) => json!({"repository": asked, "covered": true}),
        Err(reason) => json!({
            "repository": asked,
            "covered": (!matches!(reason, Reason::Unknown)).then_some(false),
            "reason": reason.code(),
        }),
    }
}

/// Whether the Fonsos of the project that has `repository` get its notices.
/// `claimants` are the projects that claim it, or `None` when that isn't known.
fn app_verdict(
    watching: &GithubWatching,
    repository: &str,
    claimants: Option<&BTreeSet<String>>,
    elsewhere: bool,
) -> Result<(), Reason> {
    let watches = watching.projects(repository, None);
    let several = claimants.is_some_and(|projects| projects.len() > 1);
    let projects = match claimants {
        Some(projects) if !projects.is_empty() => projects.clone(),
        // `events_get` goes by the watch's project, which follows the registry
        // an hour later. So the Fonsos of that project still hear of it.
        _ => watches.iter().flatten().cloned().collect(),
    };
    let shown_to_them = |watches: &[Option<String>]| shown_to(watches, false, Some(&projects));
    let shown = shown_to_them(&watches);
    match claimants {
        None if !shown => return Err(Reason::Unknown),
        Some(projects) if projects.is_empty() && !shown => return Err(Reason::NoProject),
        _ => {}
    }
    watched(
        watching,
        repository,
        None,
        several,
        shown_to_them,
        elsewhere,
    )
    .map_err(Reason::Unwatched)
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
pub(crate) mod tests;
