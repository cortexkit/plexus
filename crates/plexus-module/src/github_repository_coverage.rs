//! Whether anyone gets GitHub notices for a repository, and if not, why.
//!
//! `github.repository.coverage` answers for one Fonso. Automations asks when a
//! Fonso starts an automation, because one for a mistyped name would otherwise
//! wait forever. `github.coverage` answers for the Fonsos of a project, on the
//! project's page in the Alfonso app. Both are in this file, and both take their
//! verdict from [`watched`], so that they can't contradict each other. So does
//! `github_watch`, when a flow wants to follow one item: with `existing` it
//! promises that the flow needs no watch of its own ([`hears`]).
//!
//! A repository can be in several projects of the person, and the Fonsos of each
//! hear about it. It can be asked for by a former name that the list of
//! CortexKit's GitHub app knows, because a folder's address keeps it after a
//! rename. Projects with the old and the new address have it together, also while
//! watches with the person's key go on under both names.

use super::*;
use cortexkit_store::StoreError;
use plexus_core::github_watch::{Hears, WatchError, WatchKind};
use plexus_core::repository_ownership::{Claim, RepositoryClaims};
use plexus_core::storage::repository_coverage::{shown_to, GithubWatching, Unwatched};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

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
        Ok(answer) => {
            let mut reply = match answer.verdict {
                Ok(()) => json!({"result": {"covered": true}}),
                Err(reason) => {
                    let mut reply = not_covered(reason.code());
                    reason.add_account(&mut reply["result"]);
                    reply
                }
            };
            add_current_name(&mut reply["result"], answer.current_name.as_deref());
            Ok(reply)
        }
        Err(NoVerdict::Silent | NoVerdict::Unreadable) => Err(agent_projects_unavailable()),
        Err(NoVerdict::Store(error)) => Err(crate::wire::store_failure(
            "repository coverage read",
            "the watches of this repository could not be read",
            &error,
        )),
    }
}

/// How long a flow's question waits for Agents and Projects, which is away for
/// some seconds while it is updated. A flow asks once and can't wait by itself.
/// The rest of its 30 seconds is for the questions to GitHub.
const WAIT_FOR_PROJECTS: Duration = if cfg!(test) {
    Duration::from_millis(400)
} else {
    Duration::from_secs(12)
};
const ASK_AGAIN_AFTER: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(1)
};

/// Say what a repository is called now, if it was asked for by a former name.
/// What comes through CortexKit's GitHub app carries the present one, so a filter
/// for the former one doesn't match it.
fn add_current_name(answer: &mut Value, current_name: Option<&str>) {
    if let Some(name) = current_name {
        answer["current_name"] = json!(name);
    }
}

/// Whether `events_get` shows this Fonso all events of `kind` in the
/// repository, a lowercase `owner/name`. It may ask Agents and Projects.
///
/// A former name is never a yes or a no. The app's events carry the present name,
/// and a change has one notice, so a flow that waits for the former name would
/// miss it, with or without a watch of its own.
pub(super) fn hears(
    runtime: &ModuleRuntime,
    agent: &str,
    repository: &str,
    kind: WatchKind,
) -> Result<Hears, WatchError> {
    let started = Instant::now();
    let answer = blocking_section(|| loop {
        let answer = for_fonso(runtime, agent, repository, Some(kind));
        let silent = matches!(answer, Err(NoVerdict::Silent));
        if !silent || started.elapsed() + ASK_AGAIN_AFTER >= WAIT_FOR_PROJECTS {
            break answer;
        }
        std::thread::sleep(ASK_AGAIN_AFTER);
    });
    let current_name = match &answer {
        Ok(answer) => answer.current_name.clone(),
        Err(_) => None,
    };
    let renamed = runtime
        .store
        .github_watching()?
        .current_name(repository)
        .is_some();
    if renamed {
        return Ok(Hears::Renamed(current_name));
    }
    match answer {
        Ok(Answer {
            verdict: Ok(()), ..
        }) => Ok(Hears::Yes),
        Ok(_) => Ok(Hears::No),
        Err(NoVerdict::Silent | NoVerdict::Unreadable) => Ok(Hears::Unknown),
        Err(NoVerdict::Store(error)) => Err(error.into()),
    }
}

/// What one Fonso may know about a repository.
struct Answer {
    /// The reason stands where its notices don't reach the Fonso.
    verdict: Result<(), Reason>,
    /// What the repository is called now, if it was asked for by a former name.
    current_name: Option<String>,
}

/// Why nobody can say whether a repository is covered.
enum NoVerdict {
    /// Agents and Projects didn't answer.
    Silent,
    /// Agents and Projects couldn't look into a folder that the repository may
    /// be in. That can last for days.
    Unreadable,
    Store(StoreError),
}

/// Whether the notices for the repository reach this Fonso, or the reason why
/// not. With a `kind` only the watches that bring this kind count.
fn for_fonso(
    runtime: &ModuleRuntime,
    agent: &str,
    repository: &str,
    kind: Option<WatchKind>,
) -> Result<Answer, NoVerdict> {
    let store = &runtime.store;
    let own_bot = store
        .github_bot_covers(repository, agent)
        .map_err(NoVerdict::Store)?;
    let projects = if own_bot {
        None
    } else {
        Some(agent_projects(runtime, agent).map_err(|_| NoVerdict::Silent)?)
    };
    let watching = store.github_watching().map_err(NoVerdict::Store)?;
    let shown_to_them = |watches: &[Option<String>]| shown_to(watches, own_bot, projects.as_ref());
    let shown = shown_to_them(&watching.projects(repository, kind));
    if let Some(projects) = &projects {
        match claim(runtime, &watching, projects, repository) {
            Ok(Claim::Theirs) => {}
            // `events_get` goes by the watch's projects, which follow the
            // registry an hour later. What it shows now is covered now, also
            // while a folder can't be looked into.
            _ if shown => {}
            // It isn't said either what somebody else's repository is called now.
            Ok(Claim::NotTheirs) => {
                return Ok(Answer {
                    verdict: Err(Reason::NotYourProject),
                    current_name: None,
                })
            }
            Err(why) => return Err(why),
        }
    }
    let elsewhere = runtime.watch_github.held_elsewhere();
    let verdict = watched(&watching, repository, kind, shown_to_them, elsewhere);
    Ok(Answer {
        verdict: verdict.map(|_| ()).map_err(Reason::Unwatched),
        current_name: watching.current_name(repository).map(str::to_owned),
    })
}

fn not_covered(reason: &str) -> Value {
    json!({"result": {"covered": false, "reason": reason}})
}

/// Whether notices for the repository reach the Fonsos in question: the projects
/// of the watches that bring them. `shown_to_them` says whether `events_get` shows
/// them the events of a watch with one of these projects.
fn watched(
    watching: &GithubWatching,
    repository: &str,
    kind: Option<WatchKind>,
    shown_to_them: impl Fn(&[Option<String>]) -> bool,
    watched_elsewhere: bool,
) -> Result<Vec<Option<String>>, Unwatched> {
    let working = watching.check(repository, kind, watched_elsewhere)?;
    // A watch that isn't shown to them still has only other projects.
    if shown_to_them(&working) {
        Ok(working)
    } else {
        Err(Unwatched::NotYet)
    }
}

/// The most repositories in one `github.coverage` call.
pub(super) const MAX_REPOSITORIES: usize = 100;

/// Why a repository isn't covered, or may not be.
enum Reason {
    /// Not of the form `owner/name`.
    InvalidName,
    NoProject,
    NotYourProject,
    /// Agents and Projects didn't say whose it is.
    Unknown,
    Unwatched(Unwatched),
}

impl Reason {
    fn code(&self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::NoProject => "no_project",
            Self::NotYourProject => "not_your_project",
            Self::Unknown => "unknown",
            Self::Unwatched(reason) => reason.code(),
        }
    }

    fn add_account(&self, reply: &mut Value) {
        match self {
            Self::Unwatched(Unwatched::AccountDisconnected { account, reason }) => {
                reply["account"] = json!(account);
                if let Some(reason) = reason {
                    reply["disconnected"] = json!(reason.code());
                }
            }
            Self::Unwatched(Unwatched::HeldElsewhere { account }) => {
                reply["account"] = json!(account);
            }
            _ => {}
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
    let watching = runtime.store.github_watching()?;
    let registry = runtime.repository_registry.as_deref();
    let claims = registry
        .filter(|_| names.iter().any(|(_, name)| name.is_some()))
        .and_then(|registry| RepositoryClaims::read(registry, watching.former_names()));
    let elsewhere = runtime.watch_github.held_elsewhere();
    let row = |(asked, name): &(&String, Option<String>)| {
        let Some(name) = name else {
            return app_row(asked, Err(Reason::InvalidName));
        };
        let claimants = claims.as_ref().and_then(|claims| claims.of(name));
        let verdict = app_verdict(&watching, name, claimants.as_ref(), elsewhere);
        // The Fonsos of a project that has just joined can still have to wait.
        let hearing = match (&verdict, claimants) {
            (Ok(watched_for), Some(claimants)) if claimants.len() > 1 => Some(
                claimants
                    .into_iter()
                    .filter(|project| watched_for.iter().flatten().any(|other| other == project))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        };
        let mut row = app_row(asked, verdict.map(|_| ()));
        if let Some(projects) = hearing {
            row["projects"] = json!(projects);
        }
        add_current_name(&mut row, watching.current_name(name));
        row
    };
    Ok(json!({"repositories": names.iter().map(row).collect::<Vec<_>>()}))
}

fn app_row(asked: &str, verdict: Result<(), Reason>) -> Value {
    match verdict {
        Ok(()) => json!({"repository": asked, "covered": true}),
        Err(reason) => {
            let mut row = json!({
                "repository": asked,
                "covered": (!matches!(reason, Reason::Unknown)).then_some(false),
                "reason": reason.code(),
            });
            reason.add_account(&mut row);
            row
        }
    }
}

/// Whether the Fonsos of a project that has `repository` get its notices: the
/// projects of the watches that bring them. `claimants` are the projects that
/// claim it, or `None` when that isn't known.
fn app_verdict(
    watching: &GithubWatching,
    repository: &str,
    claimants: Option<&BTreeSet<String>>,
    elsewhere: bool,
) -> Result<Vec<Option<String>>, Reason> {
    let watches = watching.projects(repository, None);
    let projects = match claimants {
        Some(projects) if !projects.is_empty() => projects.clone(),
        // `events_get` goes by the watch's projects, which follow the registry
        // an hour later. So the Fonsos of those projects still hear of it.
        _ => watches.iter().flatten().cloned().collect(),
    };
    let shown_to_them = |watches: &[Option<String>]| shown_to(watches, false, Some(&projects));
    let shown = shown_to_them(&watches);
    match claimants {
        None if !shown => return Err(Reason::Unknown),
        Some(projects) if projects.is_empty() && !shown => return Err(Reason::NoProject),
        _ => {}
    }
    watched(watching, repository, None, shown_to_them, elsewhere).map_err(Reason::Unwatched)
}

/// Whose the repository is, as the registry lists it now.
fn claim(
    runtime: &ModuleRuntime,
    watching: &GithubWatching,
    projects: &BTreeSet<String>,
    repository: &str,
) -> Result<Claim, NoVerdict> {
    if projects.is_empty() {
        return Ok(Claim::NotTheirs);
    }
    let registry = runtime.repository_registry.as_deref();
    registry
        .and_then(|registry| RepositoryClaims::read(registry, watching.former_names()))
        .ok_or(NoVerdict::Silent)?
        .seen_from(projects, repository)
        .ok_or(NoVerdict::Unreadable)
}

#[cfg(test)]
#[path = "github_repository_coverage_tests.rs"]
pub(crate) mod tests;
