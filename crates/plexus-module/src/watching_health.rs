//! What a person should know about GitHub although the service works: a sentence
//! each, shown beside the health status without changing it.
//!
//! None of these make the service degraded. The daemon doesn't let a degraded
//! computer take the GitHub watching role, so one repository with a problem
//! would end the watching of all the others.

use crate::health::{Finding, Priority};
use plexus_core::{
    causes::{Names, ReadingSubject, ToolLossAffects, Why},
    connect_problem::ConnectProblem,
    storage::{
        github_app::{AppSignIn, KeyShare},
        PlexusStore,
    },
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The metric that says whether the hub has anything to bring to this computer.
pub(crate) const WATCHES_ANYTHING: &str = "watchesAnything";

/// How many names a sentence lists before it only counts.
const NAMED: usize = 5;

/// Read what the sentences are made from into the cached health metrics.
pub(crate) fn read(store: &PlexusStore, metrics: &mut Value) {
    let mut put = |name: &str, value: Result<Value, String>| match value {
        Ok(value) => metrics[name] = value,
        Err(error) => {
            tracing::warn!(target: "health", field = %name, %error, "watching health read failed");
        }
    };
    put(
        WATCHES_ANYTHING,
        store
            .watches_anything()
            .map(|watches| json!(watches))
            .map_err(|error| error.to_string()),
    );
    put(
        "unreadableRepositories",
        store
            .unreadable_repositories()
            .map(|repositories| json!(repositories))
            .map_err(|error| error.to_string()),
    );
    put(
        "failingWatches",
        store
            .failing_watches()
            .map(|watches| {
                watches
                    .iter()
                    .map(|(action, repository)| json!({"action": action, "repository": repository}))
                    .collect()
            })
            .map_err(|error| error.to_string()),
    );
    put(
        "repositoriesWithoutNumber",
        store
            .repositories_without_number()
            .map(|repositories| json!(repositories))
            .map_err(|error| error.to_string()),
    );
    put(
        "connectionProblems",
        store
            .connection_problems()
            .map(|problems| {
                problems
                    .iter()
                    .map(|(name, problem)| json!({"name": name, "code": problem.code()}))
                    .collect()
            })
            .map_err(|error| error.to_string()),
    );
    put(
        "heldTools",
        store
            .held_own_tools()
            .map(|tools| {
                tools
                    .iter()
                    .map(|tool| {
                        let mut row = json!({"app": tool.app_key, "tool": tool.action});
                        if tool.missing {
                            row["missing"] = json!(true);
                        }
                        row
                    })
                    .collect()
            })
            .map_err(|error| error.to_string()),
    );
}

/// What CortexKit's GitHub app contributes on this computer, read together with
/// the metrics above.
#[derive(Clone, Default)]
pub(crate) struct AppHealth {
    /// `metrics.watchGithub.app`. Null without a sign-in for the app's relay.
    pub(crate) metrics: Value,
    pub(crate) key: KeyShare,
}

impl AppHealth {
    /// GitHub refuses the person's key, or `repairs` names one of its
    /// connections, and the app goes on without it.
    pub(crate) fn refused_key_note(&self, repairs: &BTreeMap<String, String>) -> Option<Finding> {
        let refused = self.key.waits
            || self
                .key
                .connections
                .iter()
                .any(|connection| repairs.contains_key(connection));
        if !refused || self.metrics["status"] != AppSignIn::Connected.as_str() {
            return None;
        }
        let missing = names(&json!(self.key.only_by_key))
            .map(|names| format!("nothing is heard from {names}, and "))
            .unwrap_or_default();
        Some(Finding::note(
            format!(
            "the GitHub key needs a new sign-in under \"Sign-ins & keys\"; until then {missing}\
             Fonsos can't read the log of a failed build; notices through CortexKit's GitHub app \
             go on"
        ),
            Why::GithubKeySignIn {
                repositories: (!self.key.only_by_key.is_empty())
                    .then(|| Names::from_names(self.key.only_by_key.iter().map(String::as_str))),
            },
        ))
    }
}

pub(crate) fn read_app(store: &PlexusStore) -> Result<AppHealth, cortexkit_store::StoreError> {
    Ok(AppHealth {
        metrics: app_metrics(store)?,
        key: store.github_key_share()?,
    })
}

fn app_metrics(store: &PlexusStore) -> Result<Value, cortexkit_store::StoreError> {
    let state = store.github_app_list_state()?;
    let Some(status) = store
        .github_app_sign_in()
        .or(state.read_at_ms.map(|_| AppSignIn::Connected))
    else {
        return Ok(Value::Null);
    };
    Ok(json!({
        "status": status.as_str(),
        "repositories": state.repositories,
        "watched": state.watched,
        "lastReadAtMs": state.read_at_ms,
        "lastError": state.error.map(|(code, at)| json!({"code": code, "atMs": at})),
        // With the person's GitHub key as well, polling is the main thing and
        // the app an extra.
        "alone": !store.polls_github()?,
    }))
}

/// One sentence for the computer that watches GitHub, when the app is all it
/// has for that.
pub(crate) fn app_summary(app: &Value) -> Option<Finding> {
    if app["alone"] != true {
        return None;
    }
    if app["status"] == AppSignIn::NeedsSignIn.as_str() {
        return Some(Finding::note(
            "Not watching GitHub: CortexKit's GitHub app has to be connected again.",
            Why::GithubAppSignIn,
        ));
    }
    let (text, watched, repositories) = if app["lastReadAtMs"].is_null() {
        (
            "Watching GitHub through CortexKit's app, without a key.".into(),
            None,
            None,
        )
    } else {
        (
            format!(
                "Watching {} of {} repositories on GitHub through CortexKit's app, without a key.",
                app["watched"], app["repositories"]
            ),
            app["watched"].as_u64(),
            app["repositories"].as_u64(),
        )
    };
    Some(Finding::new(
        text,
        Priority::Information,
        Why::WatchingThroughApp {
            watched,
            repositories,
        },
    ))
}

/// The findings for what [`read`] found.
pub(crate) fn notes(metrics: &Value) -> Vec<Finding> {
    let mut notes = Vec::new();
    if let Some(names) = names(&metrics["unreadableRepositories"]) {
        notes.push(Finding::note(
            format!("the GitHub key can't read {names}, so nothing there is watched"),
            Why::RepositoriesUnreadable {
                repositories: cause_names(&metrics["unreadableRepositories"]),
            },
        ));
    }
    if let Some(names) = names(&metrics["repositoriesWithoutNumber"]) {
        notes.push(Finding::note(
            format!(
            "new repositories can't be watched ({names}) because the \"GitHub Actions\" connection \
             was removed; to get it back, remove the GitHub key under \"Sign-ins & keys\" and add \
             it again"
        ),
            Why::RepositoriesUnknown {
                repositories: cause_names(&metrics["repositoriesWithoutNumber"]),
            },
        ));
    }
    notes.extend(failing_watches(&metrics["failingWatches"]));
    notes.extend(held_tools(&metrics["heldTools"]));
    notes.extend(connection_problems(&metrics["connectionProblems"]));
    notes
}

/// What a watch with this action reports.
fn subject(action: &str) -> &'static str {
    subject_info(action).0
}

fn subject_info(action: &str) -> (&'static str, ReadingSubject) {
    match action {
        "list_issues" => ("issues", ReadingSubject::Issues),
        "list_pull_requests" => ("pull requests", ReadingSubject::PullRequests),
        "get_latest_release" => ("releases", ReadingSubject::Releases),
        "list_workflow_runs" => ("builds", ReadingSubject::Builds),
        _ => ("something", ReadingSubject::Something),
    }
}

/// One sentence per kind of notice that is missing.
fn failing_watches(watches: &Value) -> Vec<Finding> {
    let mut failing = BTreeMap::<&str, (ReadingSubject, Vec<&Value>)>::new();
    for watch in watches.as_array().into_iter().flatten() {
        if let Some(action) = watch["action"].as_str() {
            let (what, subject) = subject_info(action);
            failing
                .entry(what)
                .or_insert_with(|| (subject, Vec::new()))
                .1
                .push(&watch["repository"]);
        }
    }
    failing
        .into_iter()
        .filter_map(|(what, (subject, repositories))| {
            let repositories = json!(repositories);
            let names = names(&repositories)?;
            Some(Finding::note(
                format!(
                    "reading {what} of {names} at GitHub keeps failing, so there are no notices \
                 about them; it is tried again every hour, and if it stays like this, the GitHub \
                 key may lack a permission"
                ),
                Why::ReadingFails {
                    subject,
                    repositories: cause_names(&repositories),
                },
            ))
        })
        .collect()
}

/// One sentence per cause, naming the services that can't be reached for it.
fn connection_problems(problems: &Value) -> Vec<Finding> {
    let mut by_cause = BTreeMap::<ConnectProblem, Vec<&Value>>::new();
    for problem in problems.as_array().into_iter().flatten() {
        if let Some(cause) = problem["code"].as_str().and_then(ConnectProblem::from_code) {
            by_cause.entry(cause).or_default().push(&problem["name"]);
        }
    }
    by_cause
        .into_iter()
        .filter_map(|(cause, services)| {
            let services = json!(services);
            let names = names(&services)?;
            Some(Finding::note(
                format!("{names} can't be reached: {}", cause.cause()),
                cause.why(Some(cause_names(&services))),
            ))
        })
        .collect()
}

/// Explain both missing and changed tools when a service has some of each.
fn held_tools(tools: &Value) -> Vec<Finding> {
    let mut held = BTreeMap::<(&str, bool), Vec<&str>>::new();
    for tool in tools.as_array().into_iter().flatten() {
        let tool_missing = tool["missing"] == true;
        if let (Some(app), Some(tool)) = (tool["app"].as_str(), tool["tool"].as_str()) {
            let tools = held.entry((app, tool_missing)).or_default();
            if !tools.contains(&tool) {
                tools.push(tool);
            }
        }
    }
    held.into_iter()
        .map(|((app, tool_missing), tools)| {
            let (missing, affects) = match app {
                "github" => (github_loss(&tools), ToolLossAffects::Notices),
                "grep_app" => ("code search doesn't work".into(), ToolLossAffects::CodeSearch),
                _ => ("web search with it doesn't work".into(), ToolLossAffects::WebSearch),
            };
            let service = match app {
                "github" => "GitHub",
                "grep_app" => "grep.app",
                "zai" => "Z.AI",
                other => other,
            };
            if tool_missing {
                let advice = if app == "github" {
                    ". If you use a key, check that it may read the repositories."
                } else {
                    ""
                };
                return Finding::note(format!("{service} didn't list tools that Service Connections needs, so {missing} until it lists them again ({}){advice}", tools.join(", ")), Why::ServiceLostTools { service: service.into(), tools: Names::from_names(tools), affects });
            }
            Finding::note(format!(
                "{service} changed what it expects, so {missing} until Service Connections \
                 is updated ({})",
                tools.join(", ")
            ), Why::ServiceChangedTools { service: service.into(), tools: Names::from_names(tools), affects })
        })
        .collect()
}

fn cause_names(list: &Value) -> Names {
    Names::from_names(
        list.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    )
}

fn github_loss(tools: &[&str]) -> String {
    let mut lost: Vec<_> = ["list_issues", "list_pull_requests", "get_latest_release"]
        .into_iter()
        .filter(|tool| tools.contains(tool))
        .map(subject)
        .collect();
    let Some(last) = lost.pop() else {
        return "notices don't say who changed something".into();
    };
    let what = if lost.is_empty() {
        last.to_owned()
    } else {
        format!("{} and {last}", lost.join(", "))
    };
    format!("there are no notices about {what}")
}

/// The names in a list, or `None` when it is empty or was never read.
fn names(list: &Value) -> Option<String> {
    let list = list.as_array().filter(|list| !list.is_empty())?;
    let names = list
        .iter()
        .filter_map(Value::as_str)
        .take(NAMED)
        .collect::<Vec<_>>()
        .join(", ");
    Some(match list.len().saturating_sub(NAMED) {
        0 => names,
        more => format!("{names} and {more} more"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notes(metrics: &Value) -> Vec<String> {
        super::notes(metrics)
            .into_iter()
            .map(|finding| finding.text)
            .collect()
    }

    #[test]
    fn a_sentence_names_five_repositories_and_counts_the_rest() {
        assert!(notes(&json!({})).is_empty());
        assert!(notes(&json!({"unreadableRepositories":[]})).is_empty());
        assert_eq!(
            notes(&json!({"unreadableRepositories":["a/1","a/2","a/3","a/4","a/5","a/6","a/7"]})),
            ["the GitHub key can't read a/1, a/2, a/3, a/4, a/5 and 2 more, so nothing there is watched"]
        );
    }

    #[test]
    fn a_key_that_ran_out_is_named_beside_the_app() {
        let mut app = AppHealth {
            metrics: json!({"status": "connected"}),
            key: KeyShare {
                connections: ["direct/conn-github".into()].into(),
                waits: false,
                only_by_key: vec!["org/other".into()],
            },
        };
        let none = BTreeMap::new();
        assert!(app.refused_key_note(&none).is_none());
        let refused = BTreeMap::from([(
            "direct/conn-github".to_owned(),
            "credential_auth_required".to_owned(),
        )]);
        let note = app.refused_key_note(&refused).unwrap();
        assert_eq!(
            note.text,
            "the GitHub key needs a new sign-in under \"Sign-ins & keys\"; until then nothing is \
             heard from org/other, and Fonsos can't read the log of a failed build; notices \
             through CortexKit's GitHub app go on"
        );
        app.key.waits = true;
        assert_eq!(app.refused_key_note(&none).unwrap().text, note.text);
        // Without the app nothing goes on, so the key stays a failure.
        app.metrics["status"] = json!("needs_sign_in");
        assert!(app.refused_key_note(&refused).is_none());
    }

    #[test]
    fn a_computer_with_only_the_app_says_what_it_does() {
        let app = |status: &str, read: Value, alone: bool| json!({"status":status,"repositories":12,"watched":3,"lastReadAtMs":read,"alone":alone});
        assert_eq!(
            app_summary(&app("connected", json!(5), true)).unwrap().text,
            "Watching 3 of 12 repositories on GitHub through CortexKit's app, without a key."
        );
        assert_eq!(
            app_summary(&app("connected", Value::Null, true))
                .unwrap()
                .text,
            "Watching GitHub through CortexKit's app, without a key."
        );
        assert_eq!(
            app_summary(&app("needs_sign_in", json!(5), true))
                .unwrap()
                .text,
            "Not watching GitHub: CortexKit's GitHub app has to be connected again."
        );
        assert!(app_summary(&app("connected", json!(5), false)).is_none());
        assert!(app_summary(&Value::Null).is_none());
    }

    #[test]
    fn a_removed_connection_that_new_repositories_need_has_a_way_back() {
        assert_eq!(
            notes(&json!({"repositoriesWithoutNumber":["owner/new"]})),
            [
                "new repositories can't be watched (owner/new) because the \"GitHub Actions\" \
              connection was removed; to get it back, remove the GitHub key under \"Sign-ins & \
              keys\" and add it again"
            ]
        );
    }

    #[test]
    fn failing_reads_are_named_by_what_is_missing() {
        let watch =
            |action: &str, repository: &str| json!({"action":action,"repository":repository});
        assert_eq!(
            notes(&json!({"failingWatches":[
                watch("list_pull_requests", "a/1"), watch("list_pull_requests", "a/2"),
            ]})),
            ["reading pull requests of a/1, a/2 at GitHub keeps failing, so there are no notices \
              about them; it is tried again every hour, and if it stays like this, the GitHub key \
              may lack a permission"]
        );
    }

    #[test]
    fn services_that_cannot_be_reached_are_named_by_cause() {
        let service = |name: &str, code: &str| json!({"name":name,"code":code});
        assert_eq!(
            notes(&json!({"connectionProblems":[
                service("Notion", "proxy_refused"),
                service("Linear", "certificate_untrusted"),
                service("Sentry", "proxy_refused"),
                service("Other", "from_a_newer_version"),
            ]})),
            [
                "Notion, Sentry can't be reached: this computer's proxy refused the connection",
                "Linear can't be reached: the connection's certificate isn't trusted",
            ]
        );
    }

    #[test]
    fn a_held_tool_says_what_is_missing() {
        let tool = |app: &str, tool: &str| json!({"app":app,"tool":tool});
        assert_eq!(
            notes(&json!({"heldTools":[
                tool("github", "issue_read"),
                tool("github", "list_issues"),
                tool("github", "list_pull_requests"),
                tool("grep_app", "searchGitHub"),
            ]})),
            [
                "GitHub changed what it expects, so there are no notices about issues and pull \
                 requests until Service Connections is updated (issue_read, list_issues, \
                 list_pull_requests)",
                "grep.app changed what it expects, so code search doesn't work until Service \
                 Connections is updated (searchGitHub)",
            ]
        );
        assert_eq!(
            notes(&json!({"heldTools":[tool("github", "issue_read")]})),
            [
                "GitHub changed what it expects, so notices don't say who changed something until \
              Service Connections is updated (issue_read)"
            ]
        );
    }

    #[test]
    fn an_omitted_own_tool_explains_that_the_next_list_can_restore_it() {
        assert_eq!(notes(&json!({"heldTools":[
            {"app":"github","tool":"list_issues","missing":true}
        ]})), ["GitHub didn't list tools that Service Connections needs, so there are no notices about issues until it lists them again (list_issues). If you use a key, check that it may read the repositories."]);
    }
}
