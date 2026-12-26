//! What a person should know about GitHub although the service works: a sentence
//! each, shown beside the health status without changing it.
//!
//! None of these make the service degraded. The daemon doesn't let a degraded
//! computer take the GitHub watching role, so one repository with a problem
//! would end the watching of all the others.

use plexus_core::{
    connect_problem::ConnectProblem,
    storage::{
        github_app::{AppSignIn, KeyShare},
        PlexusStore,
    },
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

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
    pub(crate) fn refused_key_note(&self, repairs: &BTreeMap<String, String>) -> Option<String> {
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
        Some(format!(
            "the GitHub key needs a new sign-in under \"Sign-ins & keys\"; until then {missing}\
             Fonsos can't read the log of a failed build; notices through CortexKit's GitHub app \
             go on"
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
pub(crate) fn app_summary(app: &Value) -> Option<String> {
    if app["alone"] != true {
        return None;
    }
    if app["status"] == AppSignIn::NeedsSignIn.as_str() {
        return Some(
            "Not watching GitHub: CortexKit's GitHub app has to be connected again.".into(),
        );
    }
    Some(if app["lastReadAtMs"].is_null() {
        "Watching GitHub through CortexKit's app, without a key.".into()
    } else {
        format!(
            "Watching {} of {} repositories on GitHub through CortexKit's app, without a key.",
            app["watched"], app["repositories"]
        )
    })
}

/// The sentences for what [`read`] found, and for the Fonsos' GitHub bots.
pub(crate) fn notes(metrics: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(names) = names(&metrics["unreadableRepositories"]) {
        notes.push(format!(
            "the GitHub key can't read {names}, so nothing there is watched"
        ));
    }
    if let Some(names) = names(&metrics["repositoriesWithoutNumber"]) {
        notes.push(format!(
            "new repositories can't be watched ({names}) because the \"GitHub Actions\" connection \
             was removed; to get it back, remove the GitHub key under \"Sign-ins & keys\" and add \
             it again"
        ));
    }
    notes.extend(failing_watches(&metrics["failingWatches"]));
    notes.extend(held_tools(&metrics["heldTools"]));
    notes.extend(connection_problems(&metrics["connectionProblems"]));
    let bots = metrics["botPermissions"]["notes"].as_array();
    notes.extend(
        bots.into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
    notes
}

/// What a watch with this action reports.
fn subject(action: &str) -> &'static str {
    match action {
        "list_issues" => "issues",
        "list_pull_requests" => "pull requests",
        "get_latest_release" => "releases",
        "list_workflow_runs" => "builds",
        _ => "something",
    }
}

/// One sentence per kind of notice that is missing.
fn failing_watches(watches: &Value) -> Vec<String> {
    let mut failing = std::collections::BTreeMap::<&str, Vec<&Value>>::new();
    for watch in watches.as_array().into_iter().flatten() {
        if let Some(action) = watch["action"].as_str() {
            failing
                .entry(subject(action))
                .or_default()
                .push(&watch["repository"]);
        }
    }
    failing
        .into_iter()
        .filter_map(|(what, repositories)| {
            let names = names(&json!(repositories))?;
            Some(format!(
                "reading {what} of {names} at GitHub keeps failing, so there are no notices \
                 about them; it is tried again every hour, and if it stays like this, the GitHub \
                 key may lack a permission"
            ))
        })
        .collect()
}

/// One sentence per cause, naming the services that can't be reached for it.
fn connection_problems(problems: &Value) -> Vec<String> {
    let mut by_cause = BTreeMap::<ConnectProblem, Vec<&Value>>::new();
    for problem in problems.as_array().into_iter().flatten() {
        if let Some(cause) = problem["code"].as_str().and_then(ConnectProblem::from_code) {
            by_cause.entry(cause).or_default().push(&problem["name"]);
        }
    }
    by_cause
        .into_iter()
        .filter_map(|(cause, services)| {
            let names = names(&json!(services))?;
            Some(format!("{names} can't be reached: {}", cause.cause()))
        })
        .collect()
}

/// Explain both missing and changed tools when a service has some of each.
fn held_tools(tools: &Value) -> Vec<String> {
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
            let missing = match app {
                "github" => github_loss(&tools),
                "grep_app" => "code search doesn't work".into(),
                _ => "web search with it doesn't work".into(),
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
                return format!("{service} didn't list tools that Service Connections needs, so {missing} until it lists them again ({}){advice}", tools.join(", "));
            }
            format!(
                "{service} changed what it expects, so {missing} until Service Connections \
                 is updated ({})",
                tools.join(", ")
            )
        })
        .collect()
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
    fn the_bots_own_sentences_are_shown() {
        assert_eq!(
            notes(&json!({"botPermissions":{"notes":["a sentence about a bot"]}})),
            ["a sentence about a bot"]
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
        assert_eq!(app.refused_key_note(&none), None);
        let refused = BTreeMap::from([(
            "direct/conn-github".to_owned(),
            "credential_auth_required".to_owned(),
        )]);
        let note = app.refused_key_note(&refused).unwrap();
        assert_eq!(
            note,
            "the GitHub key needs a new sign-in under \"Sign-ins & keys\"; until then nothing is \
             heard from org/other, and Fonsos can't read the log of a failed build; notices \
             through CortexKit's GitHub app go on"
        );
        app.key.waits = true;
        assert_eq!(app.refused_key_note(&none), Some(note));
        // Without the app nothing goes on, so the key stays a failure.
        app.metrics["status"] = json!("needs_sign_in");
        assert_eq!(app.refused_key_note(&refused), None);
    }

    #[test]
    fn a_computer_with_only_the_app_says_what_it_does() {
        let app = |status: &str, read: Value, alone: bool| json!({"status":status,"repositories":12,"watched":3,"lastReadAtMs":read,"alone":alone});
        assert_eq!(
            app_summary(&app("connected", json!(5), true)).unwrap(),
            "Watching 3 of 12 repositories on GitHub through CortexKit's app, without a key."
        );
        assert_eq!(
            app_summary(&app("connected", Value::Null, true)).unwrap(),
            "Watching GitHub through CortexKit's app, without a key."
        );
        assert_eq!(
            app_summary(&app("needs_sign_in", json!(5), true)).unwrap(),
            "Not watching GitHub: CortexKit's GitHub app has to be connected again."
        );
        assert_eq!(app_summary(&app("connected", json!(5), false)), None);
        assert_eq!(app_summary(&Value::Null), None);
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
