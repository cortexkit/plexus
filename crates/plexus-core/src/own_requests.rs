//! What Plexus itself asks of a remote MCP server, and whether a tool that the
//! server changed still takes it.
//!
//! Such a server changes its tools whenever it likes, often only a description.
//! On the connections Plexus makes by itself nobody reviews that, so a changed
//! read is used as it is now when every request below still fits its schema.

use serde_json::{json, Map, Value};

use crate::github_watch::WatchKind;
use crate::manifest::{ActionBaseline, PollShape, Risk};
use crate::storage::json_type_matches;

/// Whether `schema` takes every request Plexus sends to this reviewed read.
/// `false` when Plexus sends none, because then nothing says what must fit.
pub(crate) fn still_taken(app_key: &str, action: &ActionBaseline, schema: &Value) -> bool {
    let requests = requests(app_key, action, schema);
    action.risk == Risk::Read
        && !requests.is_empty()
        && requests.iter().all(|request| takes(schema, request))
}

/// Whether Plexus sends requests of its own to this action.
pub(crate) fn sends(app_key: &str, action: &ActionBaseline) -> bool {
    !requests(app_key, action, &Value::Null).is_empty()
}

/// One example of each request, with every text as long as Plexus ever sends it.
fn requests(app_key: &str, action: &ActionBaseline, schema: &Value) -> Vec<Value> {
    match (app_key, action.name.as_str()) {
        (crate::code_search::BACKEND, crate::code_search::ACTION) => {
            crate::code_search::query::example_vendor_args()
        }
        ("zai", "web_search_prime") => vec![crate::web_search::zai_example_args(schema)],
        ("github", "issue_read") => item_reads(WatchKind::Issue, "issue_number", &["get_comments"]),
        ("github", "pull_request_read") => item_reads(
            WatchKind::PullRequest,
            "pullNumber",
            &["get_comments", "get_review_comments"],
        ),
        ("github", _) => action.poll.as_ref().map(polls).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// An owner and a repository name as long as GitHub allows them.
fn repository() -> (String, String) {
    ("o".repeat(39), "r".repeat(100))
}

/// The reads that say who changed an item, and the one that proves it exists
/// before it is watched.
fn item_reads(kind: WatchKind, number_key: &str, comments: &[&str]) -> Vec<Value> {
    let (owner, repo) = repository();
    comments
        .iter()
        .map(|method| crate::poller::comment_read_args((&owner, &repo), (number_key, 1), method))
        .chain([kind.item_read_args(&owner, &repo, 1)])
        .collect()
}

/// The first request of a watch, a later one, and one for a further page.
fn polls(shape: &PollShape) -> Vec<Value> {
    let Some(strategy) = crate::poller::strategy_for(shape.cursor_kind.as_str(), Some(shape))
    else {
        return Vec::new();
    };
    let (owner, repo) = repository();
    let mut first = Map::from_iter([("owner".into(), json!(owner)), ("repo".into(), json!(repo))]);
    first.extend(shape.request_constants.clone().unwrap_or_default());
    let mut later = first.clone();
    let cursor = crate::poller::ordered_timestamp_initial_cursor(1_700_000_000_000);
    if let Ok(Value::Object(resume)) = strategy.build_args(&cursor) {
        later.extend(resume);
    }
    let mut next_page = later.clone();
    if let Some(pagination) = &shape.pagination {
        next_page.insert(pagination.request_cursor_field.clone(), "cursor".into());
    }
    if let Some(pagination) = &shape.sorted_head_pagination {
        next_page.insert(pagination.request_page_field.clone(), json!(2));
    }
    [first, later, next_page].map(Value::Object).into()
}

/// Whether a tool with this input schema takes `request`. A rule that isn't
/// known here counts as a refusal, so the tool is held rather than guessed at.
fn takes(schema: &Value, request: &Value) -> bool {
    let (Some(schema), Some(request)) = (schema.as_object(), request.as_object()) else {
        return false;
    };
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return false;
    };
    schema.iter().all(|(rule, value)| match rule.as_str() {
        "properties" | "additionalProperties" | "$defs" | "definitions" | "$id" => true,
        "type" => value == "object",
        "required" => value.as_array().is_some_and(|names| {
            names
                .iter()
                .all(|name| name.as_str().is_some_and(|name| request.contains_key(name)))
        }),
        rule => explains(rule),
    }) && request.iter().all(|(name, value)| {
        properties
            .get(name)
            .is_some_and(|property| fits(property, value))
    })
}

fn fits(property: &Value, value: &Value) -> bool {
    let Some(rules) = property.as_object() else {
        return false;
    };
    let number = |rule: &Value| value.as_f64().zip(rule.as_f64());
    let length = || match value {
        Value::String(text) => text.chars().count() as u64,
        Value::Array(items) => items.len() as u64,
        _ => 0,
    };
    ["type", "enum", "const", "anyOf", "oneOf"]
        .iter()
        .any(|rule| rules.contains_key(*rule))
        && rules.iter().all(|(rule, limit)| match rule.as_str() {
            "type" => json_type_matches(value, limit),
            "enum" => limit.as_array().is_some_and(|all| all.contains(value)),
            "const" => limit == value,
            "anyOf" => limit
                .as_array()
                .is_some_and(|choices| choices.iter().any(|choice| fits(choice, value))),
            "oneOf" => limit.as_array().is_some_and(|choices| {
                choices.iter().filter(|choice| fits(choice, value)).count() == 1
            }),
            "items" => value
                .as_array()
                .is_none_or(|items| items.iter().all(|item| fits(limit, item))),
            "minimum" => number(limit).is_some_and(|(value, limit)| value >= limit),
            "maximum" => number(limit).is_some_and(|(value, limit)| value <= limit),
            // The examples are as long as a request gets, so only a lower limit
            // that a short one would miss has to be refused.
            "minLength" | "minItems" => limit.as_u64().is_some_and(|limit| limit <= 1),
            "maxLength" | "maxItems" => limit.as_u64().is_some_and(|limit| length() <= limit),
            rule => explains(rule),
        })
}

/// Parts of a schema that only describe or suggest.
fn explains(rule: &str) -> bool {
    matches!(
        rule,
        "title"
            | "description"
            | "default"
            | "example"
            | "examples"
            | "format"
            | "deprecated"
            | "$schema"
            | "$comment"
    ) || rule.starts_with("x-")
}

#[cfg(test)]
#[path = "own_requests_tests.rs"]
pub(crate) mod tests;
