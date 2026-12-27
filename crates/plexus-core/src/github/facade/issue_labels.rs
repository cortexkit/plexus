//! Label mutations only accept IDs proved by reads of the bound repository.
use super::taxonomy::Failure;
use crate::github::bot_action::{BotAction, Leg, LegArgs};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const PER_PAGE: usize = 100;
pub(super) const LAST_PAGE: usize = 10;
pub(super) const MAX_NAMES: usize = 10;
pub(super) const NOT_FOUND: &str = "label_not_found";
pub(super) const NOT_READABLE: &str = "labels_not_readable";
pub(super) const TOO_MANY: &str = "request_field_forbidden{field: body}";
const INVALID_RESPONSE: &str = "pre_dispatch_read_incomplete{reason: invalid_response}";

pub(super) fn is_pull_request(issue: &Value) -> bool {
    issue.get("pull_request").is_some()
}

pub(super) fn node_id<'a>(issue: &'a Value, args: &Value) -> Option<&'a str> {
    let number = args["issue_number"].as_u64().filter(|number| *number > 0)?;
    if is_pull_request(issue) || issue["number"].as_u64() != Some(number) {
        return None;
    }
    let repository_url = format!(
        "https://api.github.com/repos/{}/{}",
        args["owner"].as_str()?,
        args["repo"].as_str()?
    );
    if !issue["repository_url"]
        .as_str()?
        .eq_ignore_ascii_case(&repository_url)
    {
        return None;
    }
    issue["node_id"].as_str().filter(|id| !id.is_empty())
}

pub(super) fn failure_message(code: &str) -> Failure {
    let message = "I couldn't check all the label names in this repository. Check the names with `gh label list`, or ask the person to set the labels on GitHub.";
    json!({"code":code,"detail":{"message":message}})
        .to_string()
        .into()
}

fn not_found(name: &str) -> Failure {
    let name =
        crate::text::bounded_label(name, crate::text::REFUSAL_ECHO_BYTES).unwrap_or_default();
    let name = crate::text::refusal_echo(&name);
    json!({"code":NOT_FOUND,"detail":{"label":name,"message":format!(
        "This repository has no label “{name}”. Look at the names with `gh label list`, or ask the person to create it."
    )}}).to_string().into()
}

pub(super) fn count_names(args: &Value) -> usize {
    ["add_labels", "remove_labels"]
        .iter()
        .filter_map(|field| args[*field].as_array())
        .map(Vec::len)
        .sum()
}

pub(super) fn too_many_names() -> Failure {
    json!({"code":TOO_MANY,"detail":{"message":format!(
        "This bot can change at most {MAX_NAMES} label names in one request. Split the changes into separate commands."
    )}}).to_string().into()
}

pub(super) fn terminal_lookup_failure(failure: &Failure) -> bool {
    serde_json::from_str::<Value>(&failure.code)
        .is_ok_and(|value| matches!(value["code"].as_str(), Some(NOT_FOUND | NOT_READABLE)))
}

pub(super) fn resolve(
    args: &Value,
    issue: &Value,
    legs: &mut [(&Leg, Value)],
    settled: &[crate::github::receipt::Effect],
    mut read_page: impl FnMut(Value) -> Result<Value, Failure>,
) -> Result<(), Failure> {
    let node_id = node_id(issue, args).ok_or(INVALID_RESPONSE)?;
    let requested: BTreeMap<_, _> = legs
        .iter()
        .flat_map(|(_, args)| {
            args["labels"]
                .as_array()
                .expect("mapped labels")
                .iter()
                .map(|name| {
                    let name = name.as_str().expect("validated label name");
                    (name.to_lowercase(), name)
                })
        })
        .collect();
    let mut matched = BTreeMap::new();
    for page in 1..=LAST_PAGE {
        let response = read_page(
            json!({"owner":args["owner"], "repo":args["repo"], "per_page":PER_PAGE, "page":page}),
        )?;
        let labels = response
            .as_array()
            .filter(|labels| labels.len() <= PER_PAGE)
            .ok_or(INVALID_RESPONSE)?;
        for label in labels {
            let name = label["name"]
                .as_str()
                .ok_or(INVALID_RESPONSE)?
                .to_lowercase();
            if requested.contains_key(&name) {
                let id = label["node_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or(INVALID_RESPONSE)?;
                if matched
                    .insert(name, id.to_owned())
                    .is_some_and(|previous| previous != id)
                {
                    return Err(INVALID_RESPONSE.into());
                }
            }
        }
        if matched.len() == requested.len() {
            break;
        }
        if labels.len() < PER_PAGE {
            let (_, name) = requested
                .iter()
                .find(|(name, _)| !matched.contains_key(*name))
                .expect("unmatched label");
            return Err(not_found(name));
        }
        if page == LAST_PAGE {
            return Err(failure_message(NOT_READABLE));
        }
    }

    // Removing a label already absent is a no-op, unless the preceding leg
    // adds it. Retain the effect's index even if no mutation needs sending.
    let mut present = BTreeSet::new();
    if args.get("remove_labels").is_some() {
        for label in issue["labels"].as_array().ok_or(INVALID_RESPONSE)? {
            present.insert(
                label["name"]
                    .as_str()
                    .ok_or(INVALID_RESPONSE)?
                    .to_lowercase(),
            );
        }
    }
    for (index, (leg, write)) in legs.iter_mut().enumerate() {
        let already_sent = settled
            .get(index)
            .is_some_and(|effect| effect.outcome.is_some());
        let mut ids = Vec::new();
        for name in write["labels"].as_array().expect("mapped labels") {
            let name = name.as_str().expect("validated label name").to_lowercase();
            if matches!(leg.args, LegArgs::AddLabels) || present.contains(&name) {
                let id = &matched[&name];
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            if matches!(leg.args, LegArgs::AddLabels) && !already_sent {
                present.insert(name);
            }
        }
        *write = json!({"owner":args["owner"], "repo":args["repo"], "variables":{"labelableId":node_id,"labelIds":ids}});
    }
    Ok(())
}

pub(super) fn write_response(action: &str, value: &Value, args: &Value) -> Result<Value, String> {
    let [add, remove] = BotAction::IssueLabel.description().writes else {
        unreachable!("two label mutations")
    };
    let mutation = if action == add.action {
        "addLabelsToLabelable"
    } else if action == remove.action {
        "removeLabelsFromLabelable"
    } else {
        return Err("outcome_unknown".into());
    };
    // A vendor error can contain a label name. Never pass it to the GraphQL
    // logger or copy it into the reply.
    if value
        .get("errors")
        .is_some_and(|errors| errors.as_array().is_none_or(|errors| !errors.is_empty()))
    {
        return Err(if value["data"].is_null() {
            "vendor_rejected{status: 422}"
        } else {
            "outcome_unknown"
        }
        .into());
    }
    let id = &value["data"][mutation]["labelable"]["id"];
    if !id.is_string() || *id != args["variables"]["labelableId"] {
        return Err("outcome_unknown".into());
    }
    Ok(json!({"id":id}))
}
