//! Ordered GitHub mutations and proof that required ownership reads finished
//! before a mutation can be authorized.
use crate::github::bot_action::{BotAction, Leg, LegArgs, Sent};
use crate::github::facade::request_map::MappedRequest;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipProof {
    kind: BotAction,
    completed: Vec<&'static str>,
}

impl OwnershipProof {
    // Only the code processing GitHub read responses constructs this proof;
    // ordinary invoke callers cannot claim that ownership reads completed.
    pub(crate) fn new(kind: BotAction, completed: Vec<&'static str>) -> Self {
        Self { kind, completed }
    }

    pub(crate) fn satisfies(&self, action: &str) -> bool {
        let description = self.kind.description();
        description
            .reads
            .iter()
            .all(|read| self.completed.contains(read))
            && description.writes.iter().any(|leg| leg.action == action)
    }
}

/// The vault names workflow writes with a `github.` prefix. The catalog
/// reserves that prefix for reads.
pub(crate) fn vocabulary_kind(action: &str) -> &str {
    BotAction::ALL
        .iter()
        .map(|kind| kind.description())
        .find(|description| description.sent == Sent::Run && description.write == action)
        .map_or(action, |description| description.name)
}

/// Every additional catalog action a granted `write` lets the facade dispatch.
/// Another primary write is never implied: a close carrying a comment also
/// needs `add_issue_comment`, an explicit choice in the agent's inventory.
pub(crate) fn implied_by_write(write: &str) -> BTreeSet<&'static str> {
    BotAction::ALL
        .iter()
        .map(|kind| kind.description())
        .filter(|description| description.write == write)
        .flat_map(|description| {
            description
                .writes
                .iter()
                .map(|leg| leg.action)
                .chain(description.reads.iter().copied())
        })
        .filter(|action| !primary_writes().any(|name| name == *action))
        .collect()
}

pub(crate) fn primary_writes() -> impl Iterator<Item = &'static str> {
    BotAction::ALL.iter().map(|kind| kind.description().write)
}

/// A separate vault permission can add its writes and required reads to an
/// existing grant for the module that carries bot requests. Each write of the
/// action counts, because each one is checked by itself before it's sent.
pub(crate) fn vault_supplies_carrier_grant(action: &str) -> bool {
    use crate::github::bot_action::Owner;
    BotAction::ALL.iter().any(|kind| {
        let description = kind.description();
        description.writes.iter().any(|leg| leg.action == action)
            && (description.sent == Sent::Run
                || matches!(
                    description.owner,
                    Owner::Stranger | Owner::IssueInRepository
                ))
    })
}

pub(super) fn plan(mapped: &MappedRequest) -> Vec<(&'static Leg, Value)> {
    let args = &mapped.args;
    let issue =
        || json!({"owner":args["owner"], "repo":args["repo"], "issue_number":args["issue_number"]});
    let mut result = Vec::new();
    for leg in mapped.description().writes {
        match leg.args {
            LegArgs::Mapped => result.push((leg, args.clone())),
            LegArgs::StateComment => {
                if let Some(comment) = args.get("comment") {
                    let mut comment_args = issue();
                    comment_args["body"] = comment.clone();
                    result.push((leg, comment_args));
                }
            }
            LegArgs::IssueState => {
                let mut state_args = args.clone();
                state_args
                    .as_object_mut()
                    .expect("mapped args are an object")
                    .remove("comment");
                result.push((leg, state_args));
            }
            LegArgs::IssueEdit => {
                let mut edit = issue();
                for field in ["title", "body", "labels", "assignees"] {
                    if let Some(value) = args.get(field) {
                        edit[field] = value.clone();
                    }
                }
                if edit.as_object().is_some_and(|fields| fields.len() > 3) {
                    result.push((leg, edit));
                }
            }
            LegArgs::RemoveLabels => {
                if let Some(labels) = args.get("remove_labels").and_then(Value::as_array) {
                    for label in labels {
                        let mut write = issue();
                        write["label"] = label.clone();
                        result.push((leg, write));
                    }
                }
            }
            LegArgs::AddLabels
            | LegArgs::RemoveLabelsTogether
            | LegArgs::AddAssignees
            | LegArgs::RemoveAssignees => {
                let (from, to) = match leg.args {
                    LegArgs::AddLabels => ("add_labels", "labels"),
                    LegArgs::RemoveLabelsTogether => ("remove_labels", "labels"),
                    LegArgs::AddAssignees => ("add_assignees", "assignees"),
                    LegArgs::RemoveAssignees => ("remove_assignees", "assignees"),
                    LegArgs::Mapped
                    | LegArgs::StateComment
                    | LegArgs::IssueState
                    | LegArgs::IssueEdit
                    | LegArgs::RemoveLabels => unreachable!("handled above"),
                };
                if let Some(value) = args.get(from) {
                    let mut write = issue();
                    write[to] = value.clone();
                    result.push((leg, write));
                }
            }
        }
    }
    result
}

pub(super) fn receipt_effects(legs: &[(&Leg, Value)]) -> Vec<crate::github::receipt::Effect> {
    legs.iter()
        .map(|(leg, _)| crate::github::receipt::Effect {
            effect: leg.action.into(),
            dispatch_attempted_at: None,
            request_id: None,
            outcome: None,
            comment_deletion: None,
        })
        .collect()
}
