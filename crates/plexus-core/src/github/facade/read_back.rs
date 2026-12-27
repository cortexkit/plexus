//! State setters whose effect can be checked with one GET of the same target.
use crate::github::bot_action::{LookUp, Number, ISSUE_COMMENT_READ, REVIEW_COMMENT_READ};
use serde_json::{json, Value};

pub(super) const STATE_NOT_OBSERVED: &str = "write_state_not_observed";

pub(super) enum Observation {
    Confirmed(Value),
    NotObserved,
}

pub(super) struct Target {
    pub action: &'static str,
    pub args: Value,
    number: u64,
    change: LookUp,
}

impl Target {
    // Close/reopen use the issue endpoint even for a PR. Read that endpoint
    // back, since it is also where GitHub reports an issue's close reason.
    pub fn for_write(change: LookUp, request_args: &Value) -> Option<Self> {
        use LookUp::*;
        let target = match change {
            IssueState | LabelsAdded | LabelRemoved | AssigneesAdded | AssigneesRemoved => {
                Number::Issue
            }
            Edit(number) | CommentDeleted(number) => number,
            Draft(_) => Number::PullRequest,
        };
        let (action, number_key) = match (change, target) {
            (CommentDeleted(_), Number::Issue) => (ISSUE_COMMENT_READ, "comment_id"),
            (CommentDeleted(_), Number::PullRequest) => (REVIEW_COMMENT_READ, "comment_id"),
            (_, Number::PullRequest) => ("github.pull_request.get", "pull_number"),
            (_, Number::Issue) => ("github.issue.get", "issue_number"),
        };
        let number = request_args[number_key].as_u64().filter(|n| *n > 0)?;
        Some(Self {
            action,
            args: json!({"owner":request_args["owner"], "repo":request_args["repo"], number_key:number}),
            number,
            change,
        })
    }

    pub fn is_comment_deletion(&self) -> bool {
        matches!(self.change, LookUp::CommentDeleted(_))
    }

    // None means the response did not establish the requested target or state.
    pub fn observe(&self, write: &Value, current: Value) -> Option<Observation> {
        use LookUp::*;
        if self.is_comment_deletion() {
            return (current["id"].as_u64() == Some(self.number))
                .then_some(Observation::NotObserved);
        }
        if current["number"].as_u64()? != self.number {
            return None;
        }
        let matches = match self.change {
            LabelsAdded | LabelRemoved if write.get("variables").is_some() => {
                if super::issue_labels::node_id(&current, &self.args)?
                    != write.pointer("/variables/labelableId")?.as_str()?
                {
                    return None;
                }
                let actual = names(&current["labels"], "node_id")?;
                let present = self.change == LabelsAdded;
                strings(write.pointer("/variables/labelIds")?)?
                    .iter()
                    .all(|id| actual.contains(id) == present)
            }
            IssueState => state_matches(write, &current)?,
            Edit(_) => edit_matches(write, &current)?,
            LabelsAdded => {
                let actual = names(&current["labels"], "name")?;
                strings(&write["labels"])?
                    .iter()
                    .all(|label| contains(&actual, label))
            }
            LabelRemoved => !contains(
                &names(&current["labels"], "name")?,
                write["label"].as_str()?,
            ),
            AssigneesAdded | AssigneesRemoved => {
                let actual = names(&current["assignees"], "login")?;
                let present = matches!(self.change, AssigneesAdded);
                strings(&write["assignees"])?
                    .iter()
                    .all(|login| contains(&actual, login) == present)
            }
            Draft(expected) => {
                if current["node_id"].as_str()?
                    != write.pointer("/variables/pullRequestId")?.as_str()?
                {
                    return None;
                }
                current["draft"].as_bool()? == expected
            }
            CommentDeleted(_) => unreachable!("handled above"),
        };
        if !matches {
            return Some(Observation::NotObserved);
        }

        // Store the same response shape the successful write projection expects.
        let response = match self.change {
            Draft(_) => {
                json!({"url":current["html_url"].as_str()?, "number":self.number, "isDraft":current["draft"]})
            }
            LabelsAdded | LabelRemoved => current["labels"].clone(),
            IssueState | Edit(_) | AssigneesAdded | AssigneesRemoved => current,
            CommentDeleted(_) => unreachable!("handled above"),
        };
        Some(Observation::Confirmed(response))
    }
}

fn state_matches(write: &Value, current: &Value) -> Option<bool> {
    let actual = current["state"].as_str()?;
    if !matches!(actual, "open" | "closed") {
        return None;
    }
    if actual != write["state"].as_str()? {
        return Some(false);
    }
    if let Some(reason) = write.get("state_reason") {
        let expected = reason.as_str()?;
        let actual_reason = current.get("state_reason")?;
        return (actual_reason.is_string() || actual_reason.is_null())
            .then(|| actual_reason.as_str() == Some(expected));
    }
    Some(true)
}

fn edit_matches(write: &Value, current: &Value) -> Option<bool> {
    let mut matched = true;
    let mut checked = false;
    for (field, expected) in write.as_object()? {
        let same = match field.as_str() {
            "title" => current["title"].as_str()? == expected.as_str()?,
            "body" => body_text(current.get("body")?)? == body_text(expected)?,
            "labels" => same_set(&names(&current["labels"], "name")?, &strings(expected)?),
            "assignees" => same_set(&names(&current["assignees"], "login")?, &strings(expected)?),
            "owner" | "repo" | "issue_number" | "pull_number" => continue,
            // A new writable field needs an explicit comparison before the
            // whole edit can be treated as idempotent and safe to retry.
            _ => return None,
        };
        checked = true;
        matched &= same;
    }
    checked.then_some(matched)
}

fn body_text(body: &Value) -> Option<&str> {
    if body.is_null() {
        Some("")
    } else {
        body.as_str()
    }
}

fn strings(list: &Value) -> Option<Vec<&str>> {
    list.as_array()?.iter().map(Value::as_str).collect()
}

fn names<'a>(list: &'a Value, key: &str) -> Option<Vec<&'a str>> {
    list.as_array()?
        .iter()
        .map(|item| item[key].as_str())
        .collect()
}

fn contains(values: &[&str], expected: &str) -> bool {
    values
        .iter()
        .any(|actual| actual.eq_ignore_ascii_case(expected))
}

fn same_set(left: &[&str], right: &[&str]) -> bool {
    left.iter().all(|name| contains(right, name)) && right.iter().all(|name| contains(left, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(action: &str, write: Value, current: Value) -> Option<bool> {
        let lookup = crate::github::bot_action::BotAction::ALL
            .iter()
            .flat_map(|kind| kind.description().writes)
            .find(|leg| leg.action == action)?
            .looked_up?;
        Target::for_write(lookup, &json!({"issue_number":42,"pull_number":42}))?
            .observe(&write, current)
            .map(|outcome| matches!(outcome, Observation::Confirmed(_)))
    }

    #[test]
    fn close_checks_explicit_reason_and_reopen_checks_state() {
        let close = json!({"state":"closed","state_reason":"not_planned"});
        assert_eq!(
            observed(
                "close_issue",
                close.clone(),
                json!({"number":42,"state":"closed","state_reason":"completed"})
            ),
            Some(false)
        );
        assert_eq!(
            observed(
                "close_issue",
                close,
                json!({"number":42,"state":"closed","state_reason":"not_planned"})
            ),
            Some(true)
        );
        assert_eq!(
            observed(
                "reopen_issue",
                json!({"state":"open"}),
                json!({"number":42,"state":"open"})
            ),
            Some(true)
        );
    }

    #[test]
    fn edit_compares_every_supplied_field_and_replaces_exact_sets() {
        let write =
            json!({"title":"title","body":"","labels":["triaged","bug"],"assignees":["Octocat"]});
        let current = json!({"number":42,"title":"title","body":null,"labels":[{"name":"bug"},{"name":"triaged"}],"assignees":[{"login":"octocat"}]});
        assert_eq!(
            observed("edit_issue", write.clone(), current.clone()),
            Some(true)
        );
        let mut extra_label = current.clone();
        extra_label["labels"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"extra"}));
        assert_eq!(
            observed("edit_issue", write.clone(), extra_label),
            Some(false)
        );
        let mut missing_body = current;
        missing_body.as_object_mut().unwrap().remove("body");
        missing_body["title"] = json!("different");
        assert_eq!(observed("edit_issue", write, missing_body), None);
        assert_eq!(
            observed(
                "edit_pull_request",
                json!({"body":"new text"}),
                json!({"number":42,"body":"old text"})
            ),
            Some(false)
        );
    }

    #[test]
    fn add_and_remove_legs_compare_membership_not_the_entire_set() {
        let current = json!({"number":42,"labels":[{"name":"bug"},{"name":"extra"}],"assignees":[{"login":"octocat"},{"login":"hubot"}]});
        for (action, write, expected) in [
            ("add_issue_labels", json!({"labels":["bug"]}), true),
            (
                "add_issue_labels",
                json!({"labels":["bug","missing"]}),
                false,
            ),
            ("remove_issue_label", json!({"label":"missing"}), true),
            ("remove_issue_label", json!({"label":"bug"}), false),
            (
                "add_issue_assignees",
                json!({"assignees":["Octocat"]}),
                true,
            ),
            (
                "remove_issue_assignees",
                json!({"assignees":["hubot","missing"]}),
                false,
            ),
            (
                "remove_issue_assignees",
                json!({"assignees":["missing"]}),
                true,
            ),
        ] {
            assert_eq!(
                observed(action, write, current.clone()),
                Some(expected),
                "{action}"
            );
        }
        assert_eq!(
            observed(
                "remove_issue_label",
                json!({"label":"missing"}),
                json!({"number":42,"labels":[{}]})
            ),
            None
        );
    }
}
