//! Closed projection of GitHub REST validation errors, never free vendor text.
use serde_json::{json, Value};

enum CustomMessage {
    Exact(&'static str),
    Prefix(&'static str),
}

impl CustomMessage {
    fn matches(&self, message: &str) -> bool {
        match self {
            Self::Exact(exact) => message == *exact,
            Self::Prefix(prefix) => message.starts_with(*prefix),
        }
    }
}

// Match only reviewed GitHub response wording. Prefixes end before branch names,
// so the reply can report a fixed reason without exposing either name.
const CUSTOM_REASONS: &[(CustomMessage, &str)] = &[
    // Recorded GitHub response: https://stackoverflow.com/questions/63423099
    (
        CustomMessage::Exact("not all refs are readable"),
        "refs_not_readable",
    ),
    // Recorded GitHub response: https://github.com/VirtusLab/git-machete/issues/345
    (
        CustomMessage::Prefix("A pull request already exists for "),
        "pull_request_already_exists",
    ),
    // Recorded GitHub response: https://github.com/go-gitea/gitea/issues/32743
    (
        CustomMessage::Prefix("No commits between "),
        "no_commits_between_branches",
    ),
];

// GitHub refuses a workflow run request with one `message` and no `errors`
// list. The status, resource and wording below are its real answers, recorded at:
// https://github.com/cli/cli/issues/15053 (cancel)
// https://github.com/actions/runner/issues/3872 (already running)
// https://lesstep.com/github-actions/errors/rerun-over-a-month (too old)
// https://github.com/peter-evans/slash-command-dispatch/blob/main/docs/workflow-dispatch.md
const RUN_REASONS: &[(u16, &str, CustomMessage, &str)] = &[
    (
        409,
        "WorkflowRun",
        CustomMessage::Exact("Cannot cancel a workflow run that is completed"),
        "run_already_completed",
    ),
    (
        409,
        "WorkflowRun",
        CustomMessage::Exact("Cannot cancel a workflow run that has not been queued yet"),
        "run_not_queued_yet",
    ),
    (
        403,
        "WorkflowRun",
        CustomMessage::Exact("This workflow is already running"),
        "run_already_running",
    ),
    (
        403,
        "WorkflowRun",
        CustomMessage::Exact(
            "Unable to retry this workflow run because it was created over a month ago",
        ),
        "run_too_old_to_rerun",
    ),
    (
        422,
        "Workflow",
        CustomMessage::Exact("Workflow does not have 'workflow_dispatch' trigger"),
        "workflow_dispatch_trigger_missing",
    ),
    (
        422,
        "Workflow",
        CustomMessage::Prefix("Unexpected inputs provided"),
        "unexpected_inputs",
    ),
    (
        422,
        "Workflow",
        CustomMessage::Prefix("Required input "),
        "required_input_missing",
    ),
    (
        422,
        "Workflow",
        CustomMessage::Prefix("No ref found for"),
        "ref_not_found",
    ),
];

/// The reviewed reason of a refused workflow run request, in the shape of
/// [`errors`]. Empty for any other path and for wording nobody has reviewed.
pub(crate) fn run_errors(path: &str, status: u16, body: &str) -> Vec<Value> {
    let mut segments = path.split('/').skip(4);
    let run_request = segments.next() == Some("actions")
        && matches!(segments.next(), Some("runs" | "jobs" | "workflows"))
        && segments.next().is_some()
        && matches!(
            segments.next(),
            Some("cancel" | "force-cancel" | "rerun" | "rerun-failed-jobs" | "dispatches")
        )
        && segments.next().is_none();
    if !run_request {
        return Vec::new();
    }
    let body = serde_json::from_str::<Value>(body).unwrap_or_default();
    let message = body["message"].as_str().unwrap_or_default();
    // GitHub ends some of these with a full stop and some not.
    let message = message.trim().trim_end_matches('.');
    RUN_REASONS
        .iter()
        .find(|(expected, _, pattern, _)| *expected == status && pattern.matches(message))
        .map(|(_, resource, _, reason)| {
            json!({"resource": resource, "code": "custom", "reason": reason})
        })
        .into_iter()
        .collect()
}

fn reviewed_reason(reason: &str) -> Option<&'static str> {
    CUSTOM_REASONS
        .iter()
        .map(|(_, reviewed)| *reviewed)
        .chain(RUN_REASONS.iter().map(|(.., reviewed)| *reviewed))
        .find(|reviewed| *reviewed == reason)
}

fn custom_reason(message: &str) -> Option<&'static str> {
    let message = message.trim();
    CUSTOM_REASONS
        .iter()
        .find_map(|(pattern, reason)| pattern.matches(message).then_some(*reason))
}

#[derive(Clone, Copy)]
enum ErrorSource {
    Github,
    Diagnostic,
}

// GitHub documents these codes at:
// https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api#validation-failed
// https://docs.github.com/en/rest/overview/resources-in-the-rest-api#client-errors
pub(crate) fn errors(body: &str) -> Vec<Value> {
    project_errors(body, ErrorSource::Github)
}

/// Recheck the transport's already sanitized diagnostic. Raw vendor responses
/// must use `errors`, which never accepts a vendor-supplied `reason` key.
pub(super) fn diagnostic_errors(body: &str) -> Vec<Value> {
    project_errors(body, ErrorSource::Diagnostic)
}

fn project_errors(body: &str, source: ErrorSource) -> Vec<Value> {
    let Ok(body) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(entries) = body.get("errors").and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| {
            let object = entry.as_object()?;
            if object.keys().any(|key| {
                let source_key = match source {
                    ErrorSource::Github => matches!(key.as_str(), "message" | "documentation_url"),
                    ErrorSource::Diagnostic => key == "reason",
                };
                !source_key && !matches!(key.as_str(), "resource" | "field" | "code")
            }) {
                return None;
            }
            let resource = object.get("resource")?.as_str()?;
            let field = match object.get("field") {
                Some(field) => Some(field.as_str()?),
                None => None,
            };
            let code = object.get("code")?.as_str()?;
            let identifier = |s: &str| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            };
            if !identifier(resource)
                || field.is_some_and(|field| !identifier(field))
                || !matches!(
                    code,
                    "missing"
                        | "missing_field"
                        | "invalid"
                        | "already_exists"
                        | "unprocessable"
                        | "custom"
                )
            {
                return None;
            }
            let reason = match (source, code, object.get("reason")) {
                (ErrorSource::Github, "custom", _) => object
                    .get("message")
                    .and_then(Value::as_str)
                    .and_then(custom_reason),
                (ErrorSource::Diagnostic, "custom", Some(reason)) => {
                    Some(reviewed_reason(reason.as_str()?)?)
                }
                (ErrorSource::Diagnostic, _, Some(_)) => return None,
                _ => None,
            };
            if field.is_none() && reason.is_none() {
                return None;
            }
            let mut projected = json!({"resource": resource, "code": code});
            if let Some(field) = field {
                projected["field"] = json!(field);
            }
            if let Some(reason) = reason {
                projected["reason"] = json!(reason);
            }
            Some(projected)
        })
        .take(10)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_only_fixed_reasons_for_reviewed_custom_messages() {
        let messages = [
            " \tnot all refs are readable\n",
            "A pull request already exists for example:private/topic.",
            "No commits between private/base and private/head",
        ];
        let body = json!({"errors": [
            {"resource": "PullRequest", "code": "custom", "message": messages[0]},
            {"resource": "PullRequest", "field": "head", "code": "custom", "message": messages[1]},
            {"resource": "PullRequest", "code": "custom", "message": messages[2]},
        ]});

        let projected = errors(&body.to_string());
        assert_eq!(
            projected,
            vec![
                json!({"resource": "PullRequest", "code": "custom", "reason": "refs_not_readable"}),
                json!({"resource": "PullRequest", "field": "head", "code": "custom", "reason": "pull_request_already_exists"}),
                json!({"resource": "PullRequest", "code": "custom", "reason": "no_commits_between_branches"}),
            ]
        );
        assert_eq!(
            diagnostic_errors(&json!({"errors": projected}).to_string()),
            projected
        );
        let output = json!(projected).to_string();
        for message in messages {
            assert!(!output.contains(message.trim()));
        }
        assert!(!output.contains("private/"));
    }

    #[test]
    fn unknown_custom_messages_still_require_a_field_and_discard_free_text() {
        let unknown = "free text containing a private ref";
        let body = json!({"errors": [
            {"resource": "PullRequest", "code": "custom", "message": unknown},
            {"resource": "PullRequest", "field": "head", "code": "custom", "message": unknown},
            {"resource": "PullRequest", "code": "custom", "message": "Not all refs are readable"},
            {"resource": "PullRequest", "code": "custom", "message": "not all refs are readable (extra text)"},
            {"resource": "PullRequest", "code": "custom", "message": "Hint: No commits between private/base and private/head"},
            {"resource": "PullRequest", "field": null, "code": "custom", "message": "not all refs are readable"},
            {"resource": "PullRequest", "field": "bad field", "code": "custom", "message": "not all refs are readable"},
            {"resource": "bad resource", "code": "custom", "message": "not all refs are readable"},
            {"resource": "PullRequest", "code": "invalid", "message": "not all refs are readable"},
        ]});

        let projected = errors(&body.to_string());
        assert_eq!(
            projected,
            vec![json!({"resource": "PullRequest", "field": "head", "code": "custom"})]
        );
        assert!(!json!(projected).to_string().contains(unknown));
    }

    #[test]
    fn raw_github_errors_reject_vendor_supplied_reason_codes() {
        let body = json!({"errors": [
            {"resource": "PullRequest", "code": "custom", "reason": "refs_not_readable"},
            {"resource": "PullRequest", "field": "head", "code": "custom", "reason": "refs_not_readable"},
        ]});

        assert!(errors(&body.to_string()).is_empty());
    }

    #[test]
    fn run_refusals_give_a_fixed_reason_and_never_the_message() {
        let run = |verb: &str| format!("/repos/org/repo/actions/runs/123/{verb}");
        let dispatch = "/repos/org/repo/actions/workflows/ci.yml/dispatches".to_owned();
        for (path, status, message, reason) in [
            (
                run("cancel"),
                409,
                "Cannot cancel a workflow run that is completed.",
                "run_already_completed",
            ),
            (
                run("force-cancel"),
                409,
                "Cannot cancel a workflow run that is completed.",
                "run_already_completed",
            ),
            (
                run("cancel"),
                409,
                "Cannot cancel a workflow run that has not been queued yet.",
                "run_not_queued_yet",
            ),
            (
                run("rerun"),
                403,
                "This workflow is already running",
                "run_already_running",
            ),
            (
                "/repos/org/repo/actions/jobs/456/rerun".to_owned(),
                403,
                "Unable to retry this workflow run because it was created over a month ago",
                "run_too_old_to_rerun",
            ),
            (
                dispatch.clone(),
                422,
                "Workflow does not have 'workflow_dispatch' trigger",
                "workflow_dispatch_trigger_missing",
            ),
            (
                dispatch.clone(),
                422,
                "Unexpected inputs provided: [\"private\"]",
                "unexpected_inputs",
            ),
            (
                dispatch.clone(),
                422,
                "Required input 'private' not provided",
                "required_input_missing",
            ),
            (
                dispatch.clone(),
                422,
                "No ref found for: private",
                "ref_not_found",
            ),
        ] {
            let body = json!({"message": message, "status": status.to_string()}).to_string();
            let projected = run_errors(&path, status, &body);
            assert_eq!(projected.len(), 1, "{message}");
            assert_eq!(projected[0]["reason"], reason);
            assert!(!json!(projected).to_string().contains("private"));
            // The transport hands the projection on as a diagnostic.
            assert_eq!(
                diagnostic_errors(&json!({"errors": projected}).to_string()),
                projected
            );
            // The same words with another status or on another path say nothing.
            assert!(run_errors(&path, 400, &body).is_empty());
            assert!(run_errors("/repos/org/repo/pulls", status, &body).is_empty());
        }
        let unknown = json!({"message": "Resource not accessible by integration"}).to_string();
        assert!(run_errors(&run("rerun"), 403, &unknown).is_empty());
        assert!(run_errors(&dispatch, 422, "not JSON").is_empty());
    }

    #[test]
    fn diagnostics_only_accept_reviewed_custom_reasons() {
        let body = json!({"errors": [
            {"resource": "PullRequest", "field": "head", "code": "custom", "reason": "free text"},
            {"resource": "PullRequest", "field": "head", "code": "invalid", "reason": "refs_not_readable"},
            {"resource": "PullRequest", "code": "custom", "message": "not all refs are readable"},
            {"resource": "PullRequest", "field": "bad field", "code": "custom", "reason": "refs_not_readable"},
        ]});

        assert!(diagnostic_errors(&body.to_string()).is_empty());
    }
}
