//! Closed projection of GitHub REST validation errors, never free vendor text.
use serde_json::{json, Value};

enum CustomMessage {
    Exact(&'static str),
    Prefix(&'static str),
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

fn custom_reason(message: &str) -> Option<&'static str> {
    let message = message.trim();
    CUSTOM_REASONS.iter().find_map(|(pattern, reason)| {
        let matches = match pattern {
            CustomMessage::Exact(exact) => message == *exact,
            CustomMessage::Prefix(prefix) => message.starts_with(*prefix),
        };
        matches.then_some(*reason)
    })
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
                    let reason = reason.as_str()?;
                    Some(
                        CUSTOM_REASONS
                            .iter()
                            .find_map(|(_, reviewed)| (*reviewed == reason).then_some(*reviewed))?,
                    )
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
