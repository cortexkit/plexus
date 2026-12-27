//! Closed translation from the shim's speech vocabulary to governed catalog actions.
use crate::github::bot_action::{BotAction, Description, Nested, Number, RequestShape, RunShape};
use crate::github::resolver::{self, ResolvedRepositories};
use serde_json::{Map, Value};

/// The reactions a bot request may place: GitHub's full set, and the same
/// list as add_reaction's `content` enum in catalog/github_rest.jsonc. A test
/// in tests/github_catalog.rs compares the two, so neither can change alone.
pub const REACTIONS: &[&str] = &[
    "+1", "-1", "laugh", "confused", "heart", "hooray", "rocket", "eyes",
];

#[derive(Debug, Clone)]
pub struct MappedRequest {
    pub kind: BotAction,
    pub canonical: Value,
    pub fingerprint: String,
    pub approval_id: Option<String>,
    pub args: Value,
}

impl MappedRequest {
    pub(super) fn labels_only(&self) -> bool {
        let fields = self
            .args
            .as_object()
            .expect("mapped arguments are an object");
        fields.keys().all(|field| {
            matches!(
                field.as_str(),
                "owner" | "repo" | "issue_number" | "add_labels" | "remove_labels"
            )
        }) && ["add_labels", "remove_labels"]
            .iter()
            .any(|field| fields.contains_key(*field))
    }

    pub fn description(&self) -> &'static Description {
        self.kind.description()
    }
}

/// A pull request request arrives in the shim's nested shape,
/// `{"action":"pr create","target":{},"body":{title, body, base, head, draft}}`,
/// and in no other: a top-level field or a string `body` would make `body`
/// mean the pull request text in one shape and the field object in the other.
///
/// The head must name a branch of the bound repository itself. GitHub reads
/// `owner:branch` as a branch in another repository of the fork network, so
/// any `:` refuses here, before a receipt is claimed or GitHub is contacted,
/// whatever the caller's own checks did.
fn check_pr_create(object: &Map<String, Value>) -> Result<(), String> {
    for field in ["title", "head", "base", "draft"] {
        if object.contains_key(field) {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    let Some(fields) = object.get("body").and_then(Value::as_object) else {
        return Err("request_field_forbidden{field: body}".into());
    };
    let branch = |field: &str| {
        fields
            .get(field)
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| format!("request_field_forbidden{{field: {field}}}"))
    };
    let head = branch("head")?;
    if head.contains(':') {
        return Err("pr_head_cross_repository".into());
    }
    let base = branch("base")?;
    // GitHub would refuse a pull request of a branch into itself anyway; it
    // is refused here so the request never reaches GitHub.
    if head == base {
        return Err("request_field_forbidden{field: head}".into());
    }
    Ok(())
}

fn positive_id(value: Option<&Value>, field: &str) -> Result<u64, String> {
    value
        .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
        .filter(|number| *number > 0)
        .ok_or_else(|| format!("request_field_forbidden{{field: {field}}}"))
}

/// The gh shim stamps these envelope fields on every `gh.route` request,
/// whatever its kind. They describe the wire and the caller (wire schema
/// version, signed manifest version, trust rung time, process metadata) and
/// never become GitHub arguments, so the closed-shape kinds accept them
/// alongside their own fields.
const SHIM_ENVELOPE_FIELDS: [&str; 5] = [
    "operation",
    "gh_route_schema",
    "manifest_version",
    "rung_as_of_unix_secs",
    "metadata",
];

fn check_envelope(object: &Map<String, Value>, allow_author_scope: bool) -> Result<(), String> {
    for field in object.keys() {
        if !matches!(field.as_str(), "action" | "repository" | "target" | "body")
            && !SHIM_ENVELOPE_FIELDS.contains(&field.as_str())
            && !(allow_author_scope && field == "author_scope")
        {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    Ok(())
}

/// GitHub's limits for the inputs of a workflow start. Refusing a larger
/// request here gives the caller the field name instead of a vendor error.
const MAX_WORKFLOW_INPUTS: usize = 25;
const MAX_WORKFLOW_INPUT_BYTES: usize = 65_535;
/// The longest workflow file name and ref a request may carry, in bytes.
const MAX_WORKFLOW_NAME_BYTES: usize = 255;

/// Which cancel this is. The forced one is an action of its own, so a bot can
/// be allowed the ordinary cancel alone.
fn cancel_kind(object: &Map<String, Value>) -> BotAction {
    let force = object.get("body").and_then(|body| body.get("force"));
    if force == Some(&Value::Bool(true)) {
        BotAction::RunForceCancel
    } else {
        BotAction::RunCancel
    }
}

/// Which run request this is. `gh run rerun` is three GitHub calls behind one
/// command, told apart by `target.job_id` and `body.failed`.
fn rerun_kind(object: &Map<String, Value>) -> BotAction {
    let member = |part: &str, field: &str| object.get(part).and_then(|part| part.get(field));
    if member("target", "job_id").is_some() {
        BotAction::JobRerun
    } else if member("body", "failed") == Some(&Value::Bool(true)) {
        BotAction::RunRerunFailed
    } else {
        BotAction::RunRerun
    }
}

/// Check a request that cancels, repeats or starts a workflow run, and return
/// the arguments of its one GitHub call. Every field the request may carry is
/// named here, so a misspelled flag is refused instead of silently ignored.
fn workflow_run_args(
    object: &Map<String, Value>,
    shape: RunShape,
) -> Result<Map<String, Value>, String> {
    let forbidden = |field: &str| format!("request_field_forbidden{{field: {field}}}");
    check_envelope(object, false)?;
    let target = object
        .get("target")
        .and_then(Value::as_object)
        .ok_or_else(|| forbidden("target"))?;
    let empty = Map::new();
    let fields = match object.get("body") {
        Some(body) => body.as_object().ok_or_else(|| forbidden("body"))?,
        None => &empty,
    };
    let (id, allowed): (&str, &[&str]) = match shape {
        RunShape::Cancel => ("run_id", &["force"]),
        RunShape::Rerun => ("run_id", &["failed", "debug"]),
        // One job is repeated whether or not it failed, so `failed` has no
        // meaning beside `job_id`.
        RunShape::JobRerun => ("job_id", &["debug"]),
        RunShape::Dispatch => ("workflow", &["ref", "inputs"]),
    };
    // With both ids this names the one that doesn't belong.
    if let Some(field) = target.keys().find(|field| *field != id) {
        return Err(forbidden(field));
    }
    if let Some(field) = fields.keys().find(|name| !allowed.contains(&name.as_str())) {
        return Err(forbidden(field));
    }
    let mut args = Map::new();
    if shape == RunShape::Dispatch {
        let workflow = target
            .get("workflow")
            .filter(|workflow| valid_workflow(workflow))
            .ok_or_else(|| forbidden("workflow"))?;
        let git_ref = fields
            .get("ref")
            .filter(|value| value.as_str().is_some_and(valid_dispatch_ref))
            .ok_or_else(|| forbidden("ref"))?;
        args.insert("workflow_id".into(), workflow.clone());
        args.insert("ref".into(), git_ref.clone());
        if let Some(inputs) = fields.get("inputs") {
            if !valid_workflow_inputs(inputs) {
                return Err(forbidden("inputs"));
            }
            args.insert("inputs".into(), inputs.clone());
        }
        return Ok(args);
    }
    args.insert(id.into(), Value::from(positive_id(target.get(id), id)?));
    for (field, value) in fields {
        let value = value.as_bool().ok_or_else(|| forbidden(field))?;
        if field == "debug" && value {
            args.insert("enable_debug_logging".into(), Value::Bool(true));
        }
    }
    Ok(args)
}

/// A workflow is named by its number or by the name of its file. The value
/// becomes one path segment, so nothing that could reach another path is let in.
fn valid_workflow(workflow: &Value) -> bool {
    let Some(name) = workflow.as_str() else {
        return workflow.as_u64().is_some_and(|number| number > 0);
    };
    if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) {
        return name.parse::<u64>().is_ok_and(|number| number > 0);
    }
    !name.is_empty()
        && name.len() <= MAX_WORKFLOW_NAME_BYTES
        && name != "."
        && !name.contains("..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

/// GitHub reads `owner:branch` as a branch of another repository, so `:` is
/// refused here as it is for the head of a pull request.
fn valid_dispatch_ref(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WORKFLOW_NAME_BYTES
        && !name.contains(':')
        && !name.chars().any(char::is_control)
}

fn valid_workflow_inputs(inputs: &Value) -> bool {
    let Some(inputs) = inputs.as_object() else {
        return false;
    };
    let mut bytes = 0;
    inputs.len() <= MAX_WORKFLOW_INPUTS
        && inputs.iter().all(|(name, value)| {
            bytes += name.len() + value.as_str().map_or(0, str::len);
            value.is_string() && bytes <= MAX_WORKFLOW_INPUT_BYTES
        })
}

/// These nested wire shapes have no caller-supplied transport arguments. Even
/// fields ignored by the transport are refused so a typo cannot appear to work.
fn check_nested(object: &Map<String, Value>, shape: Nested) -> Result<(), String> {
    check_envelope(object, shape == Nested::PrEdit)?;
    if shape == Nested::PrEdit && object.get("author_scope").and_then(Value::as_str) != Some("own")
    {
        return Err("request_field_forbidden{field: author_scope}".into());
    }
    let target = object
        .get("target")
        .and_then(Value::as_object)
        .ok_or("request_field_forbidden{field: target}")?;
    let empty = Map::new();
    let fields = if matches!(shape, Nested::PrDequeue | Nested::CommentDelete) {
        if object.contains_key("body") {
            return Err("request_field_forbidden{field: body}".into());
        }
        &empty
    } else {
        object
            .get("body")
            .and_then(Value::as_object)
            .ok_or("request_field_forbidden{field: body}")?
    };
    let (targets, allowed): (&[&str], &[&str]) = match shape {
        // Changing a PR's base retargets what it merges into, which is not
        // speech, so pr edit admits only title and body.
        Nested::PrEdit => (&["number"], &["title", "body"]),
        Nested::PrEnqueue => (&["number"], &["expected_head_sha"]),
        Nested::PrDequeue => (&["number"], &[]),
        Nested::ReviewReply => (&["number", "comment_id"], &["body"]),
        Nested::ReviewThread => (&["thread_id"], &[]),
        Nested::CommentDelete => (&["comment_id"], &[]),
        Nested::StackCreate => (&[], &["pull_requests"]),
        Nested::StackAdd => (&["stack_number"], &["pull_requests"]),
        Nested::StackUnstack => (&["stack_number"], &[]),
    };
    for field in target.keys() {
        if !targets.contains(&field.as_str()) {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    for field in targets {
        if *field == "thread_id" {
            if !target
                .get(*field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(format!("request_field_forbidden{{field: {field}}}"));
            }
        } else if shape == Nested::CommentDelete {
            if !target
                .get(*field)
                .and_then(Value::as_str)
                .is_some_and(|id| {
                    id.bytes().all(|byte| byte.is_ascii_digit())
                        && id
                            .parse::<u64>()
                            .is_ok_and(|id| (1..=(1 << 53) - 1).contains(&id))
                })
            {
                return Err("request_field_forbidden{field: comment_id}".into());
            }
        } else {
            positive_id(target.get(*field), field)?;
        }
    }
    for (field, value) in fields {
        if !allowed.contains(&field.as_str()) || (field != "pull_requests" && !value.is_string()) {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    if shape == Nested::PrEdit && fields.is_empty() {
        return Err("request_field_forbidden{field: body}".into());
    }
    if shape == Nested::ReviewReply && !fields.contains_key("body") {
        return Err("request_field_forbidden{field: body}".into());
    }
    if shape == Nested::PrEnqueue
        && !fields
            .get("expected_head_sha")
            .and_then(Value::as_str)
            .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("request_field_forbidden{field: expected_head_sha}".into());
    }
    if matches!(shape, Nested::PrEnqueue | Nested::PrDequeue)
        && positive_id(target.get("number"), "number")? > i32::MAX as u64
    {
        return Err("request_field_forbidden{field: number}".into());
    }
    if matches!(shape, Nested::StackCreate | Nested::StackAdd) {
        let valid = fields
            .get("pull_requests")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                let mut seen = std::collections::BTreeSet::new();
                !items.is_empty()
                    && items.len() <= 50
                    && items
                        .iter()
                        .all(|item| item.as_u64().is_some_and(|n| n > 0 && seen.insert(n)))
            });
        if !valid {
            return Err("request_field_forbidden{field: pull_requests}".into());
        }
    }
    Ok(())
}

pub fn map(
    request: &Value,
    resolved: &ResolvedRepositories,
    repository: &str,
) -> Result<MappedRequest, String> {
    let object = request.as_object().ok_or("request_kind_unmapped")?;
    for field in [
        "repositories",
        "target_repository",
        "path_repository",
        "full_name",
        "owner",
        "repo",
    ] {
        if object.contains_key(field) {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    let action = object.get("action").and_then(Value::as_str);
    let verb = object.get("verb").and_then(Value::as_str);
    if verb == Some("pr ready") {
        for field in object.keys() {
            if !matches!(field.as_str(), "verb" | "repository" | "number" | "undo")
                && !SHIM_ENVELOPE_FIELDS.contains(&field.as_str())
            {
                return Err(format!("request_field_forbidden{{field: {field}}}"));
            }
        }
        if object.get("undo").and_then(Value::as_bool).is_none() {
            return Err("request_field_forbidden{field: undo}".into());
        }
        if object.get("number").is_none() {
            return Err("request_field_forbidden{field: number}".into());
        }
    }
    let kind = match (
        action,
        verb,
        object.get("edit_last").and_then(Value::as_bool),
    ) {
        (Some("issue comment" | "pr comment"), _, Some(true)) => BotAction::CommentEditLast,
        (Some("issue comment" | "pr comment"), _, _) => BotAction::Comment,
        (Some("pr review"), _, _) => BotAction::PrReview,
        (Some("issue reaction" | "pr reaction"), _, _) => BotAction::Reaction,
        (Some("issue create"), _, _) => BotAction::IssueCreate,
        (Some("pr create"), _, _) => BotAction::PrCreate,
        (Some("issue edit"), _, _) => BotAction::IssueEdit,
        (Some("pr edit"), _, _) => BotAction::PrEdit,
        (Some("pr enqueue"), _, _) => BotAction::PrEnqueue,
        (Some("pr dequeue"), _, _) => BotAction::PrDequeue,
        (Some("api:POST:/repos/*/*/pulls/*/comments/*/replies"), _, _) => BotAction::ReviewReply,
        (Some("graphql resolvereviewthread"), _, _) => BotAction::ResolveThread,
        (Some("graphql unresolvereviewthread"), _, _) => BotAction::UnresolveThread,
        (Some("api:POST:/repos/*/*/stacks"), _, _) => BotAction::StackCreate,
        (Some("api:POST:/repos/*/*/stacks/*/add"), _, _) => BotAction::StackAdd,
        (Some("api:POST:/repos/*/*/stacks/*/unstack"), _, _) => BotAction::StackUnstack,
        (Some("run cancel"), _, _) => cancel_kind(object),
        (Some("run rerun"), _, _) => rerun_kind(object),
        (Some("workflow run"), _, _) => BotAction::WorkflowDispatch,
        (Some("api:PATCH:/repos/*/*/issues/comments/*"), _, _) => BotAction::CommentEdit,
        (Some("api:DELETE:/repos/*/*/issues/comments/*"), _, _) => BotAction::CommentDelete,
        (Some("api:DELETE:/repos/*/*/pulls/comments/*"), _, _) => BotAction::ReviewCommentDelete,
        (_, Some("issue close" | "pr close"), _) => BotAction::Close,
        (_, Some("issue reopen" | "pr reopen"), _) => BotAction::Reopen,
        (_, Some("pr ready"), _) => {
            if object["undo"] == true {
                BotAction::PrDraft
            } else {
                BotAction::PrReady
            }
        }
        _ => return Err("request_kind_unmapped".into()),
    };
    let description = kind.description();
    let run_args = match description.shape {
        RequestShape::Close | RequestShape::Reopen => {
            if object
                .get("comment")
                .is_some_and(|comment| !comment.is_string())
            {
                return Err("request_field_forbidden{field: comment}".into());
            }
            for field in ["body", "title"] {
                if object.contains_key(field) {
                    return Err(format!("request_field_forbidden{{field: {field}}}"));
                }
            }
            None
        }
        RequestShape::PrCreate => {
            check_pr_create(object)?;
            None
        }
        RequestShape::Nested(shape) => {
            check_nested(object, shape)?;
            None
        }
        RequestShape::Run(shape) => Some(workflow_run_args(object, shape)?),
        RequestShape::Speech
        | RequestShape::Reaction
        | RequestShape::IssueEdit
        | RequestShape::PrReview
        | RequestShape::PrReady => None,
    };
    if object.get("body").is_some_and(|body| !body.is_object()) {
        return Err("request_field_forbidden{field: body}".into());
    }
    let mut canonical = object.clone();
    for field in [
        "request_nonce",
        "nonce",
        "approval_id",
        "approved_request_id",
        "rung_as_of_unix_secs",
        "timestamp",
        "created_at",
        "updated_at",
    ] {
        canonical.remove(field);
    }
    if run_args.is_some() {
        // A flag that is off means the same as one left out, so a repeat of the
        // request in the other spelling must find the same receipt.
        if let Some(body) = canonical.get_mut("body").and_then(Value::as_object_mut) {
            body.retain(|_, value| *value != Value::Bool(false));
            if body.is_empty() {
                canonical.remove("body");
            }
        }
    }
    let canonical = Value::Object(canonical);
    // Hash sorted JSON with exact decimal integers, not the binary64 numbers
    // required by the JSON Canonicalization Scheme used for grant parity.
    // A distinct prefix refuses replay of older receipts: their hashes cannot
    // prove that a large integer in the original request was unchanged.
    // This is serde_json's own sorted text, not `jcs::canonicalize_exact_integers`:
    // the two order some keys and write some numbers differently, and receipts
    // store this value, so switching would need a new prefix.
    let mut exact = canonical.clone();
    exact.sort_all_objects();
    let fingerprint = format!(
        "exact-json-v1:{}",
        crate::jcs::sha256_hex(exact.to_string().as_bytes())
    );
    let is_run = run_args.is_some();
    let mut body = run_args.unwrap_or_default();
    if let Some(fields) = object
        .get("body")
        .and_then(Value::as_object)
        .filter(|_| !is_run)
    {
        body.extend(fields.clone());
    }
    for field in ["title", "comment", "reason", "content"] {
        if let Some(value) = object.get(field) {
            body.insert(field.into(), value.clone());
        }
    }
    if let Some(reaction) = body.remove("reaction") {
        body.insert("content".into(), reaction);
    }
    for field in ["issue_number", "pull_number", "comment_id"] {
        if body.contains_key(field) {
            return Err(format!("request_field_forbidden{{field: {field}}}"));
        }
    }
    match description.shape {
        RequestShape::Close => {
            body.insert("state".into(), Value::String("closed".into()));
            if let Some(reason) = body.remove("reason") {
                body.insert("state_reason".into(), reason);
            }
        }
        RequestShape::Reopen => {
            body.insert("state".into(), Value::String("open".into()));
        }
        RequestShape::PrReview => {
            // GitHub files a review with no event as PENDING, a draft only its
            // author can see, so a posted review must name one of the three events.
            if !matches!(
                body.get("event").and_then(Value::as_str),
                Some("COMMENT" | "APPROVE" | "REQUEST_CHANGES")
            ) {
                return Err("request_field_forbidden{field: event}".into());
            }
        }
        RequestShape::Reaction => {
            // Nothing validates the catalog's args_schema at dispatch, and the REST
            // transport sends every argument, so the reaction vocabulary is
            // enforced here, before any vendor call.
            if !body
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|content| REACTIONS.contains(&content))
            {
                return Err("request_field_forbidden{field: reaction}".into());
            }
        }
        RequestShape::IssueEdit => {
            for field in [
                "labels",
                "assignees",
                "add_labels",
                "remove_labels",
                "add_assignees",
                "remove_assignees",
            ] {
                if body.get(field).is_some_and(|value| {
                    !value
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
                }) {
                    return Err(format!("request_field_forbidden{{field: {field}}}"));
                }
            }
            // Changing state here would bypass the close and reopen kinds, with
            // their reason and comment rules; milestone is not part of the shim's
            // issue-edit shape or the edit_issue schema.
            for field in ["state", "milestone"] {
                if body.contains_key(field) {
                    return Err(format!("request_field_forbidden{{field: {field}}}"));
                }
            }
        }
        RequestShape::Speech
        | RequestShape::PrCreate
        | RequestShape::PrReady
        | RequestShape::Nested(_)
        | RequestShape::Run(_) => {}
    }
    if let Some(number) = request
        .pointer("/target/number")
        .or_else(|| object.get("number"))
    {
        let parsed = number
            .as_u64()
            .or_else(|| number.as_str().and_then(|s| s.parse().ok()))
            .ok_or("request_field_forbidden{field: number}")?;
        // The same target field addresses issues and PRs on different routes.
        let field = match description.number {
            Some(Number::Issue) => Some("issue_number"),
            Some(Number::PullRequest) => Some("pull_number"),
            None => None,
        };
        if let Some(field) = field {
            body.insert(field.into(), Value::from(parsed));
        }
    }
    if let Some(id) = request.pointer("/target/comment_id") {
        let parsed = id
            .as_u64()
            .or_else(|| id.as_str().and_then(|s| s.parse().ok()))
            .ok_or("request_field_forbidden{field: comment_id}")?;
        body.insert("comment_id".into(), Value::from(parsed));
    }
    if let Some(id) = request.pointer("/target/thread_id") {
        body.insert("thread_id".into(), id.clone());
    }
    if let Some(number) = request.pointer("/target/stack_number") {
        body.insert(
            "stack_number".into(),
            Value::from(positive_id(Some(number), "stack_number")?),
        );
    }
    let args = resolver::mapped_args(resolved, repository, &Value::Object(body), kind)
        .map_err(|_| "repository_unbound")?;
    Ok(MappedRequest {
        kind,
        canonical,
        fingerprint,
        approval_id: request
            .get("approval_id")
            .or_else(|| request.get("approved_request_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Receipts store this fingerprint and a replayed request is matched by
    /// it, so its bytes must not move. The literal is SHA-256 of the sorted
    /// compact JSON text, computed outside plexus.
    #[test]
    fn request_fingerprint_is_pinned_and_differs_from_jcs() {
        let resolved = ResolvedRepositories {
            repositories: vec!["org/repo".into()],
            binding: crate::github::resolver::Binding {
                app_handle_id: "app".into(),
                connection_id: "conn".into(),
            },
        };
        let request = serde_json::json!({
            "action": "issue comment",
            "number": 18_446_744_073_709_551_615_u64,
            "comment": "héllo 😀",
            "metadata": {"\u{E000}": 1, "\u{1F600}": 2.5},
            "request_nonce": "nonce-1",
        });
        let mapped = map(&request, &resolved, "org/repo").unwrap();
        assert_eq!(
            mapped.fingerprint,
            "exact-json-v1:13e467821cea1b4cfe7bad64d15b37c2e4cfb99c20ed5ba262b52dd2fd4ab77c",
            "the stored receipt fingerprint must not move"
        );
        // RFC 8785 orders U+1F600 before U+E000, so the JCS form is other bytes.
        let jcs = crate::jcs::canonicalize_exact_integers(&mapped.canonical).unwrap();
        assert_ne!(
            mapped.fingerprint,
            format!("exact-json-v1:{}", crate::jcs::sha256_hex(&jcs))
        );
    }

    #[test]
    fn request_body_must_be_an_object() {
        let resolved = ResolvedRepositories {
            repositories: vec!["org/repo".into()],
            binding: crate::github::resolver::Binding {
                app_handle_id: "app".into(),
                connection_id: "conn".into(),
            },
        };
        for body in [
            serde_json::json!("text"),
            Value::Null,
            serde_json::json!([]),
        ] {
            let mapped = map(
                &serde_json::json!({"action":"issue create","title":"title","body":body}),
                &resolved,
                "org/repo",
            );
            assert!(
                mapped.is_err(),
                "non-object body must not be silently dropped"
            );
            let error = mapped.unwrap_err();
            assert_eq!(
                error, "request_field_forbidden{field: body}",
                "non-object body must not be silently dropped"
            );
        }
    }
}
