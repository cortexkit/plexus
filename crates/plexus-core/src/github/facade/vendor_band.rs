//! Revalidate receipt authority, authorize ownership reads, and dispatch each
//! repository-bound mutation only after those reads complete.
use super::{effects, gates, issue_labels, moderation, read_back, taxonomy};
use crate::credentials::CredentialSource;
use crate::github::bot_action::{
    Answer, BotAction, LegArgs, Owner, Sent, COLLABORATOR_PERMISSION, LABEL_LIST,
};
use crate::github::moved_bot::MovedBot;
use crate::github::pagination::{self, WalkError};
use crate::github::receipt::{Claim, Receipt, WritePlan, DELETION_LIMIT_REACHED};
use crate::github::resolver::{self, DeclaredArgsError};
use crate::governance::{
    facade_origin, AuthorizationRequest, CatalogDenial, Denial, GovernanceEngine, ReceiptApproval,
    ReceiptClaim,
};
use crate::storage::github_bot_reads_store::BotReadAdmission;
use crate::storage::PlexusStore;
use crate::transport::Transport;
use serde_json::{json, Value};

const STALE_RESIDENCE: &str = "stale_authority{dimension: residence}";

fn check_residence(moved: Option<&MovedBot<'_>>, row: &Receipt) -> Result<(), taxonomy::Failure> {
    if let Some(moved) = moved {
        let current = moved.current_residence();
        if !current.is_some_and(|residence| json!(residence) == row.authority_baseline["residence"])
        {
            return Err(taxonomy::Failure {
                code: STALE_RESIDENCE.into(),
                // A new route can resume this nonce after proving the new
                // residence. Completed legs are recorded and never repeated.
                retryable: true,
            });
        }
    }
    Ok(())
}

fn receipt_update(
    result: Result<bool, cortexkit_store::StoreError>,
    operation: &str,
    agent: &str,
    nonce: &str,
) {
    if let Err(error) = result {
        tracing::warn!(
            target: "storage",
            agent_id = %agent,
            %nonce,
            operation,
            %error,
            "GitHub receipt update failed"
        );
    }
}

fn stale(store: &PlexusStore, reply: &gates::GateReply, row: &Receipt) -> Result<(), String> {
    let handle = reply.handle.as_ref().ok_or("store_failure")?;
    let mapped = reply.mapped.as_ref().ok_or("store_failure")?;
    let repository = mapped.canonical["repository"]
        .as_str()
        .ok_or("repository_unbound")?;
    let current = gates::GateStore::authority(
        store,
        handle,
        &reply.caller_principal,
        &row.agent_id,
        mapped,
        repository,
    )
    .map_err(|code| {
        if code == "module_grant_absent" {
            crate::grant_refusal::GrantRefusal::new(
                crate::grant_refusal::GrantTarget::new(
                    crate::grant_refusal::Layer::Module,
                    &reply.caller_principal,
                    "github",
                    Some(&handle.connection_id),
                    mapped.description().write,
                ),
                crate::grant_refusal::Cause::Missing,
            )
            .wire()
            .to_string()
        } else {
            code
        }
    })?;
    let original = &row.authority_baseline;
    for (field, dimension) in crate::governance::AUTHORITY_DIMENSIONS {
        if original[field] != current.baseline[field] {
            return Err(format!("stale_authority{{dimension: {dimension}}}"));
        }
    }
    Ok(())
}

fn approval(row: &Receipt) -> Option<ReceiptApproval> {
    row.action_request_id.as_ref().map(|id| ReceiptApproval {
        action_request_id: id.clone(),
        agent_id: row.agent_id.clone(),
    })
}

/// Narrow one leg's arguments to what its catalog action declares. The request
/// arguments carry every field of the bot request (a close's comment, an
/// edit's labels), and only the leg that owns a field may send it.
fn leg_args<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    handle: &gates::Handle,
    action: &str,
    args: &Value,
    gate: &str,
) -> Result<Value, String> {
    resolver::declared_args(
        engine.store(),
        &handle.connection_principal,
        &handle.connection_id,
        action,
        args,
    )
    .map_err(|error| match error {
        DeclaredArgsError::Store => "store_failure".into(),
        DeclaredArgsError::NotDeclared => {
            taxonomy::denial(&Denial::Catalog(CatalogDenial::NotFound), gate)
        }
    })
}

#[derive(Clone, Copy)]
enum ReadPurpose {
    Ownership,
    LabelList,
    ReadBack {
        run_deadline_ms: Option<u64>,
        use_action_binding: bool,
    },
}

#[allow(clippy::too_many_arguments)]
fn read<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    reply: &gates::GateReply,
    row: &Receipt,
    action: &str,
    args: Value,
    clock: &dyn Fn() -> i64,
    moved: Option<&MovedBot<'_>>,
    purpose: ReadPurpose,
) -> Result<Value, taxonomy::Failure> {
    let expires_at = row.claim_lease_expires_at.ok_or("store_failure")?;
    let check_lease = || {
        pagination::check_lease(expires_at, clock()).map_err(|_| {
            taxonomy::Failure::from("pre_dispatch_read_incomplete{reason: lease_expired}")
        })
    };
    check_lease()?;
    let handle = reply
        .handle
        .as_ref()
        .ok_or_else(|| taxonomy::Failure::from("store_failure".to_string()))?;
    let repository = reply
        .mapped
        .as_ref()
        .and_then(|mapped| mapped.canonical["repository"].as_str())
        .ok_or("store_failure")?;
    let gate = match purpose {
        ReadPurpose::Ownership | ReadPurpose::LabelList => "G8",
        ReadPurpose::ReadBack { .. } => "G10",
    };
    let args = leg_args(engine, handle, action, &args, gate)?;
    if action == "github.issue_comments.list"
        && (args.get("per_page").and_then(Value::as_u64) != Some(pagination::PER_PAGE as u64)
            || args.get("page").and_then(Value::as_u64).is_none())
    {
        return Err("pre_dispatch_read_incomplete{reason: invalid_response}".into());
    }
    let request =
        AuthorizationRequest::new(&reply.caller_principal, &handle.connection_id, action, args)
            .with_bound_agent(&row.agent_id, &handle.app_handle_id);
    let request = with_reply_scope(request, reply);
    let (approval, run_deadline_ms, internal_binding) = match purpose {
        ReadPurpose::Ownership => (approval(row), None, None),
        ReadPurpose::LabelList => (None, None, None),
        ReadPurpose::ReadBack {
            run_deadline_ms,
            use_action_binding,
        } => {
            // The caller's action digest identifies the released write
            // definition, which may omit this GET. Use the released GET
            // definition; the module and agent still need grants for it.
            let binding = if use_action_binding {
                // A delete's definition already covers its item read, and a
                // review comment has no standalone read permission to borrow.
                None
            } else {
                Some(
                    crate::github::vocabulary::internal_read_binding(action)
                        .ok_or(crate::github::vocabulary::UNSUPPORTED)?,
                )
            };
            (None, run_deadline_ms, binding)
        }
    };
    let request = facade_origin::request(request, approval);
    check_residence(moved, row)?;
    let reservation = engine
        .authorize(request)
        .map_err(|denial| taxonomy::denied(&denial, gate))?;
    if matches!(purpose, ReadPurpose::ReadBack { .. }) {
        let admitted = check_lease().and_then(|()| {
            match engine.store().reserve_github_bot_read(
                &handle.app_handle_id,
                1,
                crate::storage::now_ms(),
            ) {
                Ok(BotReadAdmission::Reserved) => Ok(()),
                // Without a budgeted GET the write outcome is still unknown.
                Ok(BotReadAdmission::Exhausted { .. }) => Err("outcome_unknown".into()),
                Err(_) => Err("store_failure".into()),
            }
        });
        if let Err(failure) = admitted {
            engine
                .store()
                .abandon_reservation(&reservation.principal, &reservation.reservation_id)
                .map_err(|_| "store_failure")?;
            return Err(failure);
        }
    } else {
        check_lease()?;
    }
    let result = engine.revalidate_and_dispatch_github_leg(
        &reservation,
        &row.agent_id,
        &handle.app_handle_id,
        repository,
        run_deadline_ms,
        internal_binding.as_ref().or(reply.action_binding.as_ref()),
    );
    check_lease()?;
    taxonomy::dispatched(result)
}

/// Carry the caller's daemon scope onto a governed leg for its audit rows. The
/// facade's agent layer comes from the delegating scope's resolved bot
/// binding, passed as the bound agent, so the scope is attribution only here.
fn with_reply_scope(
    request: AuthorizationRequest,
    reply: &gates::GateReply,
) -> AuthorizationRequest {
    match reply.scope.as_ref() {
        Some(scope) => request.with_scope_attribution_only(scope.clone()),
        None => request,
    }
}

/// Copy only the named fields out of a GitHub response body, each under its
/// reply name and only when GitHub sent it with the expected JSON type. The
/// reply never carries the rest of the body (author, text, node ids), and a
/// field GitHub left out is left out of the reply rather than invented.
fn pick(body: &Value, fields: &[(&str, &str)]) -> Value {
    let mut picked = serde_json::Map::new();
    for &(source, target) in fields {
        let Some(value) = body.get(source) else {
            continue;
        };
        let typed = match source {
            "id" | "number" | "workflow_run_id" => value.is_u64(),
            "draft" | "isDraft" | "isInMergeQueue" => value.is_boolean(),
            // GitHub sends null for an issue closed or reopened without a reason.
            "state_reason" => value.is_string() || value.is_null(),
            _ => value.is_string(),
        };
        if typed {
            picked.insert(target.into(), value.clone());
        }
    }
    Value::Object(picked)
}

const URL_AND_ID: &[(&str, &str)] = &[("html_url", "url"), ("id", "id")];

/// Recover a completed result using only durable write responses. Admission and
/// ownership reads must not override a result whose writes already completed.
pub(crate) fn recover_completed(row: &Receipt, kind: BotAction) -> Option<Value> {
    if row.state != "pending"
        || row.effects.is_empty()
        || row.effects.iter().any(|effect| effect.outcome.is_none())
    {
        return None;
    }
    let mut issue_read = None;
    let responses: Vec<_> = row
        .effects
        .iter()
        .map(|effect| {
            let outcome = effect.outcome.as_ref().expect("settled effect");
            if let Some(read) = outcome.get("__plexus_issue_read") {
                issue_read = Some(read);
            }
            (
                effect.effect.as_str(),
                outcome.get("__plexus_response").unwrap_or(outcome).clone(),
            )
        })
        .collect();
    Some(
        json!({"status":"completed","result":projection(kind, &responses, issue_read, row.saved_comment())}),
    )
}

/// The caller-facing result of a completed request, taken from the response of
/// the leg that defines the request's outcome. `legs` pairs each planned write
/// with its GitHub response, in dispatch order; `issue_read` is the issue as
/// read before an issue edit, used when no leg returned the issue.
fn projection(
    kind: BotAction,
    legs: &[(&str, Value)],
    issue_read: Option<&Value>,
    comment: Option<&Value>,
) -> Value {
    let last = legs.last().map(|(_, body)| body).unwrap_or(&Value::Null);
    let description = kind.description();
    match description.answer {
        Answer::UrlAndId => pick(last, URL_AND_ID),
        Answer::Reaction => pick(last, &[("id", "id"), ("content", "content")]),
        Answer::IssueState => {
            // The state change is always the final leg; a comment, when the
            // request carried one, was posted before it.
            let mut result = pick(
                last,
                &[("state", "state"), ("state_reason", "state_reason")],
            );
            if let Some((_, comment)) = legs
                .iter()
                .rev()
                .skip(1)
                .find(|(action, _)| *action == "add_issue_comment")
            {
                result["comment"] = pick(comment, URL_AND_ID);
            }
            result
        }
        Answer::IssueEdit => {
            // Label writes return a label list, so they cannot name the issue.
            let issue = legs
                .iter()
                .rev()
                .find(|(action, _)| {
                    description.writes.iter().any(|leg| {
                        leg.action == *action
                            && matches!(
                                leg.args,
                                LegArgs::IssueEdit
                                    | LegArgs::AddAssignees
                                    | LegArgs::RemoveAssignees
                            )
                    })
                })
                .map(|(_, body)| body)
                .or(issue_read)
                .unwrap_or(&Value::Null);
            pick(issue, URL_AND_ID)
        }
        Answer::PullRequestCreated => pick(
            last,
            &[
                ("number", "number"),
                ("html_url", "url"),
                ("state", "state"),
                ("draft", "draft"),
            ],
        ),
        Answer::PullRequestEdited => pick(last, &[("html_url", "url"), ("number", "number")]),
        Answer::MergeQueue => pick(
            legs.last()
                .map(|(_, body)| body)
                .or(issue_read)
                .unwrap_or(&Value::Null),
            &[
                ("url", "url"),
                ("number", "number"),
                ("isInMergeQueue", "queued"),
                ("headRefOid", "head_sha"),
            ],
        ),
        Answer::ReviewThread => {
            json!({"id":last["id"], "resolved":last["isResolved"]})
        }
        Answer::Stack => pick(last, &[("url", "url"), ("number", "number")]),
        Answer::Unstack => {
            let mut result = pick(last, &[("url", "url"), ("number", "number")]);
            result["dissolved"] = json!(last.is_null());
            result
        }
        Answer::PullRequestState => match legs.last() {
            Some((_, body)) => pick(
                body,
                &[("url", "url"), ("number", "number"), ("isDraft", "draft")],
            ),
            None => pick(
                issue_read.unwrap_or(&Value::Null),
                &[
                    ("html_url", "url"),
                    ("number", "number"),
                    ("draft", "draft"),
                ],
            ),
        },
        Answer::RunAccepted | Answer::WorkflowDispatched => last.clone(),
        Answer::CommentDeleted => json!({"deleted":true, "comment":comment}),
    }
}

/// What a caller learns about a run request GitHub took. It has only accepted
/// it: the run is cancelled or started later. A start names its run when
/// GitHub does.
fn accepted_run(answer: Answer, body: &Value) -> Value {
    let mut accepted = json!({"accepted":true});
    if answer == Answer::WorkflowDispatched {
        let named = pick(
            body,
            &[("workflow_run_id", "run_id"), ("html_url", "html_url")],
        );
        for (field, value) in named.as_object().into_iter().flatten() {
            accepted[field] = value.clone();
        }
    }
    accepted
}

/// Stop a scoped request before a write because its scope no longer holds.
/// The reply names the writes already sent (in order), since those stay sent.
///
/// A definitive answer (`scope_ended`, `delegation_withdrawn`) is recorded on
/// the receipt, so a same-nonce retry replays the refusal and sends nothing.
/// `scope_not_synced` is retryable: carriers hold with backoff until the owner
/// syncs. It releases this worker's claim without recording a refusal, so a
/// same-nonce retry skips writes already sent and resumes at the first unsent
/// one. `scope_unverifiable` is final to carriers, but retains the same uncached
/// receipt behavior in case the caller explicitly retries.
#[allow(clippy::too_many_arguments)]
fn stop_for_scope(
    store: &PlexusStore,
    reply: &mut gates::GateReply,
    agent: &str,
    nonce: &str,
    claim_owner: &str,
    _now: i64,
    code: &str,
    scope_role: &str,
    sent: &[(&str, Value)],
) -> Value {
    tracing::warn!(
        target: "governance",
        request_id = %reply.request_id,
        %code,
        writes_sent_count = sent.len(),
        "bot_request stopped before a write"
    );
    reply.gate = "G10";
    reply.refusal_code = Some(code.to_string());
    let legs_sent: Vec<&str> = sent.iter().map(|(action, _)| *action).collect();
    let mut value = json!({"status":"refused", "refusal_code":code, "legs_sent":legs_sent,
        "scope_role":scope_role});
    if scope_role == "run" && sent.is_empty() {
        value["transmission"] = json!("not_sent");
    }
    // The flag mirrors the receipt action below: released claims stay safe to
    // retry with the same nonce, finished refusals replay and need a new nonce.
    let retry_same_nonce = matches!(
        code,
        crate::scope::SCOPE_UNVERIFIABLE | crate::scope::SCOPE_NOT_SYNCED
    );
    value["retry_same_nonce"] = json!(retry_same_nonce);
    if retry_same_nonce {
        receipt_update(
            store.release_github_claim_between_legs(
                agent,
                nonce,
                claim_owner,
                crate::storage::now_ms(),
            ),
            "release",
            agent,
            nonce,
        );
    } else {
        receipt_update(
            store.finish_github_facade(
                agent,
                nonce,
                claim_owner,
                "refused",
                &value,
                Some(code),
                crate::storage::now_ms(),
            ),
            "finish refusal",
            agent,
            nonce,
        );
    }
    value
}

/// A run whose code comes from a fork. Repeating it would run foreign code
/// again, perhaps on one of the person's own computers, so a bot may not.
const RUN_FROM_A_FORK: &str = "run_from_a_fork";

/// Whether GitHub's answer is the run that was asked for and its code comes from
/// the repository itself. GitHub sends `head_repository: null` once a fork is
/// deleted, so anything but a clear answer counts as a fork.
fn run_is_from_repository(run: &Value, args: &Value) -> bool {
    let repository = format!(
        "{}/{}",
        args["owner"].as_str().unwrap_or(""),
        args["repo"].as_str().unwrap_or("")
    );
    run["id"].as_u64().is_some_and(|id| args["run_id"] == id)
        && ["/repository/full_name", "/head_repository/full_name"]
            .into_iter()
            .all(|name| {
                run.pointer(name)
                    .and_then(Value::as_str)
                    .is_some_and(|name| name.eq_ignore_ascii_case(&repository))
            })
}

/// The run that GitHub's answer says the asked job belongs to. Job reads give
/// the HTTP response's status and headers too, so the job is under `body`.
fn run_of_job(answer: &Value, args: &Value) -> Option<u64> {
    let job = &answer["body"];
    (job["id"].as_u64()? == args["job_id"].as_u64()?)
        .then(|| job["run_id"].as_u64().filter(|id| *id > 0))
        .flatten()
}

fn owned(value: &Value, login: &str) -> bool {
    crate::github::is_bot_author(&value["user"], login)
}

const PR_EDIT_NOT_OWN_MESSAGE: &str = "'{verb}' changes only pull requests this repository's bot opened ({bot}); #{number} was opened by {author}. {remedy}";

/// Agents reach this facade through a `gh` shim whose signed command list
/// decides what `GH_SHIM_BYPASS=operator` may run. Only `pr enqueue` (a
/// queue-shaped `gh pr merge`) becomes an operator command there. `pr edit`
/// admits label changes only, and `pr dequeue` has no operator form, so the
/// bypass sends those callers straight back to this refusal.
fn pr_not_own_remedy(sent: Sent) -> &'static str {
    if matches!(sent, Sent::MergeQueue { queued: true, .. }) {
        "Ask the author, or run it as the operator with GH_SHIM_BYPASS=operator."
    } else {
        "Ask the author."
    }
}

/// `labels_only`: the request would do, but Plexus or the vault doesn't know
/// the permission for it yet.
fn issue_not_own(
    issue: &Value,
    number: &Value,
    login: &str,
    labels_only: bool,
) -> taxonomy::Failure {
    let author = issue["user"]["login"]
        .as_str()
        .and_then(|author| crate::text::bounded_label(author, crate::text::REFUSAL_ECHO_BYTES));
    let author = crate::text::refusal_echo(author.as_deref().unwrap_or("unknown"));
    let message = if issue_labels::is_pull_request(issue) {
        format!("#{number} is a pull request, and this bot didn't open it. Ask the person to change its labels on GitHub.")
    } else if labels_only {
        format!("#{number} was opened by {author}. This bot can change labels on other people's issues only after an update of Credential Vault on this computer. Ask the person to update CortexKit, or to set the labels on GitHub.")
    } else {
        format!("'issue edit' changes only issues this repository's bot opened ({login}); #{number} was opened by {author}. Labels can be changed on their own, with --add-label and --remove-label alone.")
    };
    json!({"code":"issue_edit_not_own", "detail":{"message":message}})
        .to_string()
        .into()
}

fn stack_not_own(pr: &Value, number: &Value, login: &str) -> taxonomy::Failure {
    let author = pr["user"]["login"].as_str().unwrap_or("unknown");
    json!({"code":"stack_pr_not_own", "detail":{
        "number":number, "author_login":author,
        "message":format!("Stack operations change only pull requests this repository's bot opened ({login}); #{number} was opened by {author}.")
    }}).to_string().into()
}

/// How many GraphQL `errors` entries one operator line carries. Five is enough
/// to tell a permission problem from a missing node when several mutations
/// fail together, and small enough that one chatty reply cannot flood the log.
const GRAPHQL_LOGGED_ERRORS: usize = 5;

/// Longest vendor message one operator line carries, in characters. Long
/// messages may carry echoed request material rather than a reason, so the
/// line keeps only a sentence-sized prefix.
const GRAPHQL_MESSAGE_CHARS: usize = 300;

/// Logs a GraphQL `errors` reply for the operator. A reply without an `errors`
/// value logs nothing.
///
/// The agent-facing refusal keeps the closed REST validation vocabulary (free
/// vendor text never crosses that boundary), so this line is the only place
/// the vendor's reason survives: the request kind and action, the bot handle
/// and repository that sent it, and each error's type, path and message.
///
/// Only this projection is logged, never the reply itself. Like the REST and
/// MCP vendor-error lines, it is emitted for refusals only: success bodies
/// are vendor payload and may legitimately carry secret material.
fn log_graphql_errors(kind: BotAction, action: &str, login: &str, repository: &str, value: &Value) {
    let Some(errors) = value.get("errors") else {
        return;
    };
    let entries: &[Value] = errors.as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut rendered = Vec::new();
    for error in entries.iter().take(GRAPHQL_LOGGED_ERRORS) {
        rendered.push(logged_graphql_error(error));
    }
    let kind = kind.description().name;
    tracing::warn!(
        target: "governance",
        kind,
        action = %action,
        bot = %login,
        repository = %repository,
        errors = %rendered.join("; "),
        "github GraphQL errors refused"
    );
}

/// One GraphQL error entry for the operator log: its vendor type, its path
/// and its message. The type and path are vendor structure; the message is
/// free vendor text, so it is scrubbed and cut before it is rendered. The
/// path renders dot-joined rather than as JSON so the line never ends in a
/// bracketed span: the fleet renderer reads a trailing `[...]` span as a
/// context bound (which precedes the message) and rejects a line shaped like
/// a message followed by one.
fn logged_graphql_error(error: &Value) -> String {
    let error_type = error
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("<none>");
    let path = logged_graphql_path(error);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .map(sanitize_graphql_message)
        .unwrap_or_else(|| "<none>".into());
    format!("type={error_type} path={path} message={message:?}")
}

/// A GraphQL error path (`["mutation"]`, `["data", "node", 0]`) rendered
/// dot-joined for the operator log. Segments are field names or indices;
/// anything else renders as `?` rather than reaching the log raw.
fn logged_graphql_path(error: &Value) -> String {
    error
        .get("path")
        .and_then(Value::as_array)
        .map(|segments| {
            segments
                .iter()
                .map(|segment| {
                    segment
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| segment.as_u64().map(|index| index.to_string()))
                        .or_else(|| segment.as_i64().map(|index| index.to_string()))
                        .unwrap_or_else(|| "?".into())
                })
                .collect::<Vec<_>>()
                .join(".")
        })
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "<none>".into())
}

/// A vendor message for the operator log only: credential-shaped words become
/// `[redacted]`, any signed-URL query or userinfo becomes `[redacted]`, and
/// the remainder is cut to `GRAPHQL_MESSAGE_CHARS` characters. The request's
/// credential is not passed to this projection as a separate input, and the
/// vendor's message is still scrubbed in case it quotes request material.
fn sanitize_graphql_message(message: &str) -> String {
    let (redacted, _) = crate::secret_input::redact_secret_shaped_words(message);
    let scrubbed = scrub_signed_urls(&redacted);
    crate::text::prefix_within_chars(&scrubbed, GRAPHQL_MESSAGE_CHARS)
        .0
        .to_string()
}

/// Any whitespace-separated word carrying a URL scheme with its userinfo and
/// query redacted, reusing the endpoint redactor the transports log with. The
/// host and path stay so the operator can tell which vendor surface answered;
/// the userinfo and query are what may carry a secret, so those become
/// `[redacted]`.
fn scrub_signed_urls(text: &str) -> String {
    let mut scrubbed = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let word_start = rest
            .find(|ch: char| !ch.is_whitespace())
            .unwrap_or(rest.len());
        scrubbed.push_str(&rest[..word_start]);
        rest = &rest[word_start..];
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = &rest[..word_end];
        if word.contains("://") {
            scrubbed.push_str(&crate::http_support::redacted_endpoint(word));
        } else {
            scrubbed.push_str(word);
        }
        rest = &rest[word_end..];
    }
    scrubbed
}

fn graphql_errors(
    kind: BotAction,
    action: &str,
    login: &str,
    repository: &str,
    value: &Value,
) -> Result<(), String> {
    if value.get("errors").is_some() {
        // The refusal below drops the vendor's reason by design; this line is
        // the only place it survives, for the operator only.
        log_graphql_errors(kind, action, login, repository, value);
        let errors = super::validation::errors(&value.to_string());
        return Err(if errors.is_empty() {
            "vendor_rejected{status: 422}".into()
        } else {
            format!(
                "vendor_rejected{{status: 422, errors: {}}}",
                serde_json::to_string(&errors).expect("validation errors are JSON")
            )
        });
    }
    Ok(())
}

fn stack_shape(value: &Value, args: &Value) -> Result<(), String> {
    let expected = format!(
        "https://api.github.com/repos/{}/{}/stacks/",
        args["owner"].as_str().unwrap_or(""),
        args["repo"].as_str().unwrap_or("")
    );
    let number = value["number"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("pre_dispatch_read_incomplete{reason: invalid_response}")?;
    if !value["url"]
        .as_str()
        .is_some_and(|url| url.eq_ignore_ascii_case(&format!("{expected}{number}")))
    {
        return Err("agent_repository_conflict".into());
    }
    if args
        .get("stack_number")
        .is_some_and(|n| *n != value["number"])
    {
        return Err("pre_dispatch_read_incomplete{reason: invalid_response}".into());
    }
    let members = value["pull_requests"]
        .as_array()
        .ok_or("pre_dispatch_read_incomplete{reason: invalid_response}")?;
    let mut seen = std::collections::BTreeSet::new();
    for pr in members {
        if !pr["number"]
            .as_u64()
            .is_some_and(|n| n > 0 && seen.insert(n))
            || !pr["user"]["login"].is_string()
            || !pr["user"]["type"].is_string()
        {
            return Err("pre_dispatch_read_incomplete{reason: invalid_response}".into());
        }
        let repo = format!(
            "https://api.github.com/repos/{}/{}",
            args["owner"].as_str().unwrap_or(""),
            args["repo"].as_str().unwrap_or("")
        );
        if !pr
            .pointer("/base/repo/url")
            .and_then(Value::as_str)
            .is_some_and(|url| url.eq_ignore_ascii_case(&repo))
        {
            return Err("agent_repository_conflict".into());
        }
    }
    Ok(())
}

fn write_response(
    kind: BotAction,
    action: &str,
    login: &str,
    repository: &str,
    value: Value,
    args: &Value,
) -> Result<Value, String> {
    let description = kind.description();
    if matches!(
        description.sent,
        Sent::MergeQueue { .. } | Sent::ReviewThread { .. }
    ) {
        if let Err(code) = graphql_errors(kind, action, login, repository, &value) {
            return Err(if value.get("data").is_some_and(|data| !data.is_null()) {
                "outcome_unknown".into()
            } else {
                code
            });
        }
    }
    match description.sent {
        Sent::Run => Ok(accepted_run(description.answer, &value)),
        Sent::IssueLabels => issue_labels::write_response(action, &value, args),
        Sent::MergeQueue { mutation, queued } => {
            let pr = &value["data"][mutation]["mergeQueueEntry"]["pullRequest"];
            if !queue_pr_shape(pr)
                || pr["id"] != args["variables"]["pullRequestId"]
                || pr["isInMergeQueue"].as_bool() != Some(queued)
                || (queued
                    && !pr["headRefOid"]
                        .as_str()
                        .zip(args["variables"]["expectedHeadOid"].as_str())
                        .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected)))
            {
                return Err("outcome_unknown".into());
            }
            Ok(pr.clone())
        }
        Sent::PullRequestState { mutation, .. } => {
            pr_state_response(kind, action, login, repository, value, mutation)
        }
        Sent::ReviewThread { mutation, resolved } => {
            let thread = &value["data"][mutation]["thread"];
            if thread["id"] != args["variables"]["threadId"]
                || thread["isResolved"].as_bool() != Some(resolved)
            {
                return Err("outcome_unknown".into());
            }
            Ok(thread.clone())
        }
        Sent::Rest => {
            if matches!(description.answer, Answer::Stack | Answer::Unstack)
                && !(description.answer == Answer::Unstack && value.is_null())
            {
                stack_shape(&value, args).map_err(|_| "outcome_unknown".to_owned())?;
            }
            Ok(value)
        }
    }
}

fn queue_pr_shape(pr: &Value) -> bool {
    pr["id"].as_str().is_some_and(|id| !id.is_empty())
        && pr["url"].is_string()
        && pr["number"].as_u64().is_some_and(|n| n > 0)
        && pr["isInMergeQueue"].is_boolean()
        && pr["headRefOid"]
            .as_str()
            .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// GraphQL reports application failures in successful HTTP responses. Reuse the
/// REST validation refusal vocabulary, discarding messages and all unknown fields.
/// The vendor's reason is kept in the operator log instead; the reply never
/// carries it.
fn pr_state_response(
    kind: BotAction,
    action: &str,
    login: &str,
    repository: &str,
    value: Value,
    mutation: &str,
) -> Result<Value, String> {
    if value.get("errors").is_some() && value.get("data").is_none_or(Value::is_null) {
        // The refusal below drops the vendor's reason by design; this line is
        // the only place it survives, for the operator only.
        log_graphql_errors(kind, action, login, repository, &value);
        let errors = super::validation::errors(&value.to_string());
        return Err(if errors.is_empty() {
            "vendor_rejected{status: 422}".into()
        } else {
            format!(
                "vendor_rejected{{status: 422, errors: {}}}",
                serde_json::to_string(&errors).expect("validation errors are JSON")
            )
        });
    }
    let pr = &value["data"][mutation]["pullRequest"];
    if value.get("errors").is_some()
        || !pr["isDraft"].is_boolean()
        || !pr["number"].is_u64()
        || !pr["url"].is_string()
    {
        return Err("outcome_unknown".into());
    }
    Ok(pr.clone())
}

fn nothing_sent(row: &Receipt) -> bool {
    row.effects
        .iter()
        .all(|effect| effect.dispatch_attempted_at.is_none() && effect.outcome.is_none())
}

/// Persist only definitive refusals. Temporary failures release the claim while
/// retaining durable progress, so retries cannot repeat successful write legs.
#[allow(clippy::too_many_arguments)]
fn refuse(
    store: &PlexusStore,
    row: &Receipt,
    reply: &mut gates::GateReply,
    nonce: &str,
    claim_owner: &str,
    gate: &'static str,
    failure: taxonomy::Failure,
) -> Value {
    let agent = row.agent_id.clone();
    let code = failure.code;
    reply.gate = gate;
    let typed = serde_json::from_str::<Value>(&code)
        .ok()
        .filter(|value| value.get("detail").is_some());
    let code = typed
        .as_ref()
        .and_then(|value| value["code"].as_str())
        .unwrap_or(&code)
        .to_owned();
    reply.refusal_code = Some(code.clone());
    let durable = store
        .github_receipt(&agent, nonce)
        .ok()
        .flatten()
        .unwrap_or_else(|| row.clone());
    let legs_sent: Vec<_> = durable
        .effects
        .iter()
        .filter(|effect| effect.outcome.is_some())
        .map(|effect| &effect.effect)
        .collect();
    let mut value = json!({"status":"refused", "refusal_code":code});
    if !legs_sent.is_empty() {
        value["legs_sent"] = json!(legs_sent);
    }
    if let Some(typed) = typed {
        value["code"] = typed["code"].clone();
        value["detail"] = typed["detail"].clone();
    }
    if let Some(comment) = durable.saved_comment() {
        value["comment"] = comment.clone();
    }
    if matches!(code.as_str(), moderation::TIES | DELETION_LIMIT_REACHED)
        || (code == "not_present"
            && reply
                .mapped
                .as_ref()
                .is_some_and(|mapped| mapped.description().owner == Owner::Stranger))
    {
        value["transmission"] = json!("not_sent");
    }
    if code == "review_thread_not_own"
        || (matches!(
            code.as_str(),
            issue_labels::NOT_FOUND
                | issue_labels::NOT_READABLE
                | issue_labels::TOO_MANY
                | "issue_edit_not_own"
                | "consent_unavailable"
        ) && nothing_sent(&durable))
    {
        value["transmission"] = json!("not_sent");
    }
    if code == RUN_FROM_A_FORK {
        value["transmission"] = json!("not_sent");
        value["retryable"] = json!(false);
    }
    if code == crate::github::vocabulary::UNSUPPORTED {
        value["code"] = json!(code);
        value["transmission"] = json!("not_sent");
        value["retryable"] = json!(false);
    }
    // The person can still give the permission. So the receipt keeps the writes
    // already done, but not this refusal, and the same nonce may try again.
    let not_given = code == crate::github::credential::PERMISSION_NOT_GIVEN;
    if not_given {
        value["retryable"] = json!(false);
        if nothing_sent(&durable) {
            value["transmission"] = json!("not_sent");
        }
    }
    let release = failure.retryable || not_given;
    if code == STALE_RESIDENCE {
        value["code"] = json!("stale_authority");
        value["dimension"] = json!("residence");
        value["transmission"] = json!("not_sent");
    } else if matches!(code.as_str(), "agent_moved" | "agent_moving") {
        value["code"] = json!(code);
        value["transmission"] = json!("not_sent");
    }
    // The flag mirrors the receipt action taken below, not a table of code
    // names: released claims (including the wait-and-retry `nonce_in_flight`)
    // stay safe to retry with the same nonce, while finished refusals replay
    // that refusal and need a new nonce for a new attempt.
    let retry_same_nonce = code == "nonce_in_flight" || release;
    value["retry_same_nonce"] = json!(retry_same_nonce);
    if code == "nonce_in_flight" {
        // Another worker may still complete the write for this nonce.
        // Keep the receipt pending for a later owner to resume unfinished effects.
    } else if release {
        // These refusals happen before a write is sent or after its
        // outcome is recorded, so no write is in doubt and the claim is
        // released for a same-nonce retry. Writes an earlier leg already
        // completed keep their recorded outcome and are not sent again;
        // the retry resumes at the first unsent leg. If a write may have
        // been sent without a recorded outcome, the release is refused and
        // the claim stays until lease expiry settles it as outcome_unknown.
        receipt_update(
            store.release_github_claim_between_legs(
                &agent,
                nonce,
                claim_owner,
                crate::storage::now_ms(),
            ),
            "release",
            &agent,
            nonce,
        );
    } else {
        receipt_update(
            store.finish_github_facade(
                &agent,
                nonce,
                claim_owner,
                "refused",
                &value,
                Some(&code),
                crate::storage::now_ms(),
            ),
            "finish refusal",
            &agent,
            nonce,
        );
    }
    value
}

/// A claimed receipt is required to enter this code. Pre-dispatch reads lack
/// that claim, so they cannot record that a GitHub mutation was attempted.
pub fn run<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    store: &PlexusStore,
    reply: &mut gates::GateReply,
    nonce: &str,
    claim_owner: &str,
    now: i64,
) -> Value {
    run_with_residence(engine, store, reply, nonce, claim_owner, now, None)
}

pub(super) fn run_with_residence<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    store: &PlexusStore,
    reply: &mut gates::GateReply,
    nonce: &str,
    claim_owner: &str,
    now: i64,
    moved: Option<&MovedBot<'_>>,
) -> Value {
    run_with_clock(
        engine,
        store,
        reply,
        nonce,
        claim_owner,
        now,
        &crate::storage::now_ms,
        moved,
    )
}

/// Exercise pre-read lease boundaries without waiting for wall-clock expiry.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub fn run_with_test_clock<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    store: &PlexusStore,
    reply: &mut gates::GateReply,
    nonce: &str,
    claim_owner: &str,
    now: i64,
    clock: &dyn Fn() -> i64,
) -> Value {
    run_with_clock(engine, store, reply, nonce, claim_owner, now, clock, None)
}

#[allow(clippy::too_many_arguments)]
fn run_with_clock<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    store: &PlexusStore,
    reply: &mut gates::GateReply,
    nonce: &str,
    claim_owner: &str,
    now: i64,
    clock: &dyn Fn() -> i64,
    moved: Option<&MovedBot<'_>>,
) -> Value {
    let Some(Claim::Owned(row)) = reply.claim.as_ref() else {
        return json!({"status":"pending"});
    };
    let row = row.clone();
    let agent = row.agent_id.clone();
    let fail = |reply: &mut gates::GateReply, gate, failure| {
        refuse(store, &row, reply, nonce, claim_owner, gate, failure)
    };
    let fail_read = |reply: &mut gates::GateReply, gate, mut failure: taxonomy::Failure| {
        // A retry that resumes unfinished writes first re-reads GitHub to
        // confirm the bot still owns the issue, comment or pull request. That
        // failed read sent no new write, though earlier writes in this request
        // may already have landed.
        let not_sent = nothing_sent(&row);
        if failure.code == "outcome_unknown" {
            failure.code = "pre_dispatch_read_incomplete{reason: transport_unknown}".into();
            failure.retryable = true;
        } else if not_sent && failure.code != crate::github::vocabulary::UNSUPPORTED {
            failure.retryable = true;
        }
        let mut value = fail(reply, gate, failure);
        if not_sent {
            value["transmission"] = json!("not_sent");
        }
        value
    };
    if let Err(code) = stale(store, reply, &row) {
        return fail(reply, "G8", code.into());
    }
    let Some(mapped) = reply.mapped.as_ref() else {
        return fail(reply, "G8", "store_failure".into());
    };
    let mut mapped = mapped.clone();
    let mut kind = mapped.kind;
    let description = kind.description();
    let Some(handle) = reply.handle.as_ref() else {
        return fail(reply, "G8", "store_failure".into());
    };
    let handle = handle.clone();
    let slug = handle
        .credential_reference
        .strip_prefix("github_app:")
        .unwrap_or("");
    let login =
        crate::github::credential::bot_login(&handle.credential_reference).unwrap_or_default();
    let mut args = mapped.args.clone();
    let mut completed = Vec::new();
    if description.owner == Owner::OwnLastComment {
        let start = now;
        let mut read_error = None;
        let walk = pagination::walk_newest_bot_comment(slug, start, clock, |page| {
            let mut page_args = args.clone();
            page_args["page"] = json!(page.page);
            page_args["per_page"] = json!(page.per_page);
            match read(
                engine,
                reply,
                &row,
                "github.issue_comments.list",
                page_args,
                clock,
                moved,
                ReadPurpose::Ownership,
            ) {
                Ok(value) => Ok(value),
                Err(code) => {
                    read_error = Some(code);
                    Err(WalkError::ReadFailed)
                }
            }
        });
        let walk = match walk {
            Ok(walk) => walk,
            Err(error) => {
                return fail_read(
                    reply,
                    "G8",
                    read_error.unwrap_or_else(|| match error {
                        WalkError::Incomplete => {
                            "pre_dispatch_read_incomplete{reason: page_bound}".into()
                        }
                        WalkError::LeaseExpired => {
                            "pre_dispatch_read_incomplete{reason: lease_expired}".into()
                        }
                        WalkError::InvalidResponse | WalkError::ReadFailed => {
                            "pre_dispatch_read_incomplete{reason: invalid_response}".into()
                        }
                    }),
                )
            }
        };
        let Some(comment) = walk.newest_bot_comment(slug) else {
            return fail(reply, "G8", "not_present".to_string().into());
        };
        let Some(id) = comment["id"].as_u64() else {
            return fail(reply, "G8", "not_present".to_string().into());
        };
        args["comment_id"] = json!(id);
        completed.push("github.issue_comments.list");
    }
    let mut issue_read = None;
    let mut deletion_comment = None;
    let mut stranger = None;
    if description.owner == Owner::OwnPullRequests {
        for number in args["pull_requests"].as_array().expect("validated PR list") {
            let value = match read(
                engine,
                reply,
                &row,
                "github.pull_request.get",
                json!({"owner":args["owner"], "repo":args["repo"], "pull_number":number}),
                clock,
                moved,
                ReadPurpose::Ownership,
            ) {
                Ok(value) => value,
                Err(code) => return fail_read(reply, "G8", code),
            };
            if !owned(&value, &login) {
                return fail(reply, "G8", stack_not_own(&value, number, &login));
            }
        }
        completed.push("github.pull_request.get");
    }
    for &action in description.reads {
        if matches!(action, "github.issue_comments.list" | LABEL_LIST)
            || description.owner == Owner::OwnPullRequests
        {
            continue;
        }
        let read_args = if action == "github.pull_request.queue_state.get" {
            json!({"owner":args["owner"], "repo":args["repo"], "variables":{"owner":args["owner"], "repo":args["repo"], "number":args["pull_number"]}})
        } else if action == "github.review_thread.get" {
            json!({"owner":args["owner"], "repo":args["repo"], "variables":{"threadId":args["thread_id"]}})
        } else if description.owner == Owner::OwnThreadPullRequest {
            // The reviewed thread query has the PR number but not its author.
            // Use the same PR read and ownership check as PR edits and stacks.
            json!({"owner":args["owner"], "repo":args["repo"], "pull_number":args["pull_number"]})
        } else {
            args.clone()
        };
        let value = match read(
            engine,
            reply,
            &row,
            action,
            read_args,
            clock,
            moved,
            ReadPurpose::Ownership,
        ) {
            Ok(value) => value,
            Err(code)
                if matches!(
                    description.owner,
                    Owner::OwnIssue | Owner::IssueInRepository
                ) && code.code == moderation::NOT_FOUND =>
            {
                return fail_read(reply, "G8", "not_present".into());
            }
            Err(code)
                if description.owner == Owner::Stranger && code.code == moderation::NOT_FOUND =>
            {
                if action == COLLABORATOR_PERMISSION {
                    return fail(
                        reply,
                        "G8",
                        moderation::author_has_ties(
                            &args["comment_id"],
                            stranger.as_ref().expect("comment checked first"),
                        ),
                    );
                }
                return fail(reply, "G8", "not_present".into());
            }
            Err(code) => return fail_read(reply, "G8", code),
        };
        completed.push(action);
        let value = if matches!(description.sent, Sent::MergeQueue { .. }) {
            let repository = format!(
                "{}/{}",
                args["owner"].as_str().unwrap_or(""),
                args["repo"].as_str().unwrap_or("")
            );
            if let Err(code) = graphql_errors(kind, action, &login, &repository, &value) {
                return fail_read(reply, "G8", code.into());
            }
            let mut pr = value["data"]["repository"]["pullRequest"].clone();
            if !queue_pr_shape(&pr)
                || pr["number"] != args["pull_number"]
                || !matches!(pr["state"].as_str(), Some("OPEN" | "CLOSED" | "MERGED"))
            {
                return fail_read(
                    reply,
                    "G8",
                    "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                );
            }
            // Normalize GraphQL's Actor to the shared REST ownership predicate.
            // GraphQL names a GitHub App's bot by its bare slug (`aft-alfonso`),
            // while REST and the bot login that `owned` compares against use the
            // account login (`aft-alfonso[bot]`). Only a `Bot` actor gets the suffix, so a
            // user account with the same name still fails the type check.
            let kind = pr["author"]["__typename"].clone();
            let author = pr["author"]["login"].as_str().map(|login| {
                if kind == "Bot" && !login.ends_with("[bot]") {
                    format!("{login}[bot]")
                } else {
                    login.to_owned()
                }
            });
            pr["user"] = json!({"login":author, "type":kind});
            pr
        } else {
            value
        };
        if action == "github.review_thread.get" {
            let repository = format!(
                "{}/{}",
                args["owner"].as_str().unwrap_or(""),
                args["repo"].as_str().unwrap_or("")
            );
            if let Err(code) = graphql_errors(kind, description.write, &login, &repository, &value)
            {
                return fail_read(reply, "G8", code.into());
            }
            let node = &value["data"]["node"];
            let Some(repository) = node
                .pointer("/pullRequest/repository/nameWithOwner")
                .and_then(Value::as_str)
            else {
                return fail(reply, "G8", "not_present".into());
            };
            if node["id"] != args["thread_id"] {
                return fail(reply, "G8", "not_present".into());
            }
            let expected = format!(
                "{}/{}",
                args["owner"].as_str().unwrap_or(""),
                args["repo"].as_str().unwrap_or("")
            );
            if !repository.eq_ignore_ascii_case(&expected) {
                return fail(reply, "G8", "agent_repository_conflict".into());
            }
            if description.owner == Owner::OwnThreadPullRequest {
                let Some(number) = node["pullRequest"]["number"].as_u64().filter(|n| *n > 0) else {
                    return fail_read(
                        reply,
                        "G8",
                        "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                    );
                };
                args["pull_number"] = json!(number);
            }
        }
        if action == "github.actions.job.get" {
            let Some(run_id) = run_of_job(&value, &args) else {
                return fail_read(
                    reply,
                    "G8",
                    "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                );
            };
            args["run_id"] = json!(run_id);
        }
        if action == "github.actions.run.get" && !run_is_from_repository(&value, &args) {
            return fail(
                reply,
                "G8",
                json!({"code":RUN_FROM_A_FORK, "detail":{
                    "message":"This run's code comes from a fork, so a bot can't repeat it. A person has to repeat it on GitHub."
                }}).to_string().into(),
            );
        }
        match description.owner {
            Owner::Anybody | Owner::OwnPullRequests | Owner::ThreadInRepository => {}
            Owner::Stranger => {
                if action == COLLABORATOR_PERMISSION {
                    if !moderation::no_repo_role(&value) {
                        return fail(
                            reply,
                            "G8",
                            moderation::author_has_ties(
                                &args["comment_id"],
                                stranger.as_ref().expect("comment checked first"),
                            ),
                        );
                    }
                } else {
                    let Some(author) = moderation::stranger_login(&value) else {
                        return fail(
                            reply,
                            "G8",
                            moderation::author_has_ties(&args["comment_id"], &value),
                        );
                    };
                    let Some(saved) = moderation::snapshot(&value, &args["comment_id"]) else {
                        return fail_read(
                            reply,
                            "G8",
                            "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                        );
                    };
                    args["username"] = json!(author);
                    deletion_comment = Some(saved);
                    stranger = Some(value.clone());
                }
            }
            Owner::OwnThreadPullRequest => {
                if action == "github.pull_request.get" && !owned(&value, &login) {
                    let number = &args["pull_number"];
                    let author = value["user"]["login"].as_str().unwrap_or("unknown");
                    return fail(
                        reply,
                        "G8",
                        json!({"code":"review_thread_not_own", "detail":{
                            "number":number, "author_login":author,
                            "message":format!("'{}' works only on pull requests this repository's bot opened ({login}); #{number} was opened by {author}. Reply to the finding as the bot, then resolve the thread as the operator.", description.command)
                        }}).to_string().into(),
                    );
                }
            }
            Owner::OwnStackPullRequests => {
                if let Err(code) = stack_shape(&value, &args) {
                    if code == "pre_dispatch_read_incomplete{reason: invalid_response}" {
                        return fail_read(reply, "G8", code.into());
                    }
                    return fail(reply, "G8", code.into());
                }
                if let Some(pr) = value["pull_requests"]
                    .as_array()
                    .expect("validated stack")
                    .iter()
                    .find(|pr| !owned(pr, &login))
                {
                    return fail(reply, "G8", stack_not_own(pr, &pr["number"], &login));
                }
            }
            Owner::OwnPullRequest => {
                if !owned(&value, &login) {
                    if matches!(description.sent, Sent::PullRequestState { .. }) {
                        return fail(reply, "G8", "pr_edit_not_own".into());
                    }
                    let message = PR_EDIT_NOT_OWN_MESSAGE
                        .replace("{remedy}", pr_not_own_remedy(description.sent))
                        .replace("{verb}", description.command)
                        .replace("{bot}", &login)
                        .replace("{number}", &args["pull_number"].to_string())
                        .replace(
                            "{author}",
                            value["user"]["login"].as_str().unwrap_or("unknown"),
                        );
                    return fail(
                        reply,
                        "G8",
                        json!({"code":"pr_edit_not_own", "detail":{"message":message}})
                            .to_string()
                            .into(),
                    );
                }
            }
            Owner::OwnLastComment | Owner::OwnComment => {
                if description.owner == Owner::OwnLastComment && value["id"] != args["comment_id"] {
                    return fail(reply, "G8", "not_present".into());
                }
                if !owned(&value, &login) {
                    let author = value
                        .pointer("/user/login")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    return fail(reply, "G8", format!("comment_author_mismatch{{expected_login: {login}, actual_login: {author}}}").into());
                }
            }
            Owner::OwnIssue | Owner::IssueInRepository => {}
        }
        if let Sent::MergeQueue { queued, .. } = description.sent {
            if value["state"] != "OPEN" {
                return fail(reply, "G8", "pull_request_not_open".into());
            }
            if queued {
                let expected = args["expected_head_sha"]
                    .as_str()
                    .expect("validated head SHA");
                let actual = value["headRefOid"].as_str().expect("validated PR head");
                if !actual.eq_ignore_ascii_case(expected) {
                    return fail(reply, "G8", json!({"code":"pull_request_head_moved", "detail":{"expected_head_sha":expected, "actual_head_sha":actual}}).to_string().into());
                }
            }
            issue_read = Some(value.clone());
        }
        if action == "github.issue.get" || action == "github.pull_request.get" {
            issue_read = Some(value.clone());
        }
    }
    if let Err(code) = stale(store, reply, &row) {
        return fail(reply, "G9", code.into());
    }
    let mut switched = None;
    let mut label_legs = None;
    if matches!(
        description.owner,
        Owner::OwnIssue | Owner::IssueInRepository
    ) {
        let issue = issue_read.as_ref().expect("issue edit reads the issue");
        let own = owned(issue, &login);
        let labels_only = !own && mapped.labels_only();
        let refuse_owner = || issue_not_own(issue, &args["issue_number"], &login, labels_only);
        if kind == BotAction::IssueLabel || !own {
            if issue_labels::is_pull_request(issue)
                || own
                || !mapped.labels_only()
                || (kind != BotAction::IssueLabel && !nothing_sent(&row))
            {
                return fail(reply, "G8", refuse_owner());
            }
            if issue_labels::count_names(&args) > issue_labels::MAX_NAMES {
                return fail(reply, "G8", issue_labels::too_many_names());
            }
            if issue["user"]["login"].as_str().is_none_or(str::is_empty)
                || !issue["user"]["type"].is_string()
            {
                return fail_read(
                    reply,
                    "G8",
                    "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                );
            }
            let description = BotAction::IssueLabel.description();
            let binding = crate::github::vocabulary::check(
                description.name,
                None,
                description
                    .reads
                    .iter()
                    .copied()
                    .chain(description.writes.iter().map(|leg| leg.action)),
            );
            let Ok(binding) = binding else {
                return fail(reply, "G8", refuse_owner());
            };
            let promote = kind != BotAction::IssueLabel;
            mapped.kind = BotAction::IssueLabel;
            let mut legs = effects::plan(&mapped);
            let mut baseline = None;
            if promote {
                let repository = mapped.canonical["repository"]
                    .as_str()
                    .expect("mapped repository");
                let mut authority = match gates::GateStore::authority(
                    store,
                    &handle,
                    &reply.caller_principal,
                    &agent,
                    &mapped,
                    repository,
                ) {
                    Ok(authority) => authority,
                    Err(code) if code == "request_kind_unmapped" => {
                        return fail(reply, "G8", refuse_owner())
                    }
                    Err(code) => return fail(reply, "G8", code.into()),
                };
                if !authority.module_grant || !authority.agent_grant || !authority.pair_allowed {
                    let layer = if authority.module_grant {
                        crate::grant_refusal::Layer::Agent
                    } else {
                        crate::grant_refusal::Layer::Module
                    };
                    let grantee = if authority.module_grant {
                        &agent
                    } else {
                        &reply.caller_principal
                    };
                    let cause = gates::GateStore::grant_cause(
                        store,
                        &handle,
                        &reply.caller_principal,
                        &agent,
                        &mapped,
                        layer,
                    );
                    return fail(
                        reply,
                        "G8",
                        crate::grant_refusal::GrantRefusal::new(
                            crate::grant_refusal::GrantTarget::new(
                                layer,
                                grantee,
                                "github",
                                Some(&handle.connection_id),
                                description.write,
                            ),
                            cause,
                        )
                        .wire()
                        .to_string()
                        .into(),
                    );
                }
                match authority.baseline["composed_effect"].as_str() {
                    Some("allow") => {}
                    Some("block") => {
                        let source = if authority.module_effect == "block" {
                            "module"
                        } else {
                            "agent"
                        };
                        return fail(
                            reply,
                            "G8",
                            format!("policy_blocked{{source: {source}}}").into(),
                        );
                    }
                    Some("ask_first") => return fail(reply, "G8", "consent_unavailable".into()),
                    _ => return fail(reply, "G8", "store_failure".into()),
                }
                if let Some(moved) = moved {
                    authority.baseline["residence"] = moved.residence();
                }
                WritePlan::pin_issue_label(&mut authority.baseline);
                baseline = Some(authority.baseline);
            }
            reply.action_binding = Some(binding);
            let settled = if promote { &[][..] } else { &row.effects };
            if let Err(failure) = issue_labels::resolve(&args, issue, &mut legs, settled, |page| {
                read(
                    engine,
                    reply,
                    &row,
                    LABEL_LIST,
                    page,
                    clock,
                    moved,
                    ReadPurpose::LabelList,
                )
            }) {
                return if failure.code == crate::github::vocabulary::UNSUPPORTED {
                    fail(reply, "G8", refuse_owner())
                } else if issue_labels::terminal_lookup_failure(&failure) {
                    fail(reply, "G8", failure)
                } else {
                    fail_read(reply, "G8", failure)
                };
            }
            if let Err(code) = stale(store, reply, &row) {
                return fail(reply, "G9", code.into());
            }
            if let Some(baseline) = baseline {
                let effects = effects::receipt_effects(&legs);
                // Older versions still check the immutable issue author before
                // a write, but may misreport an unanswered mutation as unsent.
                match store.switch_github_issue_label_plan(
                    &row,
                    claim_owner,
                    &baseline,
                    &effects,
                    clock(),
                ) {
                    Ok(true) => {}
                    Ok(false) => return fail(reply, "G9", "nonce_in_flight".into()),
                    Err(_) => return fail(reply, "G9", "store_failure".into()),
                }
                let mut updated = row.clone();
                updated.authority_baseline = baseline;
                updated.effects = effects;
                updated.action_request_id = None;
                switched = Some(updated);
            }
            reply.action = description.write.into();
            reply.mapped = Some(mapped.clone());
            kind = BotAction::IssueLabel;
            completed.push(LABEL_LIST);
            label_legs = Some(legs);
        }
    }
    let row = switched.as_ref().unwrap_or(&row);
    let description = kind.description();
    if switched.is_some() {
        if let Err(code) = stale(store, reply, row) {
            return fail(reply, "G9", code.into());
        }
    }
    let proof = effects::OwnershipProof::new(kind, completed);
    let mut legs = label_legs.unwrap_or_else(|| effects::plan(&mapped));
    let never_attempted = row
        .effects
        .iter()
        .all(|effect| effect.dispatch_attempted_at.is_none());
    // Keep repository keys for the connection's resource filters. GitHub gets
    // only the variables and the catalog's fixed GraphQL document.
    let graphql_args =
        |variables| json!({"owner":args["owner"], "repo":args["repo"], "variables":variables});
    match description.sent {
        Sent::Rest | Sent::Run | Sent::IssueLabels => {}
        Sent::MergeQueue { queued, .. } => {
            let pr = issue_read.as_ref().expect("queue read completed");
            if pr["isInMergeQueue"].as_bool() == Some(queued) && never_attempted {
                legs.clear();
            } else {
                let mut variables = json!({"pullRequestId":pr["id"]});
                if queued {
                    variables["expectedHeadOid"] = args["expected_head_sha"].clone();
                }
                legs[0].1 = graphql_args(variables);
            }
        }
        Sent::ReviewThread { .. } => {
            legs[0].1 = graphql_args(json!({"threadId":args["thread_id"]}));
        }
        Sent::PullRequestState {
            draft: expected, ..
        } => {
            let pr = issue_read.as_ref().unwrap_or(&Value::Null);
            let (Some(draft), Some(node_id)) = (
                pr["draft"].as_bool(),
                pr["node_id"].as_str().filter(|id| !id.is_empty()),
            ) else {
                return fail_read(
                    reply,
                    "G9",
                    "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                );
            };
            if !pr["number"].is_u64() || !pr["html_url"].is_string() {
                return fail_read(
                    reply,
                    "G9",
                    "pre_dispatch_read_incomplete{reason: invalid_response}".into(),
                );
            }
            if draft == expected && never_attempted {
                legs.clear();
            } else {
                legs[0].1 = graphql_args(json!({"pullRequestId":node_id}));
            }
        }
    }
    if description.owner == Owner::OwnLastComment {
        for (_, leg) in &mut legs {
            leg["comment_id"] = args["comment_id"].clone();
        }
    }
    // Each write's GitHub response, kept to build the caller's result. A leg an
    // earlier owner of this receipt already finished contributes the response
    // recorded on its effect.
    let mut responses: Vec<(&str, Value)> = Vec::new();
    for (index, (leg, args)) in legs.into_iter().enumerate() {
        let action = leg.action;
        if let Some(outcome) = row
            .effects
            .get(index)
            .and_then(|effect| effect.outcome.as_ref())
        {
            responses.push((
                action,
                outcome.get("__plexus_response").unwrap_or(outcome).clone(),
            ));
            continue;
        }
        if kind == BotAction::IssueLabel
            && args["variables"]["labelIds"]
                .as_array()
                .is_some_and(Vec::is_empty)
        {
            continue;
        }
        let args = match leg_args(engine, &handle, action, &args, "G10") {
            Ok(args) => args,
            Err(code) => return fail(reply, "G10", code.into()),
        };
        // Local requests re-read their session scope. A moved agent has no
        // such local scope: its residence is checked instead before sending.
        // A caller-supplied run scope remains an additional precondition.
        let mut run_deadline_ms = None;
        if let Some(scope) = reply.scope.clone() {
            if moved.is_none() {
                let answer = engine.describe_scope(&scope.owner, &scope.scope_ref);
                if let Err(code) = crate::scope::recheck_call_scope(&scope, answer.as_ref()) {
                    if let Err(error) = &answer {
                        tracing::warn!(
                            target: "governance",
                            request_id = %reply.request_id,
                            error = %error.0,
                            "scope read for bot_request failed"
                        );
                    }
                    return stop_for_scope(
                        store,
                        reply,
                        &agent,
                        nonce,
                        claim_owner,
                        now,
                        code,
                        "route",
                        &responses,
                    );
                }
            }
            if let Some(run_scope) = reply.run_scope.as_ref() {
                let answer = engine.describe_scope(&run_scope.owner, &run_scope.scope_ref);
                if let Err(code) =
                    run_scope.recheck(&scope, answer.as_ref(), crate::storage::now_ms())
                {
                    return stop_for_scope(
                        store,
                        reply,
                        &agent,
                        nonce,
                        claim_owner,
                        now,
                        code,
                        "run",
                        &responses,
                    );
                }
                run_deadline_ms = answer.ok().and_then(|described| described.expires_at_ms);
            }
        }
        let response_args = args.clone();
        let request =
            AuthorizationRequest::new(&reply.caller_principal, &handle.connection_id, action, args)
                .with_bound_agent(&row.agent_id, &handle.app_handle_id);
        let request = with_reply_scope(request, reply);
        let request = facade_origin::receipt_request(
            request,
            approval(row),
            ReceiptClaim {
                agent_id: row.agent_id.clone(),
                request_nonce: nonce.into(),
                claim_owner: claim_owner.into(),
                effect_index: index,
                deletion_comment: deletion_comment.clone(),
            },
            proof.clone(),
        );
        if let Err(failure) = check_residence(moved, row) {
            return fail(reply, "G10", failure);
        }
        let reservation = match engine.authorize(request) {
            Ok(reservation) => reservation,
            Err(denial) => return fail(reply, "G10", taxonomy::denied(&denial, "G10")),
        };
        let repository = mapped.canonical["repository"]
            .as_str()
            .expect("mapped request has repository");
        let dispatch = engine.revalidate_and_dispatch_github_leg(
            &reservation,
            &agent,
            &handle.app_handle_id,
            repository,
            run_deadline_ms,
            reply.action_binding.as_ref(),
        );
        if matches!(
            dispatch.outcome,
            crate::governance::TransportOutcome::NotSent { .. }
                | crate::governance::TransportOutcome::VendorFailed { .. }
        ) {
            receipt_update(
                store.clear_github_dispatch(
                    &agent,
                    nonce,
                    claim_owner,
                    index,
                    &reservation.request_id,
                    crate::storage::now_ms(),
                ),
                "clear unsent dispatch",
                &agent,
                nonce,
            );
        }
        if run_deadline_ms.is_some()
            && matches!(&dispatch.outcome, crate::governance::TransportOutcome::NotSent { code, .. } if code == crate::scope::SCOPE_ENDED)
        {
            return stop_for_scope(
                store,
                reply,
                &agent,
                nonce,
                claim_owner,
                now,
                crate::scope::SCOPE_ENDED,
                "run",
                &responses,
            );
        }
        let write_outcome = taxonomy::dispatched(dispatch).and_then(|value| {
            write_response(kind, action, &login, repository, value, &response_args)
                .map_err(taxonomy::Failure::from)
        });
        let mark_unknown = || {
            receipt_update(
                store.mark_github_outcome_unknown(
                    &agent,
                    nonce,
                    claim_owner,
                    crate::storage::now_ms(),
                ),
                "mark outcome_unknown",
                &agent,
                nonce,
            );
            let mut outcome = json!({"status":"outcome_unknown"});
            if kind == BotAction::IssueLabel && !responses.is_empty() {
                outcome["legs_sent"] = json!(responses
                    .iter()
                    .map(|(action, _)| action)
                    .collect::<Vec<_>>());
            }
            if let Some(comment) = &deletion_comment {
                outcome["comment"] = comment.clone();
            }
            outcome
        };
        let (value, confirmed) = match write_outcome {
            Ok(value) => (value, false),
            Err(code) if code.code == "outcome_unknown" => {
                // Keep the claim and dispatch marker until the read decides
                // the effect. The terminal unknown state cannot be reopened.
                let observed = leg
                    .looked_up
                    .and_then(|lookup| read_back::Target::for_write(lookup, &mapped.args))
                    .and_then(|target| {
                        let current = read(
                            engine,
                            reply,
                            row,
                            target.action,
                            target.args.clone(),
                            clock,
                            moved,
                            ReadPurpose::ReadBack {
                                run_deadline_ms,
                                use_action_binding: target.is_comment_deletion()
                                    || kind == BotAction::IssueLabel,
                            },
                        );
                        match current {
                            Ok(current) => target.observe(&response_args, current),
                            Err(failure)
                                if target.is_comment_deletion()
                                    && failure.code == moderation::NOT_FOUND =>
                            {
                                Some(read_back::Observation::Confirmed(Value::Null))
                            }
                            Err(_) => None,
                        }
                    });
                match observed {
                    Some(read_back::Observation::Confirmed(value)) => (value, true),
                    Some(read_back::Observation::NotObserved) => {
                        match store.release_github_claim_after_read_back(
                            &agent,
                            nonce,
                            claim_owner,
                            index,
                            &reservation.request_id,
                            crate::storage::now_ms(),
                        ) {
                            Ok(true) => {
                                let mut outcome = state_not_observed(reply, &responses);
                                if let Some(comment) = &deletion_comment {
                                    outcome["comment"] = comment.clone();
                                }
                                return outcome;
                            }
                            result => {
                                receipt_update(result, "release after read-back", &agent, nonce)
                            }
                        }
                        return mark_unknown();
                    }
                    None => return mark_unknown(),
                }
            }
            Err(code) => return fail(reply, "G10", code),
        };
        let durable_value = if description.answer == Answer::IssueEdit {
            json!({"__plexus_response":value,"__plexus_issue_read":issue_read})
        } else if description.answer == Answer::Unstack && value.is_null() {
            // An empty response means the stack dissolved, not that
            // the effect was left unfinished.
            json!({"__plexus_response":null})
        } else {
            value.clone()
        };
        if store
            .finish_github_effect(
                &agent,
                nonce,
                claim_owner,
                index,
                &durable_value,
                crate::storage::now_ms(),
            )
            .ok()
            != Some(true)
        {
            tracing::error!(
                target: "storage",
                agent_id = %agent,
                %nonce,
                effect = index,
                "GitHub effect persistence failed"
            );
            reply.gate = "G10";
            return mark_unknown();
        }
        if confirmed {
            reply.confirmed_write_request_id = Some(reservation.request_id);
        }
        responses.push((action, value));
    }
    // The projection is stored as the receipt's outcome, so a same-nonce replay
    // returns exactly this reply without contacting GitHub again.
    let result = json!({
        "status":"completed",
        "result": projection(kind, &responses, issue_read.as_ref(), deletion_comment.as_ref()),
    });
    if store
        .finish_github_facade(
            &agent,
            nonce,
            claim_owner,
            "completed",
            &result,
            None,
            crate::storage::now_ms(),
        )
        .ok()
        != Some(true)
    {
        // GitHub responses for every write leg are stored on the receipt's effects.
        // Replay rebuilds the completed result from those responses, skipping dispatch.
        tracing::error!(
            target: "storage",
            agent_id = %agent,
            %nonce,
            "GitHub completion persistence failed; all effects are durable"
        );
    }
    reply.gate = "G10";
    result
}

fn state_not_observed(reply: &mut gates::GateReply, responses: &[(&str, Value)]) -> Value {
    let code = read_back::STATE_NOT_OBSERVED;
    reply.gate = "G10";
    reply.refusal_code = Some(code.into());
    let mut result = json!({
        "status":"refused", "refusal_code":code, "retry_same_nonce":true,
        // The gh shim repeats the call on `retry_same_nonce` and shows this
        // sentence only if the repeats don't settle it.
        "detail":{"message":"GitHub didn't show the change yet. It may still happen. Check GitHub before you run the command again."}
    });
    if !responses.is_empty() {
        result["legs_sent"] = json!(responses
            .iter()
            .map(|(action, _)| action)
            .collect::<Vec<_>>());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A GraphQL `errors` reply exercising every operator-log scrubber: a
    /// plain vendor sentence, a credential-shaped word, a signed URL, an
    /// overlong message, and one entry more than a single line carries.
    fn erroneous() -> Value {
        json!({"errors": [
            {"type": "FORBIDDEN", "path": ["mutation"],
             "message": "actor cannot resolve this thread"},
            {"type": "NOT_FOUND", "path": ["data", "node"],
             "message": "node vanished"},
            {"type": "CUSTOM", "path": ["viewer"],
             "message": "leaked ghp_abcdefghijklmnopqrstuvwxyz0123456789 in transit"},
            {"type": "RATE_LIMITED", "path": ["cost"],
             "message": "see https://files.example/blob?sig=SIGNED-URL-SECRET&se=2026 for detail"},
            {"type": "LONG", "path": ["up"], "message": "m".repeat(500)},
            {"type": "EXTRA", "path": ["sixth"],
             "message": "beyond the per-line cap"},
        ]})
    }

    /// A GraphQL error refusal keeps its closed-vocabulary reply while the
    /// vendor's reason reaches the operator log scrubbed of secrets.
    #[test]
    fn graphql_errors_log_type_path_and_message_and_keep_the_refusal() {
        const TEST: &str = "github::facade::vendor_band::tests::graphql_errors_log_type_path_and_message_and_keep_the_refusal";
        if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_some() {
            crate::test_logging::init_child();
            // GraphQL-shaped entries match no REST validation code, so the
            // reply is the bare refusal while the reason goes to the log.
            assert_eq!(
                graphql_errors(
                    BotAction::ResolveThread,
                    "graphql resolvereviewthread",
                    "app-fixture[bot]",
                    "org/repo",
                    &erroneous()
                )
                .unwrap_err(),
                "vendor_rejected{status: 422}"
            );
            return;
        }
        let output = crate::test_http::bounded::child_test_output(
            TEST,
            &[("PLEXUS_LOG_STDERR_CHILD", "1")],
            "graphql diagnostic child",
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("github GraphQL errors refused"))
            .collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        let line = lines[0];
        for expected in [
            "kind=resolve_thread",
            "action=\"graphql resolvereviewthread\"",
            "bot=\"app-fixture[bot]\"",
            "repository=org/repo",
            "type=FORBIDDEN",
            "path=mutation",
            "actor cannot resolve this thread",
            "type=NOT_FOUND",
            "path=data.node",
            "type=CUSTOM",
            "[redacted]",
            "type=RATE_LIMITED",
            "https://files.example/blob?[redacted]",
        ] {
            assert!(line.contains(expected), "{expected} missing: {line}");
        }
        for absent in [
            "ghp_",
            "SIGNED-URL-SECRET",
            "sig=",
            "beyond the per-line cap",
            &"m".repeat(301),
        ] {
            assert!(!line.contains(absent), "{absent} leaked: {line}");
        }
        assert!(
            line.contains(&"m".repeat(300)),
            "the overlong message is cut, not dropped: {line}"
        );
        let parsed = cortexkit_log::parse_line(line).expect("fleet log line");
        assert_eq!(parsed.level, cortexkit_log::ParsedLevel::Warn);
        assert_eq!(parsed.logger, "plexus.governance");
    }
}
