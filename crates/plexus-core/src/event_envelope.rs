//! Insert-time normalization for the immutable GitHub v2 fetch body.

use crate::actor_attribution::{ActorAttribution, ActorUnknown, ActorUnknownCode};
use crate::event_key::*;
use serde_json::{json, Value};

/// Metadata available without changing the legacy vendor payload or making reads.
#[derive(Debug, Clone, Default)]
pub struct EnvelopeContext {
    pub source: EnvelopeSource,
    /// The identified comment object from the webhook or the poller's existing read.
    pub comment: Option<Value>,
    /// Who started the workflow run a CI job belongs to, and from where. A
    /// stored job object does not carry these values, so the inserter passes
    /// them from the job's run: the poller from the run it read just before the
    /// jobs, the relay from its in-memory cache of `workflow_run` webhooks.
    /// `None` puts nulls in the job envelope. CI-run envelopes ignore this and
    /// read the run object they are built from.
    pub ci_run: Option<CiRunAttribution>,
}

/// Run-level values a `ci_job` v2 envelope takes from the job's workflow run.
/// The first four are also on every `ci_run` envelope, read from the run
/// itself. `None` becomes JSON `null`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiRunAttribution {
    /// `actor.login`: who pushed the commit or opened the change.
    pub actor: Option<String>,
    /// `triggering_actor.login`: who started this run attempt. Kept separate
    /// from `actor`; a re-run changes this one only.
    pub triggering_actor: Option<String>,
    /// The run's `event`, such as `push` or `pull_request`.
    pub event: Option<String>,
    /// Whether the run's head repository differs from its base repository,
    /// compared ASCII case-insensitively. `None` when either name is missing.
    pub head_repo_is_fork: Option<bool>,
    /// The run's `created_at`, exactly as GitHub sent it. GitHub can leave a
    /// run unfinished for weeks and then end it, so a job's own times can be
    /// recent while its run is old; this lets a reader see the run's age. A job
    /// object does not carry it. A `ci_run` envelope reads `created_at` from
    /// the run directly and does not use this value.
    pub run_created_at: Option<String>,
}

impl CiRunAttribution {
    /// Read the values from a GitHub workflow-run object, as returned by the
    /// REST API and carried in `workflow_run` webhooks. Missing, empty or
    /// non-string values become `None`; there is no fallback between fields.
    pub fn from_run(run: &Value) -> Self {
        let text = |pointer: &str| {
            run.pointer(pointer)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let head = text("/head_repository/full_name");
        let base = text("/repository/full_name");
        Self {
            actor: text("/actor/login"),
            triggering_actor: text("/triggering_actor/login"),
            event: text("/event"),
            head_repo_is_fork: head
                .zip(base)
                .map(|(head, base)| !head.eq_ignore_ascii_case(&base)),
            run_created_at: text("/created_at"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub enum EnvelopeSource {
    #[default]
    Poll,
    Webhook(Option<String>),
}

fn at_creation(item: &Value) -> bool {
    item["created_at"].is_string() && item["created_at"] == item["updated_at"]
}

pub(crate) fn item_closed_in_update(event_name: &str, item: &Value) -> bool {
    if !matches!(event_name, GITHUB_ISSUE_CHANGED | GITHUB_PR_CHANGED)
        || at_creation(item)
        || !item["state"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
    {
        return false;
    }

    // Closed items keep their closed_at on later edits. It identifies a close
    // only when it falls in the same second as updated_at.
    let vendor_second = |field: &str| {
        item[field]
            .as_str()
            .and_then(crate::poller::iso8601::parse_to_millis)
            .map(|ms| ms.div_euclid(1_000))
    };
    matches!((vendor_second("closed_at"), vendor_second("updated_at")),
        (Some(closed), Some(updated)) if closed == updated)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn envelope(
    event_key: &str,
    event_name: &str,
    repo: &str,
    item: &Value,
    actor: &ActorAttribution,
    context: &EnvelopeContext,
    observed_at_ms: i64,
    bound_credential_reference: Option<&str>,
    state_change: Option<&'static str>,
) -> Result<String, EventKeyError> {
    // Review and dequeue notices start at v1 with a normalized body, unlike the legacy
    // events whose v1 body is the vendor object. Do not reshape that body.
    if is_normalized_notice(event_name) {
        return canonical_text(item);
    }
    let event_kind = GithubEventKind::parse(event_name)?;
    let at_creation = at_creation(item);
    let is_issue_or_pr = matches!(
        event_kind,
        GithubEventKind::Issue | GithubEventKind::PullRequest
    );
    let action = match &context.source {
        // The first same-second delivery owns the body, but its action may be
        // generic even when the item was closed in that second.
        _ if state_change.is_some() => json!(state_change),
        // GitHub can send a default status change before the opening webhook.
        // Same-second deliveries share an event key and the first body wins, so
        // label the new item as opened just as polling does.
        EnvelopeSource::Webhook(_) if at_creation && is_issue_or_pr => json!("opened"),
        EnvelopeSource::Webhook(action) => json!(action),
        EnvelopeSource::Poll if matches!(event_kind, GithubEventKind::Release) => {
            json!("published")
        }
        EnvelopeSource::Poll if at_creation => json!("opened"),
        EnvelopeSource::Poll => json!("updated"),
    };
    let mut body = json!({"event_key":event_key,"kind":event_kind.as_str(),"repo":repo.to_ascii_lowercase(),
        "action":action,"actor_logins":null,"actor_unknown":null,
        "observed_at":crate::poller::iso8601::format_millis(observed_at_ms)});
    let fields: &[(&str, &str)] = match event_kind {
        GithubEventKind::Issue | GithubEventKind::PullRequest => &[
            ("number", "number"),
            ("title", "title"),
            ("updated_at", "updated_at"),
        ],
        GithubEventKind::CiJob | GithubEventKind::CiRun => &[
            ("id", "id"),
            ("name", "name"),
            ("conclusion", "conclusion"),
            ("status", "status"),
            ("head_branch", "head_branch"),
            ("head_sha", "head_sha"),
            ("url", "html_url"),
            ("run_id", "run_id"),
            ("run_attempt", "run_attempt"),
            ("completed_at", "completed_at"),
        ],
        GithubEventKind::Release => &[
            ("id", "id"),
            ("tag", "tag_name"),
            ("name", "name"),
            ("url", "html_url"),
            ("published_at", "published_at"),
        ],
    };
    for &(target, source) in fields {
        body[target] = item[source].clone();
    }
    if matches!(event_kind, GithubEventKind::CiRun) {
        body["run_id"] = item["id"].clone();
        body["workflow_id"] = item["workflow_id"].clone();
        body["workflow_path"] = item["path"].clone();
        // Workflow runs lack completed_at; updated_at is their completion time
        // only once GitHub marks the run completed. Jobs use their own field.
        body["completed_at"] = if item["status"] == "completed" {
            item["updated_at"].clone()
        } else {
            Value::Null
        };
        // GitHub can leave a run unfinished for weeks and then end it, giving
        // it a fresh completion time. The run's own creation and start times
        // let a reader recognise such a run as old. Copied verbatim.
        body["created_at"] = timestamp_text(&item["created_at"]);
        body["run_started_at"] = timestamp_text(&item["run_started_at"]);
    }
    if matches!(event_kind, GithubEventKind::CiRun | GithubEventKind::CiJob) {
        let ci = if matches!(event_kind, GithubEventKind::CiRun) {
            CiRunAttribution::from_run(item)
        } else {
            context.ci_run.clone().unwrap_or_default()
        };
        body["actor"] = json!(ci.actor);
        body["triggering_actor"] = json!(ci.triggering_actor);
        body["event"] = json!(ci.event);
        body["head_repo_is_fork"] = json!(ci.head_repo_is_fork);
        if matches!(event_kind, GithubEventKind::CiJob) {
            // A job of a run that GitHub ended weeks late can itself look
            // recent; its run's creation time shows how old the run is.
            body["run_created_at"] = json!(ci.run_created_at);
        }
    }
    if matches!(event_kind, GithubEventKind::CiJob) {
        body["workflow_name"] = item["workflow_name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .map(|name| json!(name))
            .unwrap_or(Value::Null);
        body["runner_name"] = item["runner_name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .map(|name| json!(name))
            .unwrap_or(Value::Null);
        body["steps_run"] = json!(item["steps"]
            .as_array()
            .map(|steps| steps
                .iter()
                .filter(|step| step["conclusion"].as_str().is_some())
                .count())
            .unwrap_or_default());
        body["started_at"] = timestamp_text(&item["started_at"]);
        for field in ["run_id", "run_attempt", "head_branch"] {
            if body[field].is_null() {
                body[field] = item["run"][field].clone();
            }
        }
    }
    if is_issue_or_pr {
        body["state"] = item["state"]
            .as_str()
            .map(|state| json!(state.to_lowercase()))
            .unwrap_or(Value::Null);
        body["url"] = item["html_url"]
            .as_str()
            .map(|url| json!(url))
            .unwrap_or_else(|| {
                item["number"]
                    .as_u64()
                    .map(|number| {
                        json!(format!(
                            "https://github.com/{}/{}/{number}",
                            repo.to_ascii_lowercase(),
                            if matches!(event_kind, GithubEventKind::Issue) {
                                "issues"
                            } else {
                                "pull"
                            }
                        ))
                    })
                    .unwrap_or(Value::Null)
            });
        let author = item_author(item);
        body["author"] = author["login"].clone();
        body["author_is_agent_bot"] = json!(
            bound_credential_reference.map(|reference| is_bound_bot_author(author, reference))
        );
        match actor {
            ActorAttribution::Known(logins) => body["actor_logins"] = json!(logins),
            ActorAttribution::Unknown { code, .. } => {
                body["actor_unknown"] = json!(ActorUnknown::from_code(*code))
            }
            ActorAttribution::NotEnriched => {
                body["actor_unknown"] = json!(ActorUnknown::from_code(
                    ActorUnknownCode::ActorSourceUnbound
                ))
            }
        }
        body["comment_url"] = context
            .comment
            .as_ref()
            .and_then(|c| c.get("html_url").or_else(|| c.get("url")))
            .cloned()
            .unwrap_or(Value::Null);
        body["comment_author"] = context
            .comment
            .as_ref()
            .and_then(|c| {
                c.pointer("/user/login")
                    .or_else(|| c.pointer("/author/login"))
                    .or_else(|| c.get("author").filter(|author| author.is_string()))
            })
            .cloned()
            .unwrap_or(Value::Null);
        body["comment_excerpt"] = if body["comment_url"].is_null() {
            Value::Null
        } else {
            context
                .comment
                .as_ref()
                .and_then(|comment| comment.get("body"))
                .and_then(Value::as_str)
                .and_then(comment_excerpt)
                .map(Value::String)
                .unwrap_or(Value::Null)
        };
        let linked_comment = context
            .comment
            .as_ref()
            .filter(|_| !body["comment_url"].is_null());
        for (field, snake_case, camel_case) in [
            ("comment_created_at", "created_at", "createdAt"),
            ("comment_updated_at", "updated_at", "updatedAt"),
        ] {
            body[field] = linked_comment
                .and_then(|comment| comment.get(snake_case).or_else(|| comment.get(camel_case)))
                .map_or(Value::Null, timestamp_text);
        }
        if matches!(event_kind, GithubEventKind::PullRequest) {
            body["draft"] = item["draft"].clone();
            body["merged"] = item["merged"].clone();
            body["head_ref"] = item.pointer("/head/ref").cloned().unwrap_or(Value::Null);
            body["base_ref"] = item.pointer("/base/ref").cloned().unwrap_or(Value::Null);
        }
    }
    canonical_text(&body)
}

/// The account object that opened an issue or pull request.
fn item_author(item: &Value) -> &Value {
    item.get("user")
        .filter(|user| user.get("login").is_some())
        .or_else(|| item.get("author"))
        .unwrap_or(&Value::Null)
}

fn is_bound_bot_author(author: &Value, credential_reference: &str) -> bool {
    crate::github::credential::bot_login(credential_reference)
        .is_some_and(|login| crate::github::is_bot_author(author, &login))
}

/// Decide `author_is_agent_bot` again, for a repository binding other than the
/// one the envelope was built with. Returns the new envelope, or `None` when
/// its bytes can stay as they are.
///
/// `body_v1` is the vendor object the envelope was built from. It can be
/// missing, because a large one doesn't travel between computers. The
/// envelope's own `author` login is enough then: a bot's login ends in
/// `[bot]`, and GitHub doesn't allow brackets in the login of any other
/// account, so an equal login can only be the bot itself.
pub(crate) fn rebind_author(
    body_v2: &str,
    body_v1: Option<&str>,
    credential_reference: &str,
) -> Result<Option<String>, EventKeyError> {
    let Ok(mut body @ Value::Object(_)) = serde_json::from_str::<Value>(body_v2) else {
        return Ok(None);
    };
    let item = body_v1.and_then(|item| serde_json::from_str::<Value>(item).ok());
    let is_agent_bot = match (&item, body.get("author")) {
        (Some(item), _) => is_bound_bot_author(item_author(item), credential_reference),
        (None, Some(login)) => is_bound_bot_author(
            &json!({"login": login, "type": "Bot"}),
            credential_reference,
        ),
        (None, None) => return Ok(None),
    };
    if body.get("author_is_agent_bot") == Some(&json!(is_agent_bot)) {
        return Ok(None);
    }
    body["author_is_agent_bot"] = json!(is_agent_bot);
    canonical_text(&body).map(Some)
}

/// The envelope with the note that changes before this one may never have been
/// reported. `None` for text that isn't an envelope.
pub(crate) fn with_missing_changes(body_v2: &str) -> Result<Option<String>, EventKeyError> {
    let Ok(mut body @ Value::Object(_)) = serde_json::from_str::<Value>(body_v2) else {
        return Ok(None);
    };
    body["earlier_changes_may_be_missing"] = json!(true);
    canonical_text(&body).map(Some)
}

fn canonical_text(body: &Value) -> Result<String, EventKeyError> {
    crate::jcs::canonicalize_exact_integers(body)
        .map(|bytes| String::from_utf8(bytes).expect("JCS is UTF-8"))
        .map_err(EventKeyError::Canonicalization)
}

/// A GitHub timestamp string copied exactly as sent, or `null` when it is
/// missing, empty or not a string.
fn timestamp_text(value: &Value) -> Value {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .map(|text| json!(text))
        .unwrap_or(Value::Null)
}

fn comment_excerpt(text: &str) -> Option<String> {
    const MAX_BYTES: usize = 280;
    const ELLIPSIS: &str = "…";
    let line = text
        .split(['\r', '\n'])
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    Some(if line.len() <= MAX_BYTES {
        line.to_owned()
    } else {
        let prefix = crate::text::prefix_within_bytes(line, MAX_BYTES - ELLIPSIS.len());
        format!("{prefix}{ELLIPSIS}")
    })
}

/// Stamp normalized v1 notices on insertion, never vendor objects or stored bodies on read.
pub(crate) fn observed_notice(item: &Value, observed_at_ms: i64) -> Value {
    let mut body = item.clone();
    body["observed_at"] = json!(crate::poller::iso8601::format_millis(observed_at_ms));
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_body_schema::tests::assert_valid;

    const OBSERVED_AT_MS: i64 = 1_000_000_000_123;
    const OBSERVED_AT: &str = "2001-09-09T01:46:40.123Z";

    fn envelope(
        key: &str,
        event: &str,
        repo: &str,
        item: &Value,
        actor: &ActorAttribution,
        context: &EnvelopeContext,
        observed_at_ms: i64,
    ) -> Result<String, EventKeyError> {
        super::envelope(
            key,
            event,
            repo,
            item,
            actor,
            context,
            observed_at_ms,
            None,
            item_closed_in_update(event, item).then_some("closed"),
        )
    }

    #[test]
    fn issue_author_ownership_checks_both_login_and_type_on_the_same_account() {
        for (author, expected) in [
            (json!({"login":"Example-App[bot]", "type":"Bot"}), true),
            (json!({"login":"other-app[bot]", "type":"Bot"}), false),
            (json!({"login":"example-app[bot]", "type":"User"}), false),
            (json!({"login":"example-app[bot]"}), false),
        ] {
            let body = super::envelope(
                KEY,
                GITHUB_ISSUE_CHANGED,
                "org/repo",
                &json!({"author": author}),
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
                Some("github_app:example-app"),
                None,
            )
            .unwrap();
            let body: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["author_is_agent_bot"], expected, "{author}");
        }
    }

    #[test]
    fn every_v2_kind_uses_the_injected_observation_time() {
        for event in [
            GITHUB_ISSUE_CHANGED,
            GITHUB_PR_CHANGED,
            GITHUB_CI_JOB_COMPLETED,
            GITHUB_CI_JOB_FAILED,
            GITHUB_CI_RUN_COMPLETED,
            GITHUB_RELEASE_PUBLISHED,
        ] {
            for source in [EnvelopeSource::Poll, EnvelopeSource::Webhook(None)] {
                let item = json!({"updated_at":"1999-01-01T00:00:00Z"});
                let original = item.clone();
                let body = envelope(
                    KEY,
                    event,
                    "org/repo",
                    &item,
                    &ActorAttribution::NotEnriched,
                    &EnvelopeContext {
                        source,
                        ..Default::default()
                    },
                    OBSERVED_AT_MS,
                )
                .unwrap();
                let body: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    body["observed_at"], OBSERVED_AT,
                    "{event} must use the injected observation time"
                );
                assert_eq!(item, original, "v1 vendor objects must stay untouched");
            }
        }
    }

    #[test]
    fn large_event_ids_survive_the_envelope() {
        let id = 9_007_199_254_740_993_u64;
        let body = envelope(
            KEY,
            GITHUB_CI_JOB_COMPLETED,
            "Org/Repo",
            &json!({"id":id,"run_id":id,"run_attempt":id}),
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        for field in ["id", "run_id", "run_attempt"] {
            assert_eq!(
                body[field].as_u64(),
                Some(id),
                "event envelope must preserve exact IDs"
            );
        }
    }

    #[test]
    fn ci_job_workflow_name_is_null_when_missing_or_empty() {
        for item in [json!({}), json!({"workflow_name": ""})] {
            let body = envelope(
                KEY,
                GITHUB_CI_JOB_COMPLETED,
                "org/repo",
                &item,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert!(parsed["workflow_name"].is_null());
            assert!(body.contains(r#""workflow_name":null"#));
        }
    }

    #[test]
    fn ci_job_runner_name_is_null_when_missing_or_empty() {
        for item in [
            json!({}),
            json!({"runner_name": null}),
            json!({"runner_name": ""}),
            json!({"runner_name": 7}),
        ] {
            let body = envelope(
                KEY,
                GITHUB_CI_JOB_COMPLETED,
                "org/repo",
                &item,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert!(parsed["runner_name"].is_null());
            assert!(body.contains(r#""runner_name":null"#));
        }
    }

    #[test]
    fn ci_job_steps_run_counts_only_steps_with_a_conclusion() {
        let item = json!({"steps":[
            {"conclusion":"success"},
            {"conclusion":"failure"},
            {"conclusion":""},
            {"conclusion":null},
            {},
            {"conclusion":7}
        ]});
        let body = envelope(
            KEY,
            GITHUB_CI_JOB_COMPLETED,
            "org/repo",
            &item,
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["steps_run"], 3);

        for item in [
            json!({}),
            json!({"steps": []}),
            json!({"steps": {"step": 1}}),
        ] {
            let body = envelope(
                KEY,
                GITHUB_CI_JOB_COMPLETED,
                "org/repo",
                &item,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["steps_run"], 0);
        }
    }

    #[test]
    fn ci_job_never_started_failure_has_no_runner_or_steps() {
        let item = json!({
            "conclusion":"failure",
            "status":"completed",
            "runner_name":null,
            "steps":[],
            "started_at":"2026-10-11T00:30:15Z",
            "completed_at":"2026-10-11T00:30:15Z"
        });
        assert_eq!(item["started_at"], item["completed_at"]);
        let body = envelope(
            KEY,
            GITHUB_CI_JOB_COMPLETED,
            "org/repo",
            &item,
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert!(parsed["runner_name"].is_null());
        assert_eq!(parsed["steps_run"], 0);
    }

    #[test]
    fn ci_job_setup_failure_has_runner_and_no_steps() {
        let item = json!({
            "conclusion":"failure",
            "status":"completed",
            "runner_name":"GitHub Actions 1000008996",
            "steps":[]
        });
        let body = envelope(
            KEY,
            GITHUB_CI_JOB_COMPLETED,
            "org/repo",
            &item,
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["runner_name"], "GitHub Actions 1000008996");
        assert_eq!(parsed["steps_run"], 0);
    }

    #[test]
    fn ci_job_normal_failure_has_runner_and_concluded_steps() {
        let item = json!({
            "conclusion":"failure",
            "status":"completed",
            "runner_name":"GitHub Actions 1000008996",
            "steps":[
                {"conclusion":"success"},
                {"conclusion":"failure"},
                {"conclusion":null}
            ]
        });
        let body = envelope(
            KEY,
            GITHUB_CI_JOB_COMPLETED,
            "org/repo",
            &item,
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["runner_name"], "GitHub Actions 1000008996");
        assert_eq!(parsed["steps_run"], 2);
    }

    #[test]
    fn completed_ci_run_uses_updated_at_for_both_sources() {
        for source in [
            EnvelopeSource::Poll,
            EnvelopeSource::Webhook(Some("completed".into())),
        ] {
            let item = json!({"id":7,"status":"completed","updated_at":"2026-10-15T23:52:00Z"});
            let original = item.clone();
            let body = envelope(
                KEY,
                GITHUB_CI_RUN_COMPLETED,
                "org/repo",
                &item,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext {
                    source,
                    ..Default::default()
                },
                OBSERVED_AT_MS,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                parsed["completed_at"], "2026-10-15T23:52:00Z",
                "completed CI runs must expose updated_at as completed_at"
            );
            assert_eq!(parsed["event_key"], KEY);
            assert_eq!(item, original, "normalization must not alter the v1 source");
        }
    }

    #[test]
    fn in_progress_ci_run_has_null_completed_at_for_both_sources() {
        for source in [
            EnvelopeSource::Poll,
            EnvelopeSource::Webhook(Some("in_progress".into())),
        ] {
            let item = json!({"id":7,"status":"in_progress","updated_at":"2026-10-15T23:52:00Z",
                "completed_at":"not a run completion time"});
            let body = envelope(
                KEY,
                GITHUB_CI_RUN_COMPLETED,
                "org/repo",
                &item,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext {
                    source,
                    ..Default::default()
                },
                OBSERVED_AT_MS,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert!(parsed["completed_at"].is_null());
            assert!(body.contains(r#""completed_at":null"#));
        }
    }

    fn ci_body(event: &str, item: &Value, ci_run: Option<CiRunAttribution>) -> String {
        envelope(
            KEY,
            event,
            "org/repo",
            item,
            &ActorAttribution::NotEnriched,
            &EnvelopeContext {
                ci_run,
                ..Default::default()
            },
            OBSERVED_AT_MS,
        )
        .unwrap()
    }

    /// A run GitHub ended a month after creating it: the times are copied
    /// exactly as sent, without reformatting, so a reader can compare them.
    #[test]
    fn ci_times_are_copied_verbatim_from_github() {
        let run = json!({"id":7,"status":"completed","updated_at":"2026-11-12T03:00:00Z",
            "created_at":"2026-10-12T01:02:03Z","run_started_at":"2026-10-12T01:02:09+00:00"});
        let mut body: Value =
            serde_json::from_str(&ci_body(GITHUB_CI_RUN_COMPLETED, &run, None)).unwrap();
        assert_valid(GITHUB_CI_RUN_COMPLETED, 2, "run with times", &body);
        assert_eq!(body["created_at"], "2026-10-12T01:02:03Z");
        assert_eq!(body["run_started_at"], "2026-10-12T01:02:09+00:00");
        assert_eq!(body["completed_at"], "2026-11-12T03:00:00Z");
        for field in ["started_at", "run_created_at"] {
            assert!(body.get(field).is_none(), "a run envelope has no {field}");
        }
        for field in ["observed_at", "created_at", "run_started_at"] {
            assert!(body.as_object_mut().unwrap().remove(field).is_some());
        }
        assert_valid(GITHUB_CI_RUN_COMPLETED, 2, "older run body", &body);

        let job = json!({"id":8,"conclusion":"failure","created_at":"2026-11-12T02:59:00Z",
            "started_at":"2026-11-12T02:59:30Z","completed_at":"2026-11-12T03:00:00Z"});
        let mut body: Value = serde_json::from_str(&ci_body(
            GITHUB_CI_JOB_FAILED,
            &job,
            Some(CiRunAttribution::from_run(&run)),
        ))
        .unwrap();
        assert_valid(GITHUB_CI_JOB_FAILED, 1, "failed job with times", &job);
        assert_valid(GITHUB_CI_JOB_FAILED, 2, "failed job with times", &body);
        assert_eq!(body["started_at"], "2026-11-12T02:59:30Z");
        assert_eq!(
            body["run_created_at"], "2026-10-12T01:02:03Z",
            "a job carries its run's created_at, not its own"
        );
        for field in ["created_at", "run_started_at"] {
            assert!(body.get(field).is_none(), "a job envelope has no {field}");
        }
        for field in ["observed_at", "started_at", "run_created_at"] {
            assert!(body.as_object_mut().unwrap().remove(field).is_some());
        }
        assert_valid(GITHUB_CI_JOB_FAILED, 2, "older job body", &body);
    }

    #[test]
    fn ci_times_are_null_when_github_lacks_them() {
        for value in [None, Some(Value::Null), Some(json!("")), Some(json!(7))] {
            let mut run = json!({"id":7,"status":"completed","updated_at":"2026-11-12T03:00:00Z"});
            let mut job = json!({"id":8,"completed_at":"2026-11-12T03:00:00Z"});
            if let Some(value) = value {
                for field in ["created_at", "run_started_at"] {
                    run[field] = value.clone();
                }
                job["started_at"] = value;
            }
            let run_body = ci_body(GITHUB_CI_RUN_COMPLETED, &run, None);
            assert_valid(
                GITHUB_CI_RUN_COMPLETED,
                2,
                "run without times",
                &serde_json::from_str(&run_body).unwrap(),
            );
            for field in ["created_at", "run_started_at"] {
                assert!(
                    run_body.contains(&format!(r#""{field}":null"#)),
                    "{field} must be present and null: {run_body}"
                );
            }
            // Both with no run context and with a run lacking created_at.
            for ci_run in [None, Some(CiRunAttribution::from_run(&run))] {
                let job_body = ci_body(GITHUB_CI_JOB_COMPLETED, &job, ci_run);
                assert_valid(
                    GITHUB_CI_JOB_COMPLETED,
                    2,
                    "job without times",
                    &serde_json::from_str(&job_body).unwrap(),
                );
                for field in ["started_at", "run_created_at"] {
                    assert!(
                        job_body.contains(&format!(r#""{field}":null"#)),
                        "{field} must be present and null: {job_body}"
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_envelope_event_is_an_error_not_a_panic() {
        assert!(
            envelope(
                KEY,
                "unknown",
                "org/repo",
                &json!({}),
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
            )
            .is_err(),
            "unknown envelope event must return an error"
        );
    }

    #[test]
    fn polled_release_is_published() {
        let body = envelope(
            KEY,
            GITHUB_RELEASE_PUBLISHED,
            "org/repo",
            &capture("poll_release"),
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body["action"], "published",
            "a polled published release must be labelled published"
        );
    }

    const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn capture(name: &str) -> Value {
        let bytes = match name {
            "webhook_issue" => {
                include_str!("../tests/fixtures/event-envelope-v2/webhook_issue.json")
            }
            "poll_issue" => include_str!("../tests/fixtures/event-envelope-v2/poll_issue.json"),
            "webhook_pull_request" => {
                include_str!("../tests/fixtures/event-envelope-v2/webhook_pull_request.json")
            }
            "poll_pull_request" => {
                include_str!("../tests/fixtures/event-envelope-v2/poll_pull_request.json")
            }
            "webhook_ci_job" => {
                include_str!("../tests/fixtures/event-envelope-v2/webhook_ci_job.json")
            }
            "poll_ci_job" => include_str!("../tests/fixtures/event-envelope-v2/poll_ci_job.json"),
            "webhook_ci_run" => {
                include_str!("../tests/fixtures/event-envelope-v2/webhook_ci_run.json")
            }
            "poll_ci_run" => include_str!("../tests/fixtures/event-envelope-v2/poll_ci_run.json"),
            "poll_release" => include_str!("../tests/fixtures/event-envelope-v2/poll_release.json"),
            _ => panic!("unknown capture"),
        };
        serde_json::from_str(bytes).unwrap()
    }

    fn golden(name: &str, event: &str, kind: &str, repo: &str, action: &str, expected: Value) {
        golden_with_run(name, event, kind, repo, action, None, expected)
    }

    fn golden_with_run(
        name: &str,
        event: &str,
        kind: &str,
        repo: &str,
        action: &str,
        ci_run: Option<CiRunAttribution>,
        mut expected: Value,
    ) {
        let item = capture(name);
        assert_valid(event, 1, name, &item);
        let is_webhook = name.starts_with("webhook_");
        // Only the item is captured. The wrapper reconstructs documented relay
        // fields that the legacy store did not retain, not a captured delivery.
        let constructed_wrapper_around_captured_item = json!({"action":action,
            "sender":{"login":"fixture-actor","type":"User"},
            "repository":{"full_name":repo,"id":101}, "item":item});
        let context = EnvelopeContext {
            source: if is_webhook {
                EnvelopeSource::Webhook(Some(action.to_owned()))
            } else {
                EnvelopeSource::Poll
            },
            comment: None,
            ci_run,
        };
        let actor = ActorAttribution::Known(vec!["fixture-actor".into()]);
        let actual = envelope(
            KEY,
            event,
            &repo.to_uppercase(),
            &constructed_wrapper_around_captured_item["item"],
            &actor,
            &context,
            OBSERVED_AT_MS,
        )
        .unwrap();
        let actual_body = serde_json::from_str::<Value>(&actual).unwrap();
        assert_valid(event, 2, name, &actual_body);
        expected["observed_at"] = json!(OBSERVED_AT);
        expected["event_key"] = json!(KEY);
        expected["kind"] = json!(kind);
        expected["repo"] = json!(repo);
        expected["action"] = json!(action);
        expected["actor_logins"] = if matches!(kind, "issue" | "pull_request") {
            json!(["fixture-actor"])
        } else {
            Value::Null
        };
        expected["actor_unknown"] = Value::Null;
        assert_eq!(
            actual_body, expected,
            "every envelope field, including nulls, must match the captured-shape golden"
        );
        assert_eq!(
            actual.as_bytes(),
            crate::jcs::canonicalize(&expected).unwrap()
        );
    }

    #[test]
    fn captured_webhook_issue_constructed_wrapper_golden() {
        golden(
            "webhook_issue",
            GITHUB_ISSUE_CHANGED,
            "issue",
            "cortexkit/magic-context",
            "created",
            json!({
                "number":655,"title":"fix(kite): select paper colours and ribbons from the toy workshop","state":"open",
                "url":"https://github.com/cortexkit/magic-context/pull/655","author":"octo-quartz","author_is_agent_bot":null,
                "updated_at":"2026-10-10T21:48:03Z","comment_url":null,"comment_author":null,"comment_excerpt":null,
                "comment_created_at":null,"comment_updated_at":null
            }),
        );
    }
    #[test]
    fn captured_poll_issue_golden_includes_unknown_null_fields() {
        golden(
            "poll_issue",
            GITHUB_ISSUE_CHANGED,
            "issue",
            "cortexkit/magic-context",
            "opened",
            json!({
                "number":658,"title":"Toy lantern warnings race the imaginary workshop bell","state":"open",
                "url":"https://github.com/cortexkit/magic-context/issues/658","author":"octo-quartz","author_is_agent_bot":null,
                "updated_at":"2026-10-10T20:37:55Z","comment_url":null,"comment_author":null,"comment_excerpt":null,
                "comment_created_at":null,"comment_updated_at":null
            }),
        );
    }
    #[test]
    fn captured_webhook_pr_constructed_wrapper_golden() {
        golden(
            "webhook_pull_request",
            GITHUB_PR_CHANGED,
            "pull_request",
            "cortexkit/basal",
            "synchronize",
            json!({
                "number":13,"title":"Workshop only: paper kite checks, ribbon lists and lantern guides","state":"open",
                "url":"https://github.com/cortexkit/basal/pull/13","author":"basal-alfonso[bot]","author_is_agent_bot":null,
                "updated_at":"2026-10-11T00:33:09Z","comment_url":null,"comment_author":null,"comment_excerpt":null,
                "comment_created_at":null,"comment_updated_at":null,
                "draft":true,"merged":false,"head_ref":"ci/windows-s10","base_ref":"integration/windows"
            }),
        );
    }
    #[test]
    fn captured_poll_pr_golden() {
        golden(
            "poll_pull_request",
            GITHUB_PR_CHANGED,
            "pull_request",
            "cortexkit/basal",
            "updated",
            json!({
                "number":13,"title":"Workshop only: paper kite checks, ribbon lists and lantern guides","state":"open",
                "url":"https://github.com/cortexkit/basal/pull/13","author":"basal-alfonso[bot]","author_is_agent_bot":null,
                "updated_at":"2026-10-11T00:33:17Z","comment_url":null,"comment_author":null,"comment_excerpt":null,
                "comment_created_at":null,"comment_updated_at":null,
                "draft":true,"merged":false,"head_ref":"ci/windows-s10","base_ref":"integration/windows"
            }),
        );
    }
    #[test]
    fn captured_webhook_job_constructed_wrapper_golden() {
        golden(
            "webhook_ci_job",
            GITHUB_CI_JOB_COMPLETED,
            "ci_job",
            "cortexkit/aft",
            "completed",
            json!({
                "id":114349743680_i64,"name":"Search quality binary (Linux x64)","conclusion":"success","status":"completed",
                "head_branch":"train/callgraph-dirty-restart","head_sha":"e56c0d525fa9f387dc8fa00354851e90cf52ed0e",
                "url":"https://github.com/cortexkit/aft/actions/runs/38098639025/job/114349743680",
                "run_id":38098639025_i64,"run_attempt":1,"completed_at":"2026-10-11T00:45:44Z",
                "started_at":"2026-10-11T00:30:15Z",
                "workflow_name":"Tests","runner_name":"GitHub Actions 1000008996","steps_run":11,
                // No run context was supplied: a job whose run the relay has
                // not cached keeps all five run fields, as nulls.
                "actor":null,"triggering_actor":null,"event":null,"head_repo_is_fork":null,
                "run_created_at":null
            }),
        );
    }
    #[test]
    fn captured_poll_job_golden() {
        golden(
            "poll_ci_job",
            GITHUB_CI_JOB_COMPLETED,
            "ci_job",
            "cortexkit/magic-context",
            "updated",
            json!({
                "id":114305774943_i64,"name":"design-gate / design-approved-sync","conclusion":"skipped","status":"completed",
                "head_branch":"fix/pi-model-discovery-readiness","head_sha":"f65b17d9d2bcd48126557b3afbe9df84691852e9",
                "url":"https://github.com/cortexkit/magic-context/actions/runs/38083735257/job/114305774943",
                "run_id":38083735257_i64,"run_attempt":1,"completed_at":"2026-10-10T20:26:10Z",
                "started_at":"2026-10-10T20:26:10Z",
                "workflow_name":"Design gate","runner_name":null,"steps_run":0,
                "actor":null,"triggering_actor":null,"event":null,"head_repo_is_fork":null,
                "run_created_at":null
            }),
        );
    }
    #[test]
    fn captured_webhook_run_constructed_wrapper_golden() {
        golden(
            "webhook_ci_run",
            GITHUB_CI_RUN_COMPLETED,
            "ci_run",
            "cortexkit/aft",
            "completed",
            json!({
                "id":38097281838_i64,"name":"Tests","conclusion":"success","status":"completed",
                "head_branch":"train/check-persist-wait","head_sha":"3c8a2c3c7ca8e3407c60b7953c1267920b482a1b",
                "url":"https://github.com/cortexkit/aft/actions/runs/38097281838","run_id":38097281838_i64,
                "run_attempt":2,"completed_at":"2026-10-11T00:41:42Z",
                // Attempt 2 started half an hour after the run was created.
                "created_at":"2026-10-11T00:06:14Z","run_started_at":"2026-10-11T00:36:20Z",
                "workflow_id":271019280,"workflow_path":".github/workflows/tests.yml",
                // A push run inside the repository.
                "actor":"octo-lantern","triggering_actor":"octo-lantern","event":"push",
                "head_repo_is_fork":false
            }),
        );
    }
    #[test]
    fn captured_poll_run_golden() {
        golden(
            "poll_ci_run",
            GITHUB_CI_RUN_COMPLETED,
            "ci_run",
            "cortexkit/magic-context",
            "updated",
            json!({
                "id":38083743687_i64,"name":"Harness coverage advisory","conclusion":"success","status":"completed",
                "head_branch":"fix/pi-model-discovery-readiness","head_sha":"f65b17d9d2bcd48126557b3afbe9df84691852e9",
                "url":"https://github.com/cortexkit/magic-context/actions/runs/38083743687","run_id":38083743687_i64,
                "run_attempt":1,"completed_at":"2026-10-10T20:26:40Z",
                "created_at":"2026-10-10T20:26:18Z","run_started_at":"2026-10-10T20:26:18Z",
                "workflow_id":362227872,"workflow_path":".github/workflows/harness-coverage-check.yml",
                // A pull request from the octo-quartz fork.
                "actor":"octo-checks[bot]","triggering_actor":"octo-checks[bot]",
                "event":"pull_request_target","head_repo_is_fork":true
            }),
        );
    }
    /// The polled job's own run: the captured fork pull-request run, which is
    /// a sibling of the job's run on the same pull request, given the job's run
    /// id. The poller passes the values read from this object.
    fn poll_job_run() -> Value {
        let mut run = capture("poll_ci_run");
        run["id"] = json!(38083735257_i64);
        run
    }

    #[test]
    fn captured_poll_job_golden_carries_its_fork_run_attribution() {
        golden_with_run(
            "poll_ci_job",
            GITHUB_CI_JOB_COMPLETED,
            "ci_job",
            "cortexkit/magic-context",
            "updated",
            Some(CiRunAttribution::from_run(&poll_job_run())),
            json!({
                "id":114305774943_i64,"name":"design-gate / design-approved-sync","conclusion":"skipped","status":"completed",
                "head_branch":"fix/pi-model-discovery-readiness","head_sha":"f65b17d9d2bcd48126557b3afbe9df84691852e9",
                "url":"https://github.com/cortexkit/magic-context/actions/runs/38083735257/job/114305774943",
                "run_id":38083735257_i64,"run_attempt":1,"completed_at":"2026-10-10T20:26:10Z",
                "started_at":"2026-10-10T20:26:10Z",
                "workflow_name":"Design gate","runner_name":null,"steps_run":0,
                "actor":"octo-checks[bot]","triggering_actor":"octo-checks[bot]",
                "event":"pull_request_target","head_repo_is_fork":true,
                "run_created_at":"2026-10-10T20:26:18Z"
            }),
        );
    }

    #[test]
    fn captured_webhook_job_golden_carries_its_cached_push_run_attribution() {
        let mut run = capture("webhook_ci_run");
        run["id"] = json!(38098639025_i64);
        run["run_attempt"] = json!(1);
        golden_with_run(
            "webhook_ci_job",
            GITHUB_CI_JOB_COMPLETED,
            "ci_job",
            "cortexkit/aft",
            "completed",
            Some(CiRunAttribution::from_run(&run)),
            json!({
                "id":114349743680_i64,"name":"Search quality binary (Linux x64)","conclusion":"success","status":"completed",
                "head_branch":"train/callgraph-dirty-restart","head_sha":"e56c0d525fa9f387dc8fa00354851e90cf52ed0e",
                "url":"https://github.com/cortexkit/aft/actions/runs/38098639025/job/114349743680",
                "run_id":38098639025_i64,"run_attempt":1,"completed_at":"2026-10-11T00:45:44Z",
                "started_at":"2026-10-11T00:30:15Z",
                "workflow_name":"Tests","runner_name":"GitHub Actions 1000008996","steps_run":11,
                "actor":"octo-lantern","triggering_actor":"octo-lantern","event":"push",
                "head_repo_is_fork":false,"run_created_at":"2026-10-11T00:06:14Z"
            }),
        );
    }

    /// When the operator re-runs a contributor's run, GitHub keeps the
    /// contributor as `actor` and names the operator as `triggering_actor`.
    /// Both envelopes report each login from its own field.
    #[test]
    fn rerun_reports_actor_and_triggering_actor_separately() {
        let mut run = capture("webhook_ci_run");
        run["run_attempt"] = json!(3);
        run["triggering_actor"]["login"] = json!("ualtinok");
        let attribution = CiRunAttribution::from_run(&run);
        assert_eq!(
            attribution,
            CiRunAttribution {
                actor: Some("octo-lantern".into()),
                triggering_actor: Some("ualtinok".into()),
                event: Some("push".into()),
                head_repo_is_fork: Some(false),
                run_created_at: Some("2026-10-11T00:06:14Z".into()),
            },
            "a re-run must keep the pusher as actor and name the re-runner as triggering_actor"
        );
        let run_body: Value = serde_json::from_str(
            &envelope(
                KEY,
                GITHUB_CI_RUN_COMPLETED,
                "cortexkit/aft",
                &run,
                &ActorAttribution::NotEnriched,
                &EnvelopeContext::default(),
                OBSERVED_AT_MS,
            )
            .unwrap(),
        )
        .unwrap();
        let job_body: Value = serde_json::from_str(
            &envelope(
                KEY,
                GITHUB_CI_JOB_FAILED,
                "cortexkit/aft",
                &capture("webhook_ci_job"),
                &ActorAttribution::NotEnriched,
                &EnvelopeContext {
                    ci_run: Some(attribution),
                    ..Default::default()
                },
                OBSERVED_AT_MS,
            )
            .unwrap(),
        )
        .unwrap();
        for body in [run_body, job_body] {
            assert_eq!(
                (&body["actor"], &body["triggering_actor"]),
                (&json!("octo-lantern"), &json!("ualtinok")),
                "a re-run must keep the pusher as actor: {body}"
            );
        }
    }

    #[test]
    fn fork_detection_ignores_ascii_case_and_is_null_when_a_name_is_missing() {
        let fork = |run: Value| CiRunAttribution::from_run(&run).head_repo_is_fork;
        let named = |head: &str, base: &str| json!({"head_repository":{"full_name":head},"repository":{"full_name":base}});
        const SAME_OR_FORK: &str =
            "fork detection must compare head and base repository names case-insensitively";
        assert_eq!(
            fork(named("CortexKit/AFT", "cortexkit/aft")),
            Some(false),
            "{SAME_OR_FORK}"
        );
        assert_eq!(
            fork(named("octo-quartz/aft", "cortexkit/aft")),
            Some(true),
            "{SAME_OR_FORK}"
        );
        assert_eq!(
            fork(json!({"repository":{"full_name":"cortexkit/aft"}})),
            None
        );
        assert_eq!(
            fork(json!({"head_repository":null,"repository":{"full_name":"cortexkit/aft"}})),
            None
        );
        assert_eq!(
            fork(json!({"head_repository":{"full_name":"cortexkit/aft"}})),
            None
        );
        assert_eq!(fork(named("", "cortexkit/aft")), None);
        // A run with none of the source fields keeps every value null, and the
        // envelope still carries all four keys.
        let body = envelope(
            KEY,
            GITHUB_CI_RUN_COMPLETED,
            "org/repo",
            &json!({"id":7,"actor":{"login":""},"triggering_actor":null,"event":7}),
            &ActorAttribution::NotEnriched,
            &EnvelopeContext::default(),
            OBSERVED_AT_MS,
        )
        .unwrap();
        for field in ["actor", "triggering_actor", "event", "head_repo_is_fork"] {
            assert!(
                body.contains(&format!(r#""{field}":null"#)),
                "{field} must be present and null: {body}"
            );
        }
    }

    #[test]
    fn captured_poll_release_golden() {
        golden(
            "poll_release",
            GITHUB_RELEASE_PUBLISHED,
            "release",
            "cortexkit/subconscious",
            "published",
            json!({
                "id":398604125,"tag":"subc-core-v0.20.41","name":"subc-core-v0.20.41",
                "url":"https://github.com/cortexkit/subconscious/releases/tag/subc-core-v0.20.41","published_at":"2026-09-28T20:40:06Z"
            }),
        );
    }

    fn issue_envelope_with_comment(comment: Option<Value>) -> Value {
        serde_json::from_str(
            &envelope(
                KEY,
                GITHUB_ISSUE_CHANGED,
                "owner/repo",
                &json!({"number":3}),
                &ActorAttribution::NotEnriched,
                &EnvelopeContext {
                    comment,
                    ..Default::default()
                },
                OBSERVED_AT_MS,
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn comment_excerpt_uses_only_the_trimmed_first_line() {
        let body = issue_envelope_with_comment(Some(json!({
            "html_url":"https://github.com/owner/repo/issues/3#issuecomment-1",
            "body":"  First line. \r\nSecond line."
        })));
        assert_eq!(body["comment_excerpt"], "First line.");
    }

    #[test]
    fn comment_excerpt_skips_leading_blank_lines() {
        let body = issue_envelope_with_comment(Some(json!({
            "url":"https://github.com/owner/repo/issues/3#issuecomment-1",
            "body":"\r\n\t \n\u{2003}\r  First nonblank line.\rNext line."
        })));
        assert_eq!(body["comment_excerpt"], "First nonblank line.");
    }

    #[test]
    fn comment_excerpt_caps_utf8_bytes_and_keeps_the_ellipsis_inside_the_limit() {
        let fits = "é".repeat(140);
        let overflow = format!("{fits}x");
        for (text, expected) in [
            (&fits, fits.clone()),
            (&overflow, format!("{}…", "é".repeat(138))),
        ] {
            let body = issue_envelope_with_comment(Some(json!({
                "html_url":"https://github.com/owner/repo/issues/3#issuecomment-1",
                "body":text
            })));
            let excerpt = body["comment_excerpt"]
                .as_str()
                .expect("a nonempty excerpt");
            assert_eq!(excerpt, expected);
            assert!(excerpt.len() <= 280);
        }
    }

    #[test]
    fn comment_excerpt_is_null_without_a_link_or_nonblank_body() {
        for comment in [
            None,
            Some(json!({"body":"No link"})),
            Some(json!({"html_url":null,"body":"Null link"})),
            Some(
                json!({"html_url":"https://github.com/owner/repo/issues/3#issuecomment-1","user":{"login":"alice"}}),
            ),
            Some(
                json!({"html_url":"https://github.com/owner/repo/issues/3#issuecomment-1","body":""}),
            ),
            Some(
                json!({"html_url":"https://github.com/owner/repo/issues/3#issuecomment-1","body":" \r\n \t"}),
            ),
        ] {
            let body = issue_envelope_with_comment(comment);
            assert_eq!(body.get("comment_excerpt"), Some(&Value::Null), "{body}");
        }
    }

    #[test]
    fn comment_times_are_copied_independently_for_a_linked_comment() {
        let created = "2026-08-20T12:00:00.010Z";
        let updated = "2026-08-20T12:01:00Z";
        let link = "https://github.com/owner/repo/issues/3#issuecomment-1";
        for (comment, expected_created, expected_updated) in [
            (
                json!({"url":link,"created_at":created,"updated_at":updated}),
                Some(created),
                Some(updated),
            ),
            (
                json!({"html_url":link,"created_at":created}),
                Some(created),
                None,
            ),
            (
                json!({"html_url":link,"created_at":17,"updated_at":updated}),
                None,
                Some(updated),
            ),
            (json!({"html_url":link}), None, None),
            (
                json!({"html_url":null,"created_at":created,"updated_at":updated}),
                None,
                None,
            ),
        ] {
            let body = issue_envelope_with_comment(Some(comment));
            assert_eq!(
                body.get("comment_created_at"),
                Some(&json!(expected_created))
            );
            assert_eq!(
                body.get("comment_updated_at"),
                Some(&json!(expected_updated))
            );
        }
    }

    #[test]
    fn comment_excerpt_samples_match_the_stored_envelope_bytes() {
        use std::fmt::Write;

        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/event-envelope-v2/comment-excerpts");
        let regenerate =
            std::env::var("PLEXUS_REGENERATE_COMMENT_EXCERPT_FIXTURES").as_deref() == Ok("1");
        let check = |filename, actual: &str| {
            let path = directory.join(filename);
            if regenerate {
                std::fs::write(path, actual).unwrap();
            } else {
                assert_eq!(std::fs::read_to_string(path).unwrap(), actual, "{filename}");
            }
        };
        let repo = "fixture-org/lanterns";
        let updated_at = "2026-08-20T12:02:00Z";
        let observed_at_ms =
            crate::poller::iso8601::parse_to_millis("2026-08-20T12:02:03.456Z").unwrap();
        let mut checksums = String::new();
        for (filename, event, segment, number, title, login, source, text) in [
            (
                "issue-comment.json",
                GITHUB_ISSUE_CHANGED,
                "issues",
                3,
                "The lantern flickers",
                "elliot",
                EnvelopeSource::Webhook(Some("created".into())),
                "\r\n  I can reproduce this.\r\nIt happens after dusk.",
            ),
            (
                "pr-comment.json",
                GITHUB_PR_CHANGED,
                "pull",
                7,
                "Fix the lantern timer",
                "mira",
                EnvelopeSource::Poll,
                "Thanks for the fix!\nI checked it with the old timer too.",
            ),
        ] {
            let url = format!("https://github.com/{repo}/{segment}/{number}");
            let item = json!({"number":number,"title":title,"state":"open","html_url":url,
                "user":{"login":"sage"},"created_at":"2026-08-20T12:00:00Z","updated_at":updated_at});
            let key = derive_event_key(
                event,
                &json!({"repo_id":101,"number":number,"updated_at":updated_at}),
            )
            .unwrap();
            let actual = envelope(
                &key,
                event,
                repo,
                &item,
                &ActorAttribution::Known(vec![login.into()]),
                &EnvelopeContext {
                    source,
                    comment: Some(json!({"html_url":format!("{url}#issuecomment-1"),
                        "user":{"login":login},"body":text})),
                    ci_run: None,
                },
                observed_at_ms,
            )
            .unwrap();
            check(filename, &actual);
            writeln!(
                checksums,
                "{}  {filename}",
                crate::jcs::sha256_hex(actual.as_bytes())
            )
            .unwrap();
        }
        check("SHA256SUMS", &checksums);
    }

    #[test]
    fn sparse_pr_and_actor_unknown_always_include_nullable_fields() {
        let actor = ActorAttribution::Unknown {
            code: ActorUnknownCode::TransportFailure,
        };
        let body: Value = serde_json::from_str(
            &envelope(
                KEY,
                GITHUB_PR_CHANGED,
                "owner/repo",
                &json!({"number":3}),
                &actor,
                &Default::default(),
                OBSERVED_AT_MS,
            )
            .unwrap(),
        )
        .unwrap();
        for field in [
            "title",
            "state",
            "author",
            "author_is_agent_bot",
            "updated_at",
            "comment_url",
            "comment_author",
            "comment_excerpt",
            "comment_created_at",
            "comment_updated_at",
            "draft",
            "merged",
            "head_ref",
            "base_ref",
            "actor_logins",
        ] {
            assert_eq!(
                body.get(field),
                Some(&Value::Null),
                "{field} must be present even when unknown"
            );
        }
        assert_eq!(
            body["actor_unknown"],
            json!({"reason":"transport_failure","class":"transient"})
        );
        assert_eq!(body["url"], "https://github.com/owner/repo/pull/3");
        assert!(!body.to_string().contains("private vendor text"));
    }

    #[test]
    fn new_issue_status_changed_webhook_is_opened() {
        assert_eq!(
            webhook_item_action(
                GITHUB_ISSUE_CHANGED,
                "status_changed",
                "2026-12-03T15:50:00Z"
            ),
            "opened"
        );
    }

    #[test]
    fn later_issue_status_changed_webhook_keeps_its_action() {
        assert_eq!(
            webhook_item_action(
                GITHUB_ISSUE_CHANGED,
                "status_changed",
                "2026-12-03T15:50:01Z"
            ),
            "status_changed"
        );
    }

    #[test]
    fn issue_close_requires_closed_state_and_valid_times_and_does_not_override_opened() {
        let updated_at = "2026-12-03T15:50:01Z";
        let mut item = json!({
            "state":"closed","created_at":"2026-12-03T15:50:00Z",
            "closed_at":updated_at,"updated_at":updated_at
        });
        assert!(item_closed_in_update(GITHUB_ISSUE_CHANGED, &item));

        item["state"] = json!("open");
        assert!(!item_closed_in_update(GITHUB_ISSUE_CHANGED, &item));
        item["state"] = json!("closed");
        item["created_at"] = json!(updated_at);
        assert!(!item_closed_in_update(GITHUB_ISSUE_CHANGED, &item));
        item["created_at"] = json!("2026-12-03T15:50:00Z");
        item["updated_at"] = json!("invalid");
        item["closed_at"] = json!("invalid");
        assert!(!item_closed_in_update(GITHUB_ISSUE_CHANGED, &item));
    }

    #[test]
    fn new_pull_request_webhook_is_opened() {
        assert_eq!(
            webhook_item_action(GITHUB_PR_CHANGED, "synchronize", "2026-12-03T15:50:00Z"),
            "opened"
        );
    }

    fn webhook_item_action(event: &str, action: &str, updated_at: &str) -> Value {
        let body = envelope(
            KEY,
            event,
            "owner/repo",
            &json!({"number":1,"created_at":"2026-12-03T15:50:00Z","updated_at":updated_at}),
            &ActorAttribution::NotEnriched,
            &EnvelopeContext {
                source: EnvelopeSource::Webhook(Some(action.into())),
                ..Default::default()
            },
            OBSERVED_AT_MS,
        )
        .unwrap();
        serde_json::from_str::<Value>(&body).unwrap()["action"].clone()
    }

    #[test]
    fn unknown_webhook_action_is_null_not_a_poll_action() {
        let context = EnvelopeContext {
            source: EnvelopeSource::Webhook(None),
            comment: None,
            ci_run: None,
        };
        let body: Value = serde_json::from_str(
            &envelope(
                KEY,
                GITHUB_ISSUE_CHANGED,
                "owner/repo",
                &json!({"number":1}),
                &ActorAttribution::NotEnriched,
                &context,
                OBSERVED_AT_MS,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(body.get("action"), Some(&Value::Null));
        assert_eq!(
            body["actor_unknown"],
            json!({"reason":"actor_source_unbound","class":"unexpected"})
        );
    }
}
