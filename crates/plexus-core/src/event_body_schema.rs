//! Schemas for event bodies, whether served by `events_get` or published inline.

use crate::event_key::{
    GithubEventKind, GITHUB_PR_DEQUEUED, GITHUB_PR_REVIEW_COMMENT_CREATED,
    GITHUB_PR_REVIEW_SUBMITTED, GITHUB_SECURITY_REPORT_SUBMITTED, PLUGIN_ACCESS_CHANGED,
    PLUGIN_SKILLS_CHANGED,
};
use serde_json::{json, Map, Value};

/// Returns the body schema for a declared event name and version.
pub fn for_event(name: &str, version: u8) -> Option<Value> {
    let body = match (name, version) {
        (GITHUB_PR_DEQUEUED, 1) => dequeued(),
        (GITHUB_PR_REVIEW_SUBMITTED, 1) => review(false),
        (GITHUB_PR_REVIEW_COMMENT_CREATED, 1) => review(true),
        (GITHUB_SECURITY_REPORT_SUBMITTED, 1) => security_report(),
        (PLUGIN_ACCESS_CHANGED, 1) => Object::default()
            .require([
                ("agent_id", field("string", "The Fonso's id.")),
                (
                    "package",
                    field("string", "The installed plugin's package name."),
                ),
                (
                    "state",
                    json!({"type":"string", "enum":["granted", "none"]}),
                ),
            ])
            .allow([
                (
                    "cause",
                    json!({"type":"string", "enum":["granted", "revoked", "tools_changed"], "description":"Why the notice was published. Absent on older notices."}),
                ),
                (
                    "grant_instance",
                    field("string", "Opaque equality marker for the live grant instance, or the withdrawn instance when state is none. Absent on older notices."),
                ),
                (
                    "title",
                    field("string", "The plugin's display name, or the name the operator gave an added MCP server. Absent when the install has none stored."),
                ),
                (
                    "summary",
                    field("string", "One line describing what the plugin offers. Absent when the install has none stored."),
                ),
            ]),
        (PLUGIN_SKILLS_CHANGED, 1) => Object::default().require([
            ("agent_id", field("string", "The Fonso's id.")),
            ("revision", field("string", "The opaque revision of the Fonso's plugin skills inventory.")),
        ]),
        (_, 1) => vendor_object(GithubEventKind::parse(name).ok()?),
        (_, 2) => envelope(GithubEventKind::parse(name).ok()?),
        _ => return None,
    };
    let mut schema = body.into_value();
    schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    Some(schema)
}

#[derive(Default)]
struct Object {
    properties: Map<String, Value>,
    required: Vec<&'static str>,
}

impl Object {
    fn require<const N: usize>(mut self, fields: [(&'static str, Value); N]) -> Self {
        self.required.extend(fields.iter().map(|(name, _)| *name));
        self.allow(fields)
    }

    fn allow<const N: usize>(mut self, fields: [(&'static str, Value); N]) -> Self {
        self.properties
            .extend(fields.map(|(name, schema)| (name.to_owned(), schema)));
        self
    }

    fn into_value(self) -> Value {
        json!({
            "type": "object",
            "properties": self.properties,
            "required": self.required,
            "additionalProperties": true,
        })
    }
}

fn field(kind: &str, description: &str) -> Value {
    json!({"type": kind, "description": description})
}

fn nullable(kind: &str, description: &str) -> Value {
    json!({"type": [kind, "null"], "description": description})
}

fn observed_at() -> Value {
    field(
        "string",
        "When CortexKit first saw the change, at webhook receipt or poll time, in RFC 3339 UTC with milliseconds. Always written since the 2026-10-24 change; absent on some older stored events.",
    )
}

fn event_key() -> Value {
    field("string", "Stable key for fetching this change.")
}

fn repo() -> Value {
    field("string", "GitHub repository in lowercase owner/name form.")
}

fn kind(value: &str) -> Value {
    json!({"type": "string", "const": value, "description": "Plexus body kind."})
}

fn envelope(event: GithubEventKind) -> Object {
    use GithubEventKind::*;

    let (actor_logins, actor_unknown) = if matches!(event, Issue | PullRequest) {
        let mut logins = nullable("array", "Known actor GitHub logins, or null when attribution is unknown. An empty list means no actors were found.");
        logins["items"] = json!({"type": "string"});
        let mut unknown = Object::default()
            .require([
                (
                    "reason",
                    field("string", "Code explaining why attribution is unavailable."),
                ),
                (
                    "class",
                    field("string", "Category of the attribution failure."),
                ),
            ])
            .into_value();
        unknown["type"] = json!(["object", "null"]);
        unknown["description"] =
            json!("Why actor attribution is unknown, or null when the actor list is known.");
        (logins, unknown)
    } else {
        (
            field(
                "null",
                "Always null; this event has no issue or pull request actor list.",
            ),
            field(
                "null",
                "Always null; issue and pull request actor attribution does not apply.",
            ),
        )
    };
    let body = Object::default()
        .require([
            ("event_key", event_key()),
            ("kind", kind(event.as_str())),
            ("repo", repo()),
            (
                "action",
                nullable(
                    "string",
                    "GitHub webhook action or the coarser action inferred by polling.",
                ),
            ),
            ("actor_logins", actor_logins),
            ("actor_unknown", actor_unknown),
        ])
        .allow([
            ("observed_at", observed_at()),
            (
                "earlier_changes_may_be_missing",
                json!({"type": "boolean", "const": true, "description": "Changes in this repository before this one may never have been reported, because CortexKit's server no longer had them. Read the repository if they matter. Absent otherwise."}),
            ),
        ]);
    match event {
        Issue => conversation(body, "Issue"),
        PullRequest => conversation(body, "Pull request").require([
            ("draft", nullable("boolean", "Whether the pull request is a draft.")),
            ("merged", nullable("boolean", "Whether the pull request has merged.")),
            ("head_ref", nullable("string", "Source branch name.")),
            ("base_ref", nullable("string", "Target branch name.")),
        ]),
        CiJob => ci(body, false).allow([
            ("workflow_name", nullable("string", "Workflow display name. Always written since the 2026-10-16 change; absent on some older stored events.")),
            ("runner_name", nullable("string", "Runner assigned to the job. Always written since the 2026-10-18 change; absent on some older stored events.")),
            ("steps_run", field("integer", "Count of job steps with a string conclusion, or zero when none are known. Always written since the 2026-10-18 change; absent on some older stored events.")),
            ("started_at", nullable("string", "GitHub timestamp for when the job started. Always written since the 2026-12-02 change; absent on some older stored events.")),
            ("run_created_at", nullable("string", "GitHub creation timestamp of the parent workflow run, not the job. Always written since the 2026-12-02 change; absent on some older stored events.")),
        ]),
        CiRun => ci(body, true).allow([
            ("workflow_id", nullable("integer", "GitHub ID of the workflow, stable across runs. Always written since the 2026-10-30 change; absent on some older stored events.")),
            ("workflow_path", nullable("string", "Repository path to the workflow file. Always written since the 2026-10-30 change; absent on some older stored events.")),
            ("created_at", nullable("string", "GitHub timestamp for when the workflow run was created. Always written since the 2026-12-02 change; absent on some older stored events.")),
            ("run_started_at", nullable("string", "GitHub timestamp for when this run attempt started. Always written since the 2026-12-02 change; absent on some older stored events.")),
        ]),
        Release => body.require([
            ("id", nullable("integer", "GitHub release ID.")),
            ("tag", nullable("string", "Git tag associated with the release.")),
            ("name", nullable("string", "Release display name.")),
            ("url", nullable("string", "Browser URL of the release.")),
            ("published_at", nullable("string", "GitHub timestamp for when the release was published.")),
        ]),
    }
}

fn conversation(body: Object, item: &str) -> Object {
    body.require([
        ("number", nullable("integer", &format!("{item} number within the repository."))),
        ("title", nullable("string", &format!("{item} title."))),
        ("state", nullable("string", &format!("{item} state in lowercase."))),
        ("url", nullable("string", "Browser URL, derived from the repository and number when GitHub omits it.")),
        ("author", nullable("string", "GitHub login of the author.")),
        ("updated_at", nullable("string", "GitHub timestamp for the source item's last update.")),
        ("comment_url", nullable("string", "URL of the identified conversation comment.")),
        ("comment_author", nullable("string", "GitHub login of the identified comment's author.")),
    ])
    .allow([
        ("comment_excerpt", nullable("string", "First nonblank line of the identified comment, limited to 280 UTF-8 bytes. Always written since the 2026-11-25 change; absent on some older stored events.")),
        ("comment_created_at", nullable("string", "GitHub's original UTC timestamp for when the identified comment was created. Null when there is no comment URL or the timestamp is unavailable; absent on events stored before this field was added.")),
        ("comment_updated_at", nullable("string", "GitHub's original UTC timestamp for when the identified comment was last updated. Null when there is no comment URL or the timestamp is unavailable; absent on events stored before this field was added.")),
        ("author_is_agent_bot", nullable("boolean", "Whether the issue or pull request was authored by the GitHub bot of the Fonso named in the notice. Null when no enabled binding existed at insertion; absent on older stored events.")),
    ])
}

fn ci(body: Object, run: bool) -> Object {
    body.require([
        ("id", nullable("integer", if run { "GitHub workflow run ID." } else { "GitHub Actions job ID." })),
        ("name", nullable("string", "Display name of the workflow run or job.")),
        ("conclusion", nullable("string", "Result reported by GitHub, such as success or failure.")),
        ("status", nullable("string", "Lifecycle status reported by GitHub.")),
        ("head_branch", nullable("string", "Branch carrying the tested commit.")),
        ("head_sha", nullable("string", "Git SHA of the tested commit.")),
        ("url", nullable("string", "Browser URL for the workflow run or job.")),
        ("run_id", nullable("integer", "GitHub ID of the workflow run.")),
        ("run_attempt", nullable("integer", "Attempt number within the workflow run.")),
        ("completed_at", nullable("string", if run { "GitHub's last update timestamp once the run is completed. May be null on older stored completions." } else { "GitHub timestamp for when the job completed." })),
    ])
    .allow([
        ("actor", nullable("string", "Login of the account whose activity started the workflow. Always written since the 2026-10-17 change; absent on some older stored events.")),
        ("triggering_actor", nullable("string", "Login of the account that started this run attempt. Always written since the 2026-10-17 change; absent on some older stored events.")),
        ("event", nullable("string", "GitHub event that triggered the run, such as push or pull_request. Always written since the 2026-10-17 change; absent on some older stored events.")),
        ("head_repo_is_fork", nullable("boolean", "Whether the run's head repository differs from its base repository. Always written since the 2026-10-17 change; absent on some older stored events.")),
    ])
}

fn vendor_object(event: GithubEventKind) -> Object {
    use GithubEventKind::*;

    // The v1 item keeps the source shape. Require only fields common to the
    // admitted polling and webhook payloads, and describe useful vendor fields
    // without requiring a source-specific representation of the whole item.
    let body = Object::default().allow([(
        "html_url",
        nullable("string", "GitHub browser URL, when the source includes it."),
    )]);
    match event {
        Issue | PullRequest => {
            let body = body.require([
                ("number", field("integer", "Issue or pull request number within the repository.")),
                ("updated_at", field("string", "GitHub timestamp for the source item's last update.")),
            ]).allow([
                ("title", nullable("string", "Issue or pull request title.")),
                ("state", nullable("string", "State as sent by the source, without case normalization.")),
                ("body", nullable("string", "Issue or pull request description.")),
                ("created_at", nullable("string", "GitHub timestamp for when the item was created.")),
                ("user", account("Account that opened the issue or pull request.")),
                ("author", account("Account that opened the item, when returned under author instead of user.")),
            ]);
            if matches!(event, PullRequest) {
                body.allow([
                    (
                        "draft",
                        nullable("boolean", "Whether the pull request is a draft."),
                    ),
                    (
                        "merged",
                        nullable("boolean", "Whether the pull request has merged."),
                    ),
                    (
                        "head",
                        branch("Source branch and commit of the pull request."),
                    ),
                    (
                        "base",
                        branch("Target branch and commit of the pull request."),
                    ),
                ])
            } else {
                body
            }
        }
        Release => body
            .require([("id", field("integer", "GitHub release ID."))])
            .allow([
                (
                    "tag_name",
                    nullable("string", "Git tag associated with the release."),
                ),
                ("name", nullable("string", "Release display name.")),
                (
                    "published_at",
                    nullable(
                        "string",
                        "GitHub timestamp for when the release was published.",
                    ),
                ),
            ]),
        CiJob | CiRun => {
            let body = body
                .require([
                    (
                        "id",
                        field("integer", "GitHub ID of the workflow run or job."),
                    ),
                    (
                        "conclusion",
                        field(
                            "string",
                            "Result reported by GitHub, such as success or failure.",
                        ),
                    ),
                ])
                .allow([
                    (
                        "name",
                        nullable("string", "Display name of the workflow run or job."),
                    ),
                    (
                        "status",
                        nullable("string", "Lifecycle status reported by GitHub."),
                    ),
                    (
                        "head_branch",
                        nullable("string", "Branch carrying the tested commit."),
                    ),
                    (
                        "head_sha",
                        nullable("string", "Git SHA of the tested commit."),
                    ),
                    (
                        "run_attempt",
                        nullable("integer", "Attempt number within the workflow run."),
                    ),
                ]);
            if matches!(event, CiRun) {
                body.require([(
                    "updated_at",
                    field(
                        "string",
                        "GitHub timestamp for the completed run's last update.",
                    ),
                )])
                .allow([
                    (
                        "workflow_id",
                        nullable("integer", "GitHub ID of the workflow."),
                    ),
                    (
                        "path",
                        nullable("string", "Repository path to the workflow file."),
                    ),
                    (
                        "created_at",
                        nullable("string", "GitHub timestamp for when the run was created."),
                    ),
                    (
                        "run_started_at",
                        nullable(
                            "string",
                            "GitHub timestamp for when the run attempt started.",
                        ),
                    ),
                ])
            } else {
                body.require([(
                    "completed_at",
                    field("string", "GitHub timestamp for when the job completed."),
                )])
                .allow([
                    (
                        "run_id",
                        nullable("integer", "GitHub ID of the parent workflow run."),
                    ),
                    (
                        "workflow_name",
                        nullable("string", "Workflow display name."),
                    ),
                    (
                        "runner_name",
                        nullable("string", "Runner assigned to the job."),
                    ),
                    (
                        "started_at",
                        nullable("string", "GitHub timestamp for when the job started."),
                    ),
                    (
                        "run",
                        object_field(
                            Object::default().allow([
                                (
                                    "run_id",
                                    field("integer", "GitHub ID of the parent workflow run."),
                                ),
                                (
                                    "run_attempt",
                                    field("integer", "Attempt number within the workflow run."),
                                ),
                                (
                                    "head_branch",
                                    nullable("string", "Branch carrying the tested commit."),
                                ),
                                (
                                    "repository_id",
                                    field(
                                        "integer",
                                        "GitHub ID of the repository running the workflow.",
                                    ),
                                ),
                                (
                                    "event",
                                    field("string", "GitHub event that triggered the workflow."),
                                ),
                                (
                                    "pull_requests",
                                    field(
                                        "array",
                                        "GitHub pull requests associated with the workflow run.",
                                    ),
                                ),
                            ]),
                            "Parent run metadata attached by polling when available.",
                        ),
                    ),
                ])
            }
        }
    }
}

fn object_field(object: Object, description: &str) -> Value {
    let mut schema = object.into_value();
    schema["type"] = json!(["object", "null"]);
    schema["description"] = json!(description);
    schema
}

fn account(description: &str) -> Value {
    object_field(
        Object::default().allow([("login", nullable("string", "GitHub account login."))]),
        description,
    )
}

fn branch(description: &str) -> Value {
    object_field(
        Object::default().allow([
            ("ref", nullable("string", "Git branch name.")),
            ("sha", nullable("string", "Git commit SHA.")),
        ]),
        description,
    )
}

fn dequeued() -> Object {
    Object::default()
        .require([
            ("repo", repo()),
            (
                "number",
                field("integer", "Pull request number within the repository."),
            ),
            (
                "head_ref",
                field("string", "Source branch of the dequeued pull request."),
            ),
            (
                "head_sha",
                field(
                    "string",
                    "Source commit SHA when the pull request was dequeued.",
                ),
            ),
            (
                "reason",
                field(
                    "string",
                    "GitHub's reason for removing the pull request from the merge queue.",
                ),
            ),
            (
                "sender",
                field("string", "GitHub login that GitHub reports as the sender."),
            ),
        ])
        .allow([("observed_at", observed_at())])
}

fn review(comment: bool) -> Object {
    let body = Object::default()
        .require([
            ("event_key", event_key()),
            (
                "kind",
                kind(if comment {
                    "pull_request_review_comment"
                } else {
                    "pull_request_review"
                }),
            ),
            ("repo", repo()),
            (
                "pr",
                nullable("integer", "Pull request number within the repository."),
            ),
            (
                "head_sha",
                nullable(
                    "string",
                    "Pull request head commit SHA at the time of the delivery.",
                ),
            ),
            (
                "body_excerpt",
                nullable(
                    "string",
                    "First 1,500 characters of the review or comment text.",
                ),
            ),
            (
                "body_truncated",
                nullable(
                    "boolean",
                    "Whether the text was longer than the excerpt. Null if no text was provided.",
                ),
            ),
        ])
        .allow([("observed_at", observed_at())]);
    if comment {
        body.require([
            (
                "author_login",
                nullable("string", "GitHub login of the comment author."),
            ),
            (
                "author_is_bot",
                nullable(
                    "boolean",
                    "Whether GitHub identifies the comment author as a bot.",
                ),
            ),
            (
                "path",
                nullable("string", "Repository file path where the comment was left."),
            ),
            (
                "line",
                nullable("integer", "Line number in the current diff."),
            ),
            (
                "original_line",
                nullable("integer", "Line number when the comment was first created."),
            ),
            (
                "side",
                nullable("string", "Side of the diff where the comment was left."),
            ),
            (
                "comment_id",
                nullable("integer", "GitHub review comment ID."),
            ),
            (
                "review_id",
                nullable(
                    "integer",
                    "GitHub ID of the review containing this comment.",
                ),
            ),
            (
                "in_reply_to_id",
                nullable(
                    "integer",
                    "GitHub ID of the parent comment if this is a reply.",
                ),
            ),
            (
                "comment_url",
                nullable("string", "Browser URL of the review comment."),
            ),
            (
                "created_at",
                nullable(
                    "string",
                    "GitHub timestamp for when the comment was created.",
                ),
            ),
        ])
    } else {
        body.require([
            (
                "reviewer_login",
                nullable("string", "GitHub login of the reviewer."),
            ),
            (
                "reviewer_is_bot",
                nullable(
                    "boolean",
                    "Whether GitHub identifies the reviewer as a bot.",
                ),
            ),
            (
                "state",
                nullable("string", "Review state reported by GitHub, in lowercase."),
            ),
            ("review_id", nullable("integer", "GitHub review ID.")),
            (
                "review_url",
                nullable("string", "Browser URL of the review."),
            ),
            (
                "submitted_at",
                nullable(
                    "string",
                    "GitHub timestamp for when the review was submitted.",
                ),
            ),
        ])
    }
}

fn security_report() -> Object {
    let mut severity = nullable(
        "string",
        "Severity reported by GitHub (`critical`, `high`, `medium` or `low`), or null for any other value.",
    );
    severity["enum"] = json!(["critical", "high", "medium", "low", null]);
    Object::default()
        .require([
            ("event_key", event_key()),
            ("kind", kind("security_report")),
            ("repo", repo()),
            (
                "ghsa_id",
                field(
                    "string",
                    "GitHub security advisory id in `GHSA-xxxx-xxxx-xxxx` form; the only identifier of the report.",
                ),
            ),
            (
                "url",
                field(
                    "string",
                    "Advisory URL built by Plexus from the repository and GHSA id, never copied from the webhook.",
                ),
            ),
            ("severity", severity),
            (
                "reported_at",
                nullable(
                    "string",
                    "GitHub advisory `created_at` timestamp when readable, or null when missing or unreadable.",
                ),
            ),
        ])
        .allow([("observed_at", observed_at())])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event_envelope::observed_notice;
    use crate::event_key::{GITHUB_ISSUE_CHANGED, GITHUB_PR_CHANGED, PUBLISHED_EVENTS};

    fn validator(event: &str, version: u8) -> jsonschema::Validator {
        let schema = for_event(event, version).expect("published event body schema");
        jsonschema::validator_for(&schema)
            .unwrap_or_else(|error| panic!("{event} v{version} schema does not compile: {error}"))
    }

    pub(crate) fn assert_valid(event: &str, version: u8, sample: &str, body: &Value) {
        validator(event, version)
            .validate(body)
            .unwrap_or_else(|error| panic!("{event} v{version} rejects {sample}: {error}"));
    }

    #[test]
    fn every_published_body_schema_compiles_within_the_wire_limit() {
        for event in PUBLISHED_EVENTS {
            for &version in event.versions() {
                let schema = for_event(event.name, version).unwrap();
                assert_eq!(
                    schema["$schema"],
                    "https://json-schema.org/draft/2020-12/schema"
                );
                let bytes = serde_json::to_vec(&schema).unwrap().len();
                assert!(bytes <= 8192, "{} v{version}: {bytes} bytes", event.name);
                validator(event.name, version);
                println!("{} v{version}: {bytes} bytes", event.name);
            }
        }
    }

    #[test]
    fn plugin_access_schema_accepts_older_bodies_and_checks_notice_cause() {
        let validator = validator(PLUGIN_ACCESS_CHANGED, 1);
        let mut body = json!({"agent_id":"a", "package":"@catalog/plugin", "state":"granted"});
        validator.validate(&body).unwrap();
        body["grant_instance"] = json!("opaque");
        body["cause"] = json!("tools_changed");
        validator.validate(&body).unwrap();
        body["cause"] = json!("upgrade");
        assert!(validator.validate(&body).is_err());
        body["cause"] = json!("granted");
        body["grant_instance"] = json!(42);
        assert!(validator.validate(&body).is_err());
    }

    #[test]
    fn watch_issue_schema_requires_key_but_accepts_older_bodies_and_new_members() {
        let mut body: Value = serde_json::from_str(include_str!(
            "../../plexus-module/tests/fixtures/github-watch-v1/event-v2.json"
        ))
        .unwrap();
        let validator = validator(GITHUB_ISSUE_CHANGED, 2);
        validator.validate(&body).unwrap();

        body["future_event_member"] = json!(true);
        body["actor_unknown"]["future_reason_member"] = json!(true);
        validator.validate(&body).unwrap();

        let members = body.as_object_mut().unwrap();
        assert!(members.remove("observed_at").is_some());
        assert!(members.remove("comment_excerpt").is_some());
        assert!(members.remove("comment_created_at").is_some());
        assert!(members.remove("comment_updated_at").is_some());
        validator.validate(&body).unwrap();

        assert!(body.as_object_mut().unwrap().remove("event_key").is_some());
        let error = validator.validate(&body).unwrap_err();
        assert!(error.to_string().contains("event_key"), "{error}");
    }

    #[test]
    fn conversation_schemas_accept_stored_comment_samples() {
        for (event, source) in [
            (
                GITHUB_ISSUE_CHANGED,
                include_str!(
                    "../tests/fixtures/event-envelope-v2/comment-excerpts/issue-comment.json"
                ),
            ),
            (
                GITHUB_PR_CHANGED,
                include_str!(
                    "../tests/fixtures/event-envelope-v2/comment-excerpts/pr-comment.json"
                ),
            ),
        ] {
            let mut body: Value = serde_json::from_str(source).unwrap();
            let validator = validator(event, 2);
            for field in ["comment_created_at", "comment_updated_at"] {
                for value in [Value::Null, json!("2026-08-20T12:00:00Z")] {
                    body[field] = value;
                    validator.validate(&body).unwrap();
                }
                body[field] = json!(17);
                assert!(
                    validator.validate(&body).is_err(),
                    "{event} accepts a numeric {field}"
                );
                body.as_object_mut().unwrap().remove(field);
            }
            validator.validate(&body).unwrap();
        }
    }

    #[test]
    fn older_conversation_bodies_validate_without_author_ownership() {
        for (event, source) in [
            (
                GITHUB_ISSUE_CHANGED,
                include_str!(
                    "../tests/fixtures/event-envelope-v2/comment-excerpts/issue-comment.json"
                ),
            ),
            (
                GITHUB_PR_CHANGED,
                include_str!(
                    "../tests/fixtures/event-envelope-v2/comment-excerpts/pr-comment.json"
                ),
            ),
        ] {
            let mut body: Value = serde_json::from_str(source).unwrap();
            body.as_object_mut().unwrap().remove("author_is_agent_bot");
            let validator = validator(event, 2);
            validator.validate(&body).unwrap();
            for value in [json!(true), json!(false), Value::Null] {
                body["author_is_agent_bot"] = value;
                validator.validate(&body).unwrap();
            }
            body["author_is_agent_bot"] = json!("true");
            assert!(validator.validate(&body).is_err());
        }
    }

    #[test]
    fn security_report_schema_accepts_notices_and_checks_severity() {
        let advisory = json!({
            "ghsa_id": "GHSA-2222-3333-4444",
            "severity": "high",
            "created_at": "2026-12-23T10:00:00Z",
            "summary": "never stored"
        });
        let (projection, _) = crate::security_body::notice(
            "a".repeat(64).as_str(),
            "org/repo",
            "GHSA-2222-3333-4444",
            &advisory,
        );
        assert_valid(
            GITHUB_SECURITY_REPORT_SUBMITTED,
            1,
            "projection",
            &projection,
        );
        let body = observed_notice(&projection, 1_000_000_000_123);
        assert_eq!(body["observed_at"], "2001-09-09T01:46:40.123Z");
        assert_valid(GITHUB_SECURITY_REPORT_SUBMITTED, 1, "stored body", &body);
        assert!(for_event(GITHUB_SECURITY_REPORT_SUBMITTED, 2).is_none());

        let mut invalid = body.clone();
        invalid["severity"] = json!("urgent");
        assert!(validator(GITHUB_SECURITY_REPORT_SUBMITTED, 1)
            .validate(&invalid)
            .is_err());
        let mut missing_id = body;
        missing_id.as_object_mut().unwrap().remove("ghsa_id");
        assert!(validator(GITHUB_SECURITY_REPORT_SUBMITTED, 1)
            .validate(&missing_id)
            .is_err());
    }

    #[test]
    fn normalized_review_schemas_accept_current_and_older_notices() {
        for (event, source) in [
            (
                GITHUB_PR_REVIEW_SUBMITTED,
                include_str!(
                    "../../plexus-module/tests/fixtures/webhook-relay/review-submitted.json"
                ),
            ),
            (
                GITHUB_PR_REVIEW_COMMENT_CREATED,
                include_str!(
                    "../../plexus-module/tests/fixtures/webhook-relay/review-comment-created.json"
                ),
            ),
        ] {
            let webhook = serde_json::from_str(source).unwrap();
            let projection =
                crate::review_body::notice(event, &"a".repeat(64), "org/repo", &webhook);
            assert_valid(event, 1, "historical review projection", &projection);
            let body = observed_notice(&projection, 1_000_000_000_123);
            assert_eq!(body["observed_at"], "2001-09-09T01:46:40.123Z");
            assert_valid(event, 1, "current review body", &body);
        }
    }
}
