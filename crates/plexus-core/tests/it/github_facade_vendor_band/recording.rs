use super::*;
use plexus_core::github::bot_action::BotAction;
use plexus_core::github::facade::{bot_request_scoped_with_preconditions, request_map};
use plexus_core::github::resolver::{Binding, ResolvedRepositories};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const REGENERATE: &str = "PLEXUS_REGENERATE_BOT_ACTION_RECORDING";

fn mapping(request: &Value) -> Result<request_map::MappedRequest, String> {
    let repository = request["repository"].as_str().unwrap_or("org/repo");
    let repository = plexus_core::github::canonical_repository(repository);
    let mut request = request.clone();
    if request["repository"].is_string() {
        request["repository"] = json!(repository);
    }
    let resolved = ResolvedRepositories {
        repositories: vec![repository.clone()],
        binding: Binding {
            app_handle_id: "app-fixture".into(),
            connection_id: "conn-fixture".into(),
        },
    };
    request_map::map(&request, &resolved, &repository)
}

fn record_mapping(mapped: &Result<request_map::MappedRequest, String>) -> Value {
    match mapped {
        Ok(mapped) => json!({
            "kind": mapped.description().name,
            "action": mapped.description().write,
            "canonical": mapped.canonical,
            "fingerprint": mapped.fingerprint,
            "required_reads": mapped.description().reads,
            "mapped_args": mapped.args
        }),
        Err(code) => json!({"refusal_code": code}),
    }
}

fn vectors(directory: &Path) -> Vec<(String, Value)> {
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{} has no vectors", directory.display());
    files
        .into_iter()
        .map(|path| {
            let value = serde_json::from_slice(&std::fs::read(&path).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            (path.file_name().unwrap().to_str().unwrap().into(), value)
        })
        .collect()
}

fn mock_reply(transport: &MockTransport, action: &str, value: Value) {
    transport.set_response_for_method(action, "", MockResponse::Success(value));
}

fn stage_replies(
    transport: &MockTransport,
    request: &Value,
    mapped: &request_map::MappedRequest,
    already_observed: bool,
) {
    let args = &mapped.args;
    let repository = request["repository"]
        .as_str()
        .unwrap_or("org/repo")
        .to_ascii_lowercase();
    let web = format!("https://github.com/{repository}");
    let api = format!("https://api.github.com/repos/{repository}");
    let user = json!({"login":"app-fixture[bot]", "type":"Bot"});
    let number = args["pull_number"].as_u64().unwrap_or(7);
    let mut pr = json!({
        "number":number, "node_id":"PR_fixture", "html_url":format!("{web}/pull/{number}"),
        "user":user, "base":{"repo":{"url":api}}, "draft":(request["undo"] == true) == already_observed
    });
    let id = args["comment_id"].as_u64().unwrap_or(123);
    let comment =
        json!({"id":id, "user":user, "html_url":format!("{web}/issues/42#issuecomment-{id}")});
    mock_reply(transport, "github.issue_comments.list", json!([comment]));
    mock_reply(transport, "github.issue_comment.get", comment.clone());
    mock_reply(transport, "add_issue_comment", comment.clone());
    mock_reply(transport, "update_issue_comment", comment);
    if matches!(
        mapped.kind,
        BotAction::CommentDelete | BotAction::ReviewCommentDelete
    ) {
        let review = mapped.kind == BotAction::ReviewCommentDelete;
        mock_reply(
            transport,
            mapped.description().reads[0],
            super::moderation::comment(review, id),
        );
        mock_reply(
            transport,
            mapped.description().reads[1],
            super::moderation::stranger_permission(),
        );
        mock_reply(transport, mapped.description().write, Value::Null);
    }

    let issue = json!({"id":42, "html_url":format!("{web}/issues/42"), "user":user});
    mock_reply(transport, "github.issue.get", issue.clone());
    mock_reply(transport, "edit_issue", issue.clone());
    mock_reply(transport, "add_issue_assignees", issue.clone());
    mock_reply(transport, "remove_issue_assignees", issue);
    mock_reply(transport, "add_issue_labels", json!([{"name":"triaged"}]));
    mock_reply(transport, "remove_issue_label", json!([{"name":"triaged"}]));
    mock_reply(
        transport,
        "close_issue",
        json!({"state":"closed", "state_reason":args["state_reason"]}),
    );
    mock_reply(
        transport,
        "reopen_issue",
        json!({"state":"open", "state_reason":"reopened"}),
    );
    mock_reply(
        transport,
        "add_reaction",
        json!({"id":701, "content":args["content"]}),
    );

    mock_reply(transport, "github.pull_request.get", pr.clone());
    mock_reply(transport, "edit_pull_request", pr.clone());
    pr["state"] = json!("open");
    pr["draft"] = args["draft"].as_bool().unwrap_or(false).into();
    mock_reply(transport, "create_pull_request", pr.clone());

    stage_graphql(transport, request, args, &web, &api, &pr, already_observed);
    let stack_number = args["stack_number"].as_u64().unwrap_or(3);
    let stack = json!({"number":stack_number, "url":format!("{api}/stacks/{stack_number}"), "pull_requests":[pr]});
    mock_reply(transport, "github.stack.get", stack.clone());
    mock_reply(transport, "create_pull_request_stack", stack.clone());
    mock_reply(transport, "add_to_pull_request_stack", stack);
    mock_reply(transport, "unstack_pull_requests", Value::Null);

    let run_id = args["run_id"].as_u64().unwrap_or(123);
    mock_reply(
        transport,
        "github.actions.job.get",
        json!({"body":{"id":args["job_id"], "run_id":run_id}}),
    );
    mock_reply(
        transport,
        "github.actions.run.get",
        json!({"id":run_id, "repository":{"full_name":repository}, "head_repository":{"full_name":repository}}),
    );
    mock_reply(
        transport,
        "dispatch_workflow",
        json!({"workflow_run_id":789, "html_url":format!("{web}/actions/runs/789")}),
    );
    transport.set_response(MockResponse::Success(
        json!({"id":501, "html_url":format!("{web}/issues/42"), "discarded":"not projected"}),
    ));
}

fn stage_graphql(
    transport: &MockTransport,
    request: &Value,
    args: &Value,
    web: &str,
    api: &str,
    pr: &Value,
    already_observed: bool,
) {
    let number = pr["number"].clone();
    for (action, mutation, draft) in [
        (
            "mark_pull_request_ready",
            "markPullRequestReadyForReview",
            false,
        ),
        (
            "convert_pull_request_to_draft",
            "convertPullRequestToDraft",
            true,
        ),
    ] {
        mock_reply(
            transport,
            action,
            json!({"data":{(mutation):{"pullRequest":{
                "isDraft":draft, "number":number, "url":pr["html_url"]
            }}}}),
        );
    }
    let mut queued_pr = json!({
        "id":"PR_fixture", "url":pr["html_url"], "number":number, "state":"OPEN",
        "author":{"__typename":"Bot", "login":"app-fixture"},
        "headRefOid":args["expected_head_sha"].as_str().unwrap_or("0123456789abcdef0123456789abcdef01234567"),
        "isInMergeQueue":(request["action"] == "pr enqueue") == already_observed
    });
    mock_reply(
        transport,
        "github.pull_request.queue_state.get",
        json!({"data":{"repository":{"pullRequest":queued_pr}}}),
    );
    for (action, mutation, queued) in [
        ("enqueue_pull_request", "enqueuePullRequest", true),
        ("dequeue_pull_request", "dequeuePullRequest", false),
    ] {
        queued_pr["isInMergeQueue"] = json!(queued);
        mock_reply(
            transport,
            action,
            json!({"data":{(mutation):{"mergeQueueEntry":{"pullRequest":queued_pr}}}}),
        );
    }
    let repository = request["repository"].as_str().unwrap_or("org/repo");
    mock_reply(
        transport,
        "github.review_thread.get",
        json!({"data":{"node":{
            "id":args["thread_id"], "pullRequest":{"number":number, "repository":{"nameWithOwner":repository}}
        }}}),
    );
    for (action, mutation, resolved) in [
        ("resolve_review_thread", "resolveReviewThread", true),
        ("unresolve_review_thread", "unresolveReviewThread", false),
    ] {
        mock_reply(
            transport,
            action,
            json!({"data":{(mutation):{"thread":{
                "id":args["thread_id"], "isResolved":resolved
            }}}}),
        );
    }
    mock_reply(
        transport,
        "reply_to_review_comment",
        json!({
            "id":601, "html_url":format!("{web}/pull/{number}#discussion_r601"), "url":format!("{api}/pulls/comments/601")
        }),
    );
}

struct Recorder {
    _scratch: plexus_core::test_scratch::Scratch,
    store: Arc<PlexusStore>,
    engine: GovernanceEngine<plexus_core::credentials::StubCredentialSource, MockTransport>,
    transport: Arc<MockTransport>,
    scope: CallScope,
    risks: BTreeMap<String, String>,
    bound: String,
    sequence: usize,
}

impl Recorder {
    fn new() -> Self {
        let risks: BTreeMap<_, _> = github_manifest()
            .actions_baseline
            .into_iter()
            .map(|action| (action.name, action.risk.to_string()))
            .collect();
        let grants: Vec<_> = risks
            .iter()
            .map(|(name, risk)| (name.as_str(), risk.as_str()))
            .collect();
        let (_scratch, store, engine, transport, scope) = setup("bot-action-recording", &grants);
        Self {
            _scratch,
            store,
            engine,
            transport,
            scope,
            risks,
            bound: "org/repo".into(),
            sequence: 0,
        }
    }

    fn record(&mut self, request: &Value, options: &Value, expected: &str) -> Value {
        let mapped = mapping(request);
        if let Some(repository) = request["repository"]
            .as_str()
            .filter(|_| options["unbound"] != true)
        {
            let repository = repository.to_ascii_lowercase();
            if self.bound != repository {
                self.store.unbind_github_repo(&self.bound).unwrap();
                self.store
                    .bind_github_repo(&repository, "app-fixture")
                    .unwrap();
                self.bound = repository;
            }
        }
        if let Ok(mapped) = &mapped {
            stage_replies(
                &self.transport,
                request,
                mapped,
                options["already_observed"] == true,
            );
        }
        if options["labels_on_stranger"] == true {
            use super::issue_labels;
            mock_reply(
                &self.transport,
                "github.issue.get",
                issue_labels::stranger(),
            );
            mock_reply(
                &self.transport,
                "github.label.list",
                issue_labels::repository_labels(),
            );
            for action in BotAction::IssueLabel.description().writes {
                mock_reply(
                    &self.transport,
                    action.action,
                    issue_labels::response(action.action),
                );
            }
        }
        self.sequence += 1;
        let generated_nonce = format!("recording-{}", self.sequence);
        let nonce = options["request_nonce"]
            .as_str()
            .unwrap_or(&generated_nonce);
        let start = self.transport.requests().len();
        let mut reply = bot_request_scoped_with_preconditions(
            &self.store,
            &self.engine,
            options["caller"]
                .as_str()
                .unwrap_or(plexus_core::github::AFT_PRINCIPAL),
            (options["no_scope"] != true).then_some(&self.scope),
            request,
            nonce,
            options.get("expect"),
            options.get("run_scope"),
            options.get("action_digest"),
            "recording-id",
            "worker",
            plexus_core::now_ms(),
        );
        let result = reply["result"].take();
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        for call in &self.transport.requests()[start..] {
            let calls = if self.risks[&call.action] == "read" {
                &mut reads
            } else {
                &mut writes
            };
            calls.push(json!({"action":call.action, "arguments":call.args}));
        }
        assert_eq!(
            result["status"], expected,
            "request: {request}, result: {result}, reads: {reads:?}, writes: {writes:?}"
        );
        if expected == "refused" {
            assert!(
                reads.is_empty() && writes.is_empty(),
                "admission refusal contacted GitHub: {request}"
            );
        } else if options["already_observed"] == true {
            assert!(
                !reads.is_empty() && writes.is_empty(),
                "observed transition sent writes: {request}"
            );
        } else {
            assert!(
                !writes.is_empty(),
                "accepted example did not write: {request}"
            );
        }
        let receipt = self.store.github_receipt("agent-fixture", nonce).unwrap();
        let mut record = json!({
            "mapping":record_mapping(&mapped), "reads":reads, "writes":writes, "reply":result,
            "receipt_fingerprint": receipt.as_ref().map(|row| &row.request_fingerprint),
        });
        if let Some(plan) = receipt
            .as_ref()
            .and_then(|row| row.authority_baseline.get("write_plan"))
        {
            record["write_plan"] = plan.clone();
        }
        record
    }
}

#[test]
fn github_bot_action_recording_matches() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let shim = fixtures.join("gh_shim_wire");
    let mut recorder = Recorder::new();
    let mut records = BTreeMap::new();
    let mut accepted = BTreeSet::new();
    for source in ["requests", "requests-contract"] {
        for (name, vector) in vectors(&shim.join(source)) {
            let (request, refusal) = if source == "requests" {
                (&vector, None)
            } else {
                (&vector["request"], vector["expect"]["refused"].as_str())
            };
            let expected = if refusal.is_some() {
                "refused"
            } else {
                "completed"
            };
            let record = recorder.record(request, &Value::Null, expected);
            if let Some(code) = refusal {
                assert_eq!(record["reply"]["refusal_code"], code, "{name}");
            } else {
                accepted.insert(record["mapping"]["kind"].as_str().unwrap().to_owned());
                if matches!(
                    name.as_str(),
                    "accepted-pr-ready.json"
                        | "accepted-pr-draft.json"
                        | "accepted-pr-enqueue.json"
                        | "accepted-pr-dequeue.json"
                ) {
                    records.insert(
                        format!("already-observed/{name}"),
                        recorder.record(request, &json!({"already_observed":true}), "completed"),
                    );
                }
            }
            records.insert(format!("{source}/{name}"), record);
        }
    }
    assert_eq!(
        accepted,
        BotAction::ALL
            .iter()
            .filter(|kind| **kind != BotAction::IssueLabel)
            .map(|kind| kind.description().name.to_owned())
            .collect()
    );

    for (name, vector) in vectors(&shim.join("action-digest-replies")) {
        let args = &vector["request"]["arguments"];
        if args["op"] != "bot_request" {
            continue;
        }
        let request = &args["request"];
        let expected = &vector["reply"]["result"];
        let record = if let Some(status) = expected["status"].as_str() {
            let record = recorder.record(request, args, status);
            assert_eq!(
                record["reply"]["refusal_code"], expected["refusal_code"],
                "{name}"
            );
            record
        } else {
            // The plexus-module contract test replays unknown envelope fields,
            // which its handler rejects before reaching the facade.
            json!({"mapping":record_mapping(&mapping(request)), "reply":vector["reply"]["error"], "reads":[], "writes":[]})
        };
        records.insert(format!("action-digest-replies/{name}"), record);
    }

    // Replay the HTTP samples before taking their observed replies and wire legs.
    // The existing harness also handles receipt replay and approval expiry.
    super::v22::v22_reply_contract_files_match_the_facade();
    for (name, vector) in vectors(&shim.join("replies-contract")) {
        records.insert(
            format!("replies-contract/{name}"),
            json!({
                "mapping":record_mapping(&mapping(&vector["request"])),
                "reply":vector["reply"]["result"], "reads": vector["github_reads"],
                "writes":vector.get("github_writes").cloned().unwrap_or_else(|| json!([])),
            }),
        );
    }

    let issue_edit = json!({
        "action":"issue edit", "repository":"org/repo", "target":{"number":42}, "author_scope":"own",
        "body":{"title":"Edited", "add_labels":["triaged"], "remove_labels":["old", "stale"],
                "add_assignees":["new-reviewer"], "remove_assignees":["old-reviewer"]}
    });
    records.insert(
        "additional/issue-edit-all-legs".into(),
        recorder.record(&issue_edit, &Value::Null, "completed"),
    );
    let mut too_many = issue_edit;
    too_many["body"]["remove_labels"] = json!(["old", "stale", "redundant"]);
    let record = recorder.record(&too_many, &Value::Null, "refused");
    assert_eq!(
        record["reply"]["refusal_code"],
        "request_field_forbidden{field: body}"
    );
    records.insert("admission/too-many-write-legs".into(), record);

    let label_edit = json!({"action":"issue edit","repository":"org/repo","target":{"number":42},
        "body":{"add_labels":["area/api"],"remove_labels":["triaged"]}});
    let promoted = recorder.record(
        &label_edit,
        &json!({"labels_on_stranger":true}),
        "completed",
    );
    assert_eq!(promoted["write_plan"], "issue_label");
    assert_eq!(
        promoted["mapping"]["fingerprint"],
        promoted["receipt_fingerprint"]
    );
    records.insert("additional/issue-label-dispatch".into(), promoted);

    for (name, request, reads, writes, reply) in super::issue_labels::reply_samples() {
        records.insert(format!("additional/{name}"), json!({
            "mapping":record_mapping(&mapping(&request)), "reply":reply["result"], "reads":reads, "writes":writes,
        }));
    }

    shared_refusals(&mut recorder, &mut records);
    let mut value = json!(records);
    value.sort_all_objects();
    // Keep one entry per line so adding a vector doesn't turn this file into
    // thousands of indented lines of repetitive request envelopes.
    let mut rendered = String::from("{\n");
    for (index, (name, record)) in value.as_object().unwrap().iter().enumerate() {
        if index != 0 {
            rendered.push_str(",\n");
        }
        rendered.push_str(&format!("  {}: {}", json!(name), record));
    }
    rendered.push_str("\n}\n");
    let path = fixtures.join("bot-action-recording/recording.json");
    if std::env::var(REGENERATE).as_deref() == Ok("1") {
        std::fs::write(&path, rendered).unwrap();
    } else {
        let stored = std::fs::read_to_string(&path).unwrap();
        if stored != rendered {
            let old: BTreeMap<String, Value> = serde_json::from_str(&stored).unwrap();
            let changed: BTreeSet<_> = old
                .keys()
                .chain(value.as_object().unwrap().keys())
                .filter(|key| old.get(*key) != value.get(*key))
                .collect();
            panic!(
                "{} changed; vectors with different values: {changed:?}",
                path.display()
            );
        }
    }
}

fn shared_refusals(recorder: &mut Recorder, records: &mut BTreeMap<String, Value>) {
    let request = json!({"action":"issue comment", "repository":"Org/Repo", "target":{"number":42}, "body":{"body":"hello"}});
    let cases = [
        (
            "no-scope",
            json!({"no_scope":true}),
            "delegating_scope_required",
        ),
        ("invalid-expect", json!({"expect":{}}), "invalid_request"),
        (
            "invalid-run-scope",
            json!({"run_scope":{}}),
            "invalid_request",
        ),
        (
            "missing-nonce",
            json!({"request_nonce":""}),
            "request_field_forbidden{field: request_nonce}",
        ),
        (
            "invalid-digest",
            json!({"action_digest":false}),
            "invalid_request",
        ),
        (
            "stale-handle",
            json!({"expect":{"app_handle_id":"older", "repo_binding_generation":1}}),
            "stale_authority{dimension: expected_handle}",
        ),
        (
            "stale-binding",
            json!({"expect":{"app_handle_id":"app-fixture", "repo_binding_generation":0}}),
            "stale_authority{dimension: expected_binding}",
        ),
        (
            "no-module-grant",
            json!({"caller":"reserved:no-grant"}),
            "module_grant_absent",
        ),
    ];
    for (name, options, code) in cases {
        let record = recorder.record(&request, &options, "refused");
        assert_eq!(record["reply"]["refusal_code"], code, "{name}");
        records.insert(format!("admission/{name}"), record);
    }
    let mut unbound = request;
    unbound["repository"] = json!("org/unbound");
    let record = recorder.record(&unbound, &json!({"unbound":true}), "refused");
    assert_eq!(record["reply"]["refusal_code"], "repository_unbound");
    records.insert("admission/unbound-repository".into(), record);
}
