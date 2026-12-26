use super::*;

const ISSUE_READ: &str = "github.issue_comment.get";
const REVIEW_READ: &str = "github.review_comment.get";
const PERMISSION: &str = "github.collaborator_permission.get";
const ISSUE_DELETE: &str = "delete_issue_comment";
const REVIEW_DELETE: &str = "delete_review_comment";
const GRANTS: &[(&str, &str)] = &[
    (ISSUE_READ, "read"),
    (REVIEW_READ, "read"),
    (PERMISSION, "read"),
    (ISSUE_DELETE, "write"),
    (REVIEW_DELETE, "write"),
];

pub(super) fn request(review: bool, id: u64) -> Value {
    let path = if review { "pulls" } else { "issues" };
    json!({"operation":"gh.route", "gh_route_schema":1,
        "action":format!("api:DELETE:/repos/*/*/{path}/comments/*"),
        "repository":"org/repo", "target":{"comment_id":id.to_string()},
        "manifest_version":23, "rung_as_of_unix_secs":1793066213,
        "metadata":{"agent_id":"agent-fixture", "pid":4242}})
}

pub(super) fn comment(review: bool, id: u64) -> Value {
    let url = if review {
        format!("https://github.com/org/repo/pull/42#discussion_r{id}")
    } else {
        format!("https://github.com/org/repo/issues/42#issuecomment-{id}")
    };
    json!({"id":id,"html_url":url,"user":{"login":"ada", "type":"User", "ignore":"x"},
        "author_association":"NONE","body":"Please read the report.",
        "created_at":"2026-12-26T01:02:03Z", "updated_at":"2026-12-26T04:05:06Z", "ignore":"x"})
}

fn saved(value: &Value) -> Value {
    json!({"id":value["id"],"url":value["html_url"],"author":"ada",
        "author_association":value["author_association"], "body":value["body"],
        "created_at":"2026-12-26T01:02:03Z", "updated_at":"2026-12-26T04:05:06Z"})
}

pub(super) fn stranger_permission() -> Value {
    json!({"permission":"read", "role_name":"read"})
}

fn vendor_error(status: u16) -> MockResponse {
    MockResponse::VendorError {
        code: format!("http_{status}"),
        message: String::new(),
    }
}

fn mock(fixture: &Setup, action: &str, response: MockResponse) {
    fixture.3.set_response_for_method(action, "", response);
}

fn stage(f: &Setup, review: bool, value: Value) {
    let (read, delete) = if review {
        (REVIEW_READ, REVIEW_DELETE)
    } else {
        (ISSUE_READ, ISSUE_DELETE)
    };
    mock(f, read, MockResponse::Success(value));
    mock(f, PERMISSION, MockResponse::Success(stranger_permission()));
    mock(f, delete, MockResponse::Success(Value::Null));
}

fn call(f: &Setup, request: &Value, nonce: &str) -> Value {
    bot_request_scoped(
        &f.1,
        &f.2,
        plexus_core::github::AFT_PRINCIPAL,
        Some(&f.4),
        request,
        nonce,
        nonce,
        nonce,
        plexus_core::now_ms(),
    )["result"]
        .clone()
}

#[test]
fn stranger_deletions_save_only_the_listed_fields_and_replay() {
    for review in [false, true] {
        let value = comment(review, 123);
        let request = request(review, 123);
        let run = super::v22::Run::with_grants(
            vec![
                (200, value.clone()),
                (200, stranger_permission()),
                (204, Value::Null),
            ],
            "",
            GRANTS,
        );
        let expected =
            json!({"status":"completed","result":{"deleted":true,"comment":saved(&value)}});
        let first = run.call(&request);
        assert_eq!(first["result"], expected);
        assert_eq!(run.call(&request), first);
        let comment_path = if review {
            "/repos/org/repo/pulls/comments/123"
        } else {
            "/repos/org/repo/issues/comments/123"
        };
        assert_eq!(
            run.wire(),
            [
                (format!("GET {comment_path} HTTP/1.1"), Value::Null),
                (
                    "GET /repos/org/repo/collaborators/ada/permission HTTP/1.1".into(),
                    Value::Null
                ),
                (format!("DELETE {comment_path} HTTP/1.1"), Value::Null),
            ]
        );
        run.server.join().unwrap();
    }
}

#[test]
fn stranger_deletion_lost_reply_keeps_comment_in_every_outcome() {
    for (index, read_back) in [
        vendor_error(404),
        MockResponse::Success(comment(true, 123)),
        vendor_error(503),
    ]
    .into_iter()
    .enumerate()
    {
        let f = setup("moderation-read-back", GRANTS);
        let value = comment(true, 123);
        stage(&f, true, value.clone());
        f.3.set_response_sequence_for_method(
            REVIEW_READ,
            "",
            vec![MockResponse::Success(value.clone()), read_back],
        );
        mock(&f, REVIEW_DELETE, MockResponse::OutcomeUnknown);
        let review_request = request(true, 123);
        let reply = call(&f, &review_request, "lost");
        let row =
            f.1.github_receipt("agent-fixture", "lost")
                .unwrap()
                .unwrap();
        let durable = row.effects[0].comment_deletion.as_ref().unwrap();
        assert_eq!(durable.comment, saved(&value));
        match index {
            0 => assert_eq!(
                reply,
                json!({"status":"completed","result":{"deleted":true,"comment":saved(&value)}})
            ),
            1 => {
                assert_eq!(reply["refusal_code"], "write_state_not_observed");
                assert_eq!(reply["comment"], saved(&value));
                assert_eq!(reply["retry_same_nonce"], true);
                assert!(row.effects[0].dispatch_attempted_at.is_none());
                for id in 1..=9 {
                    stage(&f, false, comment(false, id));
                    let reply = call(&f, &request(false, id), &format!("other-{id}"));
                    assert_eq!(reply["status"], "completed", "{reply}");
                }
                let mut changed = value.clone();
                changed["body"] = json!("Edited between attempts.");
                stage(&f, true, changed.clone());
                f.3.set_response_sequence_for_method(
                    REVIEW_READ,
                    "",
                    vec![MockResponse::Success(changed.clone())],
                );
                let next = call(&f, &review_request, "lost");
                assert_eq!(next["result"]["comment"], saved(&changed));
                let next_row =
                    f.1.github_receipt("agent-fixture", "lost")
                        .unwrap()
                        .unwrap();
                assert_eq!(
                    next_row.effects[0]
                        .comment_deletion
                        .as_ref()
                        .unwrap()
                        .first_attempt_at,
                    durable.first_attempt_at
                );
                assert_eq!(call(&f, &review_request, "lost"), next);
            }
            _ => assert_eq!(
                reply,
                json!({"status":"outcome_unknown","comment":saved(&value)})
            ),
        }
        if index != 1 {
            assert_eq!(call(&f, &review_request, "lost"), reply);
        }
        let calls: Vec<_> = f.3.requests().into_iter().map(|call| call.action).collect();
        assert_eq!(
            calls[..4],
            [REVIEW_READ, PERMISSION, REVIEW_DELETE, REVIEW_READ]
        );
        assert_eq!(calls.len(), if index == 1 { 34 } else { 4 });
    }
}

#[test]
fn stranger_deletion_refuses_every_author_tie() {
    let f = setup("moderation-ties", GRANTS);
    let mut cases = Vec::new();
    for association in [
        "COLLABORATOR",
        "CONTRIBUTOR",
        "MANNEQUIN",
        "MEMBER",
        "OWNER",
        "UNKNOWN",
    ] {
        cases.push(("author_association", json!(association)));
    }
    cases.extend([
        ("author_association", Value::Null),
        ("user", json!({"login":"ada", "type":"Bot"})),
        ("user", json!({"login":"ada"})),
        ("user", json!({"login":"ada", "type":"Unknown"})),
        ("user", json!({"type":"User"})),
    ]);
    for (i, (field, invalid)) in cases.into_iter().enumerate() {
        let mut value = comment(false, 123);
        if invalid.is_null() {
            value.as_object_mut().unwrap().remove(field);
        } else {
            value[field] = invalid;
        }
        let start = f.3.requests().len();
        stage(&f, false, value);
        let reply = call(&f, &request(false, 123), &format!("author-{i}"));
        assert_eq!(reply["refusal_code"], "comment_author_has_ties");
        assert_eq!(reply["transmission"], "not_sent");
        assert_eq!(f.3.requests().len() - start, 1);
    }
    for (i, permission) in [
        json!({"permission":"write","role_name":"write"}),
        json!({"permission":"read","role_name":"triage"}),
        json!({"permission":"none","role_name":"read"}),
        json!({"role_name":"none"}),
        json!({"permission":"read"}),
        json!({"permission":"unknown","role_name":"read"}),
        json!({"permission":"read","role_name":"custom"}),
    ]
    .into_iter()
    .enumerate()
    {
        stage(&f, false, comment(false, 123));
        mock(&f, PERMISSION, MockResponse::Success(permission));
        let start = f.3.requests().len();
        let reply = call(&f, &request(false, 123), &format!("role-{i}"));
        assert_eq!(reply["refusal_code"], "comment_author_has_ties");
        assert_eq!(reply["detail"]["author_login"], "ada");
        assert_eq!(reply["detail"]["author_association"], "NONE");
        assert_eq!(reply["transmission"], "not_sent");
        assert_eq!(f.3.requests().len() - start, 2);
    }
}

#[test]
fn stranger_deletion_is_closed_and_needs_the_vault_grant() {
    let f = setup("moderation-closed", GRANTS);
    for review in [false, true] {
        for (i, (field, value)) in [
            ("body", json!({})),
            ("query", json!({})),
            ("author_scope", json!("stranger")),
            ("target", json!({"comment_id":"123","username":"ada"})),
            ("target", json!({"comment_id":123})),
            ("target", json!({"comment_id":"+123"})),
            ("target", json!({"comment_id":"0"})),
            ("target", json!({"comment_id":"123/456"})),
            ("target", json!({})),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = request(review, 123);
            request[field] = value;
            let reply = call(&f, &request, &format!("shape-{review}-{i}"));
            assert!(
                reply["refusal_code"]
                    .as_str()
                    .unwrap()
                    .starts_with("request_field_forbidden"),
                "{reply}"
            );
        }
    }
    assert!(f.3.requests().is_empty());

    let db = Connection::open(f.0.path()).unwrap();
    db.execute("UPDATE grants SET action_selectors='[\"github.issue_comment.get\"]' WHERE grant_id='agent'", []).unwrap();
    for review in [false, true] {
        let reply = call(&f, &request(review, 123), &format!("no-vault-{review}"));
        assert_eq!(reply["status"], "refused", "{reply}");
    }
    assert!(f.3.requests().is_empty());
}

#[test]
fn stranger_deletion_keeps_unicode_characters_and_refuses_initial_404() {
    let f = setup("moderation-snapshot", GRANTS);
    mock(&f, ISSUE_READ, vendor_error(404));
    let missing = call(&f, &request(false, 123), "missing");
    assert_eq!(missing["refusal_code"], "not_present");
    assert_eq!(missing["transmission"], "not_sent");
    assert_eq!(call(&f, &request(false, 123), "missing"), missing);
    assert_eq!(f.3.requests().len(), 1);
    for (i, (association, permission, size)) in [
        ("FIRST_TIMER", "none", 20_001),
        ("FIRST_TIME_CONTRIBUTOR", "read", 20_000),
    ]
    .into_iter()
    .enumerate()
    {
        let mut value = comment(false, 123);
        value["body"] = json!("🙂".repeat(size));
        value["author_association"] = json!(association);
        stage(&f, false, value);
        mock(
            &f,
            PERMISSION,
            MockResponse::Success(json!({"permission":permission,"role_name":permission})),
        );
        let reply = call(&f, &request(false, 123), &format!("size-{i}"));
        let saved = &reply["result"]["comment"];
        assert_eq!(saved["body"], "🙂".repeat(20_000));
        assert_eq!(
            saved.get("body_cut"),
            (size > 20_000).then_some(&Value::Bool(true))
        );
    }
}

#[test]
fn stranger_deletion_reserves_the_tenth_slot_atomically_and_expires_it() {
    let f = setup("moderation-limit", GRANTS);
    for id in 1..=9 {
        stage(&f, false, comment(false, id));
        assert_eq!(
            call(&f, &request(false, id), &format!("first-{id}"))["status"],
            "completed"
        );
    }
    stage(&f, false, comment(false, 10));
    stage(&f, true, comment(true, 11));
    let barrier = std::sync::Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            call(&f, &request(false, 10), "candidate-10")
        });
        barrier.wait();
        let b = call(&f, &request(true, 11), "candidate-11");
        (a.join().unwrap(), b)
    });
    let (accepted, limited) = if a["status"] == "completed" {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(accepted["status"], "completed");
    assert_eq!(limited["refusal_code"], "deletion_limit_reached");
    assert_eq!(limited["transmission"], "not_sent");
    let deletes = || {
        f.3.requests()
            .iter()
            .filter(|call| matches!(call.action.as_str(), ISSUE_DELETE | REVIEW_DELETE))
            .count()
    };
    assert_eq!(deletes(), 10);

    // Move one first attempt outside the 24-hour window. The receipt itself
    // is still recent, and all other slots are still occupied.
    let db = Connection::open(f.0.path()).unwrap();
    db.execute(
        "UPDATE github_bot_receipt SET effects=json_set(effects,
        '$[0].comment_deletion.first_attempt_at', ?1) WHERE request_nonce='first-1'",
        [plexus_core::now_ms() - 24 * 60 * 60 * 1000],
    )
    .unwrap();
    stage(&f, true, comment(true, 12));
    assert_eq!(
        call(&f, &request(true, 12), "tomorrow")["status"],
        "completed"
    );
    assert_eq!(deletes(), 11);
}

type Sample = (&'static str, Value, Vec<Value>, Vec<Value>, Value);

pub(super) fn reply_samples() -> Vec<Sample> {
    let issue = comment(false, 123);
    let review = comment(true, 123);
    let mut member = issue.clone();
    member["author_association"] = json!("MEMBER");
    let before_delete = |value: &Value| vec![(200, value.clone()), (200, stranger_permission())];
    let success = |value: &Value| {
        let mut answers = before_delete(value);
        answers.push((204, Value::Null));
        answers
    };
    let mut unknown = before_delete(&issue);
    unknown.extend([(500, Value::Null), (403, Value::Null)]);
    let mut samples = Vec::new();
    for (name, review, responses, expected) in [
        (
            "delete-issue-comment-deleted",
            false,
            success(&issue),
            "completed",
        ),
        (
            "delete-review-comment-deleted",
            true,
            success(&review),
            "completed",
        ),
        (
            "delete-comment-author-has-ties",
            false,
            vec![(200, member)],
            "comment_author_has_ties",
        ),
        (
            "delete-comment-not-present",
            false,
            vec![(404, Value::Null)],
            "not_present",
        ),
        (
            "delete-comment-outcome-unknown",
            false,
            unknown,
            "outcome_unknown",
        ),
        (
            "delete-comment-limit-reached",
            false,
            before_delete(&issue),
            "deletion_limit_reached",
        ),
    ] {
        let mut all = Vec::new();
        if expected == "deletion_limit_reached" {
            for id in 1..=10 {
                all.extend(success(&comment(false, id)));
            }
        }
        let skip = all.len();
        all.extend(responses.clone());
        let run = super::v22::Run::with_grants(all, "", GRANTS);
        if skip != 0 {
            for id in 1..=10 {
                assert_eq!(
                    run.call_nonce(&request(false, id), &format!("prior-{id}"))["result"]["status"],
                    "completed"
                );
            }
        }
        let request = request(review, 123);
        let reply = run.call(&request);
        let result = &reply["result"];
        assert_eq!(
            result["refusal_code"]
                .as_str()
                .unwrap_or_else(|| result["status"].as_str().unwrap()),
            expected,
            "{name}: {reply}"
        );
        if expected == "outcome_unknown" {
            assert_eq!(result["comment"], saved(&issue));
            assert_eq!(run.call(&request), reply);
        }
        let wire = run.wire();
        assert_eq!(wire.len(), skip + responses.len(), "{name}: {reply}");
        run.server.join().unwrap();
        let (writes, reads): (Vec<_>, Vec<_>) = wire.into_iter().skip(skip).zip(responses)
            .map(|((line, body), (status, response))| json!({"request_line":line,"request_body":body,"status":status,"response":response}))
            .partition(|call| call["request_line"].as_str().unwrap().starts_with("DELETE "));
        samples.push((name, request, reads, writes, reply));
    }
    samples
}
