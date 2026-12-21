use super::*;

const AGENT: &str = "agent-fixture";
const HANDLE: &str = "app-fixture";
const NONCE: &str = "read-back-nonce";
const ACTIONS: &[(&str, &str)] = &[
    ("close_issue", "write"),
    ("add_issue_comment", "write"),
    ("github.issue.get", "read"),
];

fn close() -> Value {
    json!({"verb":"issue close","repository":"org/repo","number":"42","comment":"done"})
}

fn send(fixture: &Setup, request: &Value, id: &str) -> Value {
    let (_, store, engine, _, scope) = fixture;
    bot_request_scoped(
        store,
        engine,
        plexus_core::github::AFT_PRINCIPAL,
        Some(scope),
        request,
        NONCE,
        id,
        id,
        plexus_core::now_ms(),
    )
}

fn actions(fixture: &Setup) -> Vec<String> {
    fixture
        .3
        .requests()
        .iter()
        .map(|request| request.action.clone())
        .collect()
}

fn receipt(fixture: &Setup) -> plexus_core::github::receipt::Receipt {
    fixture.1.github_receipt(AGENT, NONCE).unwrap().unwrap()
}

fn mock(fixture: &Setup, action: &str, response: MockResponse) {
    fixture.3.set_response_for_method(action, "", response);
}

fn mock_close_timeout(fixture: &Setup) {
    mock(
        fixture,
        "add_issue_comment",
        MockResponse::Success(
            json!({"id":9,"html_url":"https://github.com/org/repo/issues/42#issuecomment-9"}),
        ),
    );
    mock(fixture, "close_issue", MockResponse::OutcomeUnknown);
}

macro_rules! reply_fixture {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/github_facade/",
            $name,
            ".json"
        )))
        .unwrap()
    };
}

#[test]
fn close_timeout_with_closed_read_back_completes_and_replays() {
    let f = setup("read-back-confirmed", ACTIONS);
    mock_close_timeout(&f);
    mock(
        &f,
        "github.issue.get",
        MockResponse::Success(json!({"number":42,"state":"closed","state_reason":"completed"})),
    );
    let reply = send(&f, &close(), "closed");
    assert_eq!(reply, reply_fixture!("close-read-back-completed"));
    let settled = receipt(&f);
    assert_eq!(settled.state, "completed");
    assert!(settled
        .effects
        .iter()
        .all(|effect| effect.outcome.is_some()));
    assert_eq!(settled.outcome, Some(reply["result"].clone()));
    let db = Connection::open(f.0.path()).unwrap();
    let (reason, reconciled): (String, String) = db.query_row(
        "SELECT reason_code,reconciliation_of FROM audit_journal WHERE request_id='closed' AND action='github.bot_request'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(reason, "confirmed_by_read_back");
    assert_eq!(Some(reconciled), settled.effects[1].request_id);
    assert_eq!(send(&f, &close(), "replay"), reply);
    assert_eq!(
        actions(&f),
        ["add_issue_comment", "close_issue", "github.issue.get"]
    );
    assert_eq!(
        f.3.requests()[2].args,
        json!({"owner":"org","repo":"repo","issue_number":42})
    );
    assert_eq!(
        f.1.github_bot_reads_in_window(HANDLE, plexus_core::now_ms())
            .unwrap(),
        1
    );
}

#[test]
fn close_timeout_with_open_read_back_retries_only_the_state_leg() {
    let f = setup("read-back-not-observed", ACTIONS);
    mock_close_timeout(&f);
    mock(
        &f,
        "github.issue.get",
        MockResponse::Success(json!({"number":42,"state":"open"})),
    );
    let reply = send(&f, &close(), "first");
    assert_eq!(reply, reply_fixture!("close-read-back-not-observed"));
    let released = receipt(&f);
    assert_eq!(released.state, "pending");
    assert!(released.claim_owner.is_none());
    assert!(released.effects[0].outcome.is_some());
    assert!(released.effects[1].outcome.is_none());
    assert!(released.effects[1].dispatch_attempted_at.is_none());
    assert_eq!(
        actions(&f),
        ["add_issue_comment", "close_issue", "github.issue.get"]
    );

    mock(
        &f,
        "close_issue",
        MockResponse::Success(json!({"state":"closed","state_reason":"completed"})),
    );
    assert_eq!(
        send(&f, &close(), "retry"),
        reply_fixture!("close-read-back-completed")
    );
    assert_eq!(receipt(&f).state, "completed");
    assert_eq!(
        actions(&f),
        [
            "add_issue_comment",
            "close_issue",
            "github.issue.get",
            "close_issue"
        ]
    );
}

#[test]
fn close_timeout_with_failed_read_back_stays_unknown() {
    let f = setup("read-back-failed", ACTIONS);
    mock_close_timeout(&f);
    mock(&f, "github.issue.get", MockResponse::OutcomeUnknown);
    let reply = send(&f, &close(), "read-timed-out");
    assert_eq!(reply, reply_fixture!("close-read-back-unknown"));
    let unknown = receipt(&f);
    assert_eq!(unknown.state, "outcome_unknown");
    assert!(unknown.effects[0].outcome.is_some());
    assert!(unknown.effects[1].outcome.is_none());
    assert!(unknown.effects[1].dispatch_attempted_at.is_some());
    assert_eq!(send(&f, &close(), "replay"), reply);
    assert_eq!(
        actions(&f),
        ["add_issue_comment", "close_issue", "github.issue.get"]
    );
}

#[test]
fn comment_timeout_leaves_the_following_close_unsent_without_a_read() {
    let f = setup("read-back-no-comment-read", ACTIONS);
    mock(&f, "add_issue_comment", MockResponse::OutcomeUnknown);
    let reply = send(&f, &close(), "comment-timed-out");
    assert_eq!(reply, reply_fixture!("comment-timeout-unknown"));
    let unknown = receipt(&f);
    assert_eq!(unknown.state, "outcome_unknown");
    assert!(unknown.effects[0].dispatch_attempted_at.is_some());
    assert!(unknown.effects[1].dispatch_attempted_at.is_none());
    assert_eq!(send(&f, &close(), "replay"), reply);
    assert_eq!(actions(&f), ["add_issue_comment"]);
    assert_eq!(
        f.1.github_bot_reads_in_window(HANDLE, plexus_core::now_ms())
            .unwrap(),
        0
    );
}

#[test]
fn read_back_requires_an_exact_agent_grant() {
    let f = setup("read-back-no-grant", ACTIONS);
    let db = Connection::open(f.0.path()).unwrap();
    db.execute(
        "UPDATE grants SET action_selectors=?1 WHERE grant_id='agent'",
        [r#"["close_issue","add_issue_comment"]"#],
    )
    .unwrap();
    mock_close_timeout(&f);
    assert_eq!(
        send(&f, &close(), "no-read-grant"),
        reply_fixture!("close-read-back-unknown")
    );
    assert_eq!(actions(&f), ["add_issue_comment", "close_issue"]);
    assert_eq!(
        f.1.github_bot_reads_in_window(HANDLE, plexus_core::now_ms())
            .unwrap(),
        0
    );
}

#[test]
fn read_back_budget_exhaustion_preserves_unknown_and_sends_no_get() {
    use plexus_core::storage::github_bot_reads_store::BotRateLimit;
    let f = setup("read-back-no-budget", ACTIONS);
    let now = plexus_core::now_ms();
    f.1.record_github_bot_rate_limit(
        HANDLE,
        BotRateLimit {
            remaining: 0,
            reset_at_ms: now + 60_000,
        },
        now,
    )
    .unwrap();
    mock_close_timeout(&f);
    assert_eq!(
        send(&f, &close(), "no-read-budget"),
        reply_fixture!("close-read-back-unknown")
    );
    assert_eq!(receipt(&f).state, "outcome_unknown");
    assert_eq!(actions(&f), ["add_issue_comment", "close_issue"]);
}

#[test]
fn close_timeout_with_ambiguous_read_back_stays_unknown() {
    for current in [
        json!({"number":43,"state":"closed"}),
        json!({"number":42,"state":"maybe"}),
        json!({"number":42,"state":"closed"}),
    ] {
        let f = setup("read-back-ambiguous", ACTIONS);
        let mut request = close();
        request["reason"] = json!("not_planned");
        mock_close_timeout(&f);
        mock(&f, "github.issue.get", MockResponse::Success(current));
        assert_eq!(
            send(&f, &request, "ambiguous"),
            reply_fixture!("close-read-back-unknown")
        );
        assert_eq!(receipt(&f).state, "outcome_unknown");
        assert_eq!(
            actions(&f),
            ["add_issue_comment", "close_issue", "github.issue.get"]
        );
    }
}

#[test]
fn pull_request_ready_timeout_uses_the_second_get_and_the_normal_projection() {
    let f = setup(
        "read-back-pr-ready",
        &[
            ("github.pull_request.get", "read"),
            ("mark_pull_request_ready", "write"),
        ],
    );
    let url = "https://github.com/org/repo/pull/42";
    let before = json!({"number":42,"node_id":"PR_42","html_url":url,"draft":true,
        "user":{"login":"app-fixture[bot]","type":"Bot"}});
    let mut after = before.clone();
    after["draft"] = json!(false);
    f.3.set_response_sequence_for_method(
        "github.pull_request.get",
        "",
        vec![MockResponse::Success(before), MockResponse::Success(after)],
    );
    mock(&f, "mark_pull_request_ready", MockResponse::OutcomeUnknown);
    let request = json!({"verb":"pr ready","repository":"org/repo","number":"42","undo":false});
    let reply = send(&f, &request, "pr-ready");
    assert_eq!(
        reply["result"],
        json!({"status":"completed","result":{"draft":false,"number":42,"url":url}})
    );
    assert_eq!(
        actions(&f),
        [
            "github.pull_request.get",
            "mark_pull_request_ready",
            "github.pull_request.get"
        ]
    );
    assert_eq!(send(&f, &request, "replay"), reply);
}
