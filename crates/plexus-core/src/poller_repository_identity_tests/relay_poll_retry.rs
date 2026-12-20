use super::*;
use crate::scheduler::{RelayPollingHealth, Scheduler};
use crate::storage::relay::{CommitOutcome, DropReason, Event, Hello};

const ACTION: &str = "list_pull_requests";
const CADENCE: i64 = 300_000;
const SLOW_CADENCE: i64 = 1_800_000;

struct HealthyRelay;

impl RelayPollingHealth for HealthyRelay {
    fn slow_polling(&self) -> bool {
        true
    }
}

fn hello(store: &PlexusStore, stream: &str) {
    store
        .relay_hello(
            "github",
            &Hello {
                v: 1,
                source: "github".into(),
                stream_id: stream.into(),
                next_seq: 1,
                oldest_seq: 1,
                last_acked_seq: 0,
            },
        )
        .unwrap();
}

fn mark(store: &PlexusStore, seq: u64) {
    let comment: Event = serde_json::from_value(json!({
        "seq": seq, "delivery_id": format!("comment-{seq}"), "event": "issue_comment",
        "action": "created", "installation_id": 42, "received_at": "2030-10-08T09:00:00.000Z",
        "stub": null, "body": {
            "repository": {"id": 101, "full_name": "owner/repo"},
            "issue": {"number": 7, "pull_request": {}}
        }
    }))
    .unwrap();
    assert_eq!(
        store
            .commit_relay_event_with_outcome("github", "stream", &comment)
            .unwrap(),
        CommitOutcome::Dropped(DropReason::PrCommentReread)
    );
}

type TestScheduler = Scheduler<StubCredentialSource, CheckedTransport>;

fn scheduler(f: &Fixture) -> TestScheduler {
    Scheduler::new(
        f.engine.clone(),
        crate::storage::DEFAULT_AUDIT_RETENTION_DAYS * 86_400_000,
    )
}

fn stored(s: &TestScheduler, id: &str) -> TriggerSubscription {
    s.store().subscription(PRINCIPAL, id).unwrap().unwrap()
}

fn due(s: &TestScheduler, id: &str, at: i64) -> bool {
    s.due_now(&[PRINCIPAL.into()], at)
        .iter()
        .any(|watch| watch.subscription_id == id)
}

// Scheduling time is injected. Use the persisted attempt time as the origin
// for each next pass; no test waits for transport latency or a wall-clock tick.
fn inconclusive(s: &TestScheduler, id: &str, at: i64) -> i64 {
    let outcomes = s.run_pass(&[PRINCIPAL.into()], at);
    let matching: Vec<_> = outcomes
        .iter()
        .filter(|o| o.subscription_id == id)
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected one list attempt at {at}: {outcomes:?}"
    );
    assert_eq!(
        matching[0].cycle,
        PollCycle::Inconclusive {
            code: "outcome_unknown".into()
        }
    );
    stored(s, id).last_polled_at_ms.unwrap()
}

fn assert_retry(s: &TestScheduler, id: &str, attempt: i64, base_ms: i64) -> i64 {
    assert!(
        !due(s, id, attempt + base_ms - 1),
        "retry was early for {base_ms}ms"
    );
    let latest = attempt + base_ms * 11 / 10;
    assert!(due(s, id, latest), "retry missed the {base_ms}ms window");
    latest
}

#[test]
fn marker_retries_double_up_to_the_healthy_relay_cadence() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    f.watch("list_issues");
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f).with_relay_health(Arc::new(HealthyRelay));
    hello(&f.store, "stream");
    mark(&f.store, 1);

    let mut at = now_ms();
    for (n, base_ms) in [60_000, 120_000, 240_000, 480_000, 960_000]
        .into_iter()
        .enumerate()
    {
        let attempted = inconclusive(&s, &id, at);
        assert_eq!(stored(&s, &id).consecutive_vendor_failures, 0);
        assert_eq!(
            f.mock
                .requests()
                .iter()
                .filter(|request| request.action == ACTION)
                .count(),
            n + 1
        );
        at = assert_retry(&s, &id, attempted, base_ms);
    }
    for _ in 0..2 {
        let attempted = inconclusive(&s, &id, at);
        at = attempted + SLOW_CADENCE;
        assert!(!due(&s, &id, at - 1));
        assert!(due(&s, &id, at));
    }
}

#[test]
fn successful_commit_returns_the_watch_to_ordinary_cadence() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f);
    hello(&f.store, "stream");
    mark(&f.store, 1);
    let attempt = inconclusive(&s, &id, now_ms());
    let retry = assert_retry(&s, &id, attempt, 60_000);

    f.mock
        .set_response_for_method(ACTION, "", MockResponse::Success(json!([])));
    let outcomes = s.run_pass(&[PRINCIPAL.into()], retry);
    assert!(matches!(outcomes.as_slice(), [o] if matches!(o.cycle, PollCycle::Completed { .. })));
    let watch = stored(&s, &id);
    assert_eq!(
        watch.relay_poll_retry_s, None,
        "success must clear relay retry state"
    );
    let attempt = watch.last_polled_at_ms.unwrap();
    assert!(!due(&s, &id, attempt + CADENCE - 1));
    assert!(due(&s, &id, attempt + CADENCE));

    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let attempt = inconclusive(&s, &id, attempt + CADENCE);
    assert!(!due(&s, &id, attempt + CADENCE - 1));
    assert!(due(&s, &id, attempt + CADENCE));
}

#[test]
fn scheduled_and_backstop_inconclusive_polls_wait_the_normal_cadence() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f);
    hello(&f.store, "stream");
    let first = inconclusive(&s, &id, now_ms());
    let scheduled = inconclusive(&s, &id, first + CADENCE);
    assert!(!due(&s, &id, scheduled + CADENCE - 1));
    assert!(due(&s, &id, scheduled + CADENCE));

    f.store.relay_disconnected().unwrap();
    let backstop = inconclusive(&s, &id, scheduled + 1);
    assert!(!due(&s, &id, backstop + CADENCE - 1));
    assert!(due(&s, &id, backstop + CADENCE));

    hello(&f.store, "new-stream");
    let reset = inconclusive(&s, &id, backstop + 1);
    assert!(!due(&s, &id, reset + CADENCE - 1));
    assert!(due(&s, &id, reset + CADENCE));
}

#[test]
fn newer_marker_makes_the_watch_immediately_due_and_restarts_at_sixty_seconds() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f);
    hello(&f.store, "stream");
    mark(&f.store, 1);

    let first = inconclusive(&s, &id, now_ms());
    let retry = assert_retry(&s, &id, first, 60_000);
    let second = inconclusive(&s, &id, retry);
    assert_retry(&s, &id, second, 120_000);
    assert!(!due(&s, &id, second + 1));

    mark(&f.store, 2);
    let remarked = inconclusive(&s, &id, second + 1);
    assert_retry(&s, &id, remarked, 60_000);
}

#[test]
fn finishing_an_in_flight_poll_does_not_consume_a_new_marker() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    hello(&f.store, "stream");
    mark(&f.store, 1);
    let started_at = now_ms();
    f.store
        .record_poll_attempt(PRINCIPAL, &id, started_at)
        .unwrap();
    mark(&f.store, 2);

    assert_eq!(
        f.store
            .record_relay_poll_inconclusive(PRINCIPAL, &id, started_at)
            .unwrap(),
        None
    );
    f.store
        .commit_poll_success(PRINCIPAL, GITHUB, &id, &json!({}), &[], started_at, None)
        .unwrap();
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f);
    let attempted = inconclusive(&s, &id, started_at + 1);
    assert_retry(&s, &id, attempted, 60_000);
}

#[test]
fn retry_delay_survives_reopening_the_store() {
    let (path, credentials, mock, id, second) = {
        let f = Fixture::new(false);
        let id = f.watch(ACTION).subscription_id;
        f.mock
            .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
        let s = scheduler(&f);
        hello(&f.store, "stream");
        mark(&f.store, 1);
        let first = inconclusive(&s, &id, now_ms());
        let second = inconclusive(&s, &id, first + 66_000);
        (f.path, f.credentials, f.mock, id, second)
    };
    let store = PlexusStore::open(&descriptor(&path)).unwrap();
    let transport = CheckedTransport {
        mock,
        path: path.to_path_buf(),
    };
    let s = Scheduler::new(
        GovernanceEngine::new(Arc::new(store), credentials, Arc::new(transport)),
        crate::storage::DEFAULT_AUDIT_RETENTION_DAYS * 86_400_000,
    );
    let retry = assert_retry(&s, &id, second, 120_000);
    let third = inconclusive(&s, &id, retry);
    assert_retry(&s, &id, third, 240_000);
}

#[test]
fn definitive_failure_clears_the_relay_retry_and_waits_for_vendor_backoff() {
    let f = Fixture::new(false);
    let id = f.watch(ACTION).subscription_id;
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let s = scheduler(&f);
    hello(&f.store, "stream");
    mark(&f.store, 1);
    let first = inconclusive(&s, &id, now_ms());
    f.mock.set_response_for_method(
        ACTION,
        "",
        MockResponse::VendorError {
            code: "vendor_down".into(),
            message: "unavailable".into(),
        },
    );
    let outcomes = s.run_pass(&[PRINCIPAL.into()], first + 66_000);
    assert!(
        matches!(outcomes.as_slice(), [o] if matches!(o.cycle, PollCycle::VendorFailed { .. }))
    );
    let watch = stored(&s, &id);
    assert_eq!(watch.consecutive_vendor_failures, 1);
    assert_eq!(watch.relay_poll_retry_s, None);
    let attempt = watch.last_polled_at_ms.unwrap();
    assert!(!due(&s, &id, attempt + 2 * CADENCE - 1));
    assert!(due(&s, &id, attempt + 2 * CADENCE * 11 / 10));

    mark(&f.store, 2);
    f.mock
        .set_response_for_method(ACTION, "", MockResponse::OutcomeUnknown);
    let attempt = inconclusive(&s, &id, attempt + 1);
    assert_eq!(stored(&s, &id).consecutive_vendor_failures, 1);
    assert!(!due(&s, &id, attempt + 2 * CADENCE - 1));
    assert!(due(&s, &id, attempt + 2 * CADENCE * 11 / 10));
}
