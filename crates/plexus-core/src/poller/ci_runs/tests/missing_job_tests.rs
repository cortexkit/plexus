//! A failed run whose webhook arrived without the one of its failed job.

use super::*;
use crate::storage::relay::{CommitOutcome, DropReason, Event, Hello};

const MINUTE: i64 = 60_000;

/// A watch without any poll yet, whose webhooks arrive already.
fn unpolled() -> Fixture {
    let f = Fixture::new();
    f.store
        .relay_hello(
            "github",
            &Hello {
                v: 1,
                source: "github".into(),
                stream_id: "stream".into(),
                next_seq: 1,
                oldest_seq: 1,
                last_acked_seq: 0,
            },
        )
        .unwrap();
    f
}

/// A watch that was polled at `f.now`, before any of the webhooks.
fn watched() -> Fixture {
    let f = unpolled();
    assert_eq!(f.poll_checked(0), 0);
    f
}

fn deliver(f: &Fixture, field: &str, item: Value) -> CommitOutcome {
    let cursor = f.store.relay_cursor("github").unwrap().unwrap();
    let seq = cursor.committed_seq + 1;
    let mut body = json!({"repository": {"id": 101, "full_name": "owner/repo"}});
    body[field] = item;
    f.store
        .commit_relay_event_with_outcome(
            "github",
            "stream",
            &Event {
                seq,
                delivery_id: format!("delivery-{seq}"),
                event: field.into(),
                action: Some("completed".into()),
                installation_id: 42,
                received_at: iso8601::format_millis(f.now + 2 * MINUTE),
                stub: None,
                body,
            },
        )
        .unwrap()
}

/// A run that ended a minute after `f.now`, known by its webhook and found by
/// every later discovery.
fn ended(f: &Fixture, id: i64, conclusion: &str, jobs: Vec<Value>) {
    let run = run(id, 1, f.now, "completed", Some(conclusion));
    assert_eq!(
        deliver(f, "workflow_run", run.clone()),
        CommitOutcome::Stored
    );
    f.add(run, jobs, true);
}

fn failed_job(f: &Fixture, id: i64, run: i64) -> Value {
    let mut job = job(id, f.now + MINUTE, Some("failure"));
    job["run_id"] = json!(run);
    job["run_attempt"] = json!(1);
    job
}

/// How many requests a poll `minutes` after `f.now` sends, and what it stores.
/// Two requests look for new runs.
fn poll_at(f: &Fixture, minutes: i64) -> (usize, usize) {
    let before = f.requests().len();
    let cycle = TestPoller::new(f.engine.clone()).poll_ci_runs_at(
        PRINCIPAL,
        &f.watch(),
        f.now + minutes * MINUTE,
    );
    let PollCycle::Completed { inserted, .. } = cycle else {
        panic!("{cycle:?}");
    };
    (f.requests().len() - before, inserted)
}

#[test]
fn a_failed_job_that_no_webhook_brought_is_read_after_three_minutes() {
    let f = watched();
    let job = failed_job(&f, 11, 1);
    ended(&f, 1, "failure", vec![job.clone()]);

    // It ended one minute after the start, so its job can still be on its way.
    assert_eq!(poll_at(&f, 3), (2, 0));
    assert_eq!(poll_at(&f, 5), (4, 1));
    let kinds: Vec<_> = f.events().into_iter().map(|(kind, _, _)| kind).collect();
    assert_eq!(kinds, ["ci_run", "ci_job"]);
    assert_eq!(f.cursor()["open"], json!({}));

    // The webhook comes after all, and later polls find the run again.
    assert_eq!(
        deliver(&f, "workflow_job", job),
        CommitOutcome::Dropped(DropReason::AlreadyDelivered)
    );
    assert_eq!(poll_at(&f, 10), (2, 0));
    let notices: Vec<_> = f.markers().into_iter().map(|row| row.event_name).collect();
    assert_eq!(notices, ["github_ci_run_completed", "github_ci_job_failed"]);
    assert!(f.gaps().is_empty());
}

/// The first poll can be late, for example because this computer slept. A watch
/// that somebody made by hand has no position until then.
#[test]
fn a_job_that_got_lost_before_the_first_poll_is_read_by_it() {
    let f = unpolled();
    f.set_created_at(f.now);
    assert_eq!(f.cursor(), json!({}));
    ended(&f, 1, "failure", vec![failed_job(&f, 11, 1)]);
    assert_eq!(poll_at(&f, 5), (4, 1));
    let notices: Vec<_> = f.markers().into_iter().map(|row| row.event_name).collect();
    assert_eq!(notices, ["github_ci_run_completed", "github_ci_job_failed"]);
    assert_eq!(poll_at(&f, 10), (2, 0));
}

/// While the connection that polls GitHub Actions has no key, webhooks go to
/// the watch of CortexKit's GitHub app. Nobody polls that one. The poll of the
/// same repository has to look for its runs as well.
#[test]
fn a_run_or_a_job_that_came_through_the_app_counts_as_well() {
    let through_the_app = || {
        let f = watched();
        f.store
            .replace_github_app_repositories(
                &[crate::storage::github_app::AppRepository {
                    id: 101,
                    full_name: "OWNER/Repo".into(),
                    installation_id: 42,
                }],
                &[],
                f.now,
            )
            .unwrap();
        f.store
            .create_github_app_watch("owner/repo", "project", f.now)
            .unwrap();
        f
    };
    let works = |f: &Fixture, works: bool| {
        let status = if works { "active" } else { "auth_required" };
        f.sql(&format!("UPDATE connections SET status='{status}'"));
    };
    let watches = |f: &Fixture| -> Vec<String> {
        f.conn()
            .prepare("SELECT connection_id FROM trigger_events ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };

    let f = through_the_app();
    works(&f, false);
    ended(&f, 1, "failure", vec![failed_job(&f, 11, 1)]);
    works(&f, true);
    assert_eq!(watches(&f), ["github-app"]);
    // The poll keeps the run beside its job. Only the job is news.
    assert_eq!(poll_at(&f, 5), (4, 2));
    let notices: Vec<_> = f.markers().into_iter().map(|row| row.event_name).collect();
    assert_eq!(notices, ["github_ci_run_completed", "github_ci_job_failed"]);
    assert_eq!(poll_at(&f, 10), (2, 0));

    let f = through_the_app();
    let job = failed_job(&f, 11, 1);
    ended(&f, 1, "failure", vec![job.clone()]);
    works(&f, false);
    assert_eq!(deliver(&f, "workflow_job", job), CommitOutcome::Stored);
    works(&f, true);
    assert_eq!(watches(&f), [CONNECTION, "github-app"]);
    assert_eq!(poll_at(&f, 5), (2, 0));
}

/// A poll and a webhook must give the same job the same name. The name is part
/// of the event's key, so with two of them the job would be announced twice.
#[test]
fn a_job_is_announced_once_under_the_same_name_whoever_brings_it_first() {
    for (conclusion, name) in [
        ("failure", Some("github_ci_job_failed")),
        ("timed_out", Some("github_ci_job_failed")),
        ("success", Some("github_ci_job_completed")),
        ("cancelled", Some("github_ci_job_completed")),
        ("skipped", None),
    ] {
        for webhook_first in [true, false] {
            let f = watched();
            let mut job = failed_job(&f, 11, 1);
            job["conclusion"] = json!(conclusion);
            f.add(
                run(1, 1, f.now, "completed", Some("cancelled")),
                vec![job.clone()],
                true,
            );
            let by_webhook = |first: bool| {
                let expected = match (name, first) {
                    (None, _) => CommitOutcome::Dropped(DropReason::SkippedJob),
                    (Some(_), true) => CommitOutcome::Stored,
                    (Some(_), false) => CommitOutcome::Dropped(DropReason::AlreadyDelivered),
                };
                let outcome = deliver(&f, "workflow_job", job.clone());
                assert_eq!(outcome, expected, "{conclusion}, webhook first: {first}");
            };
            if webhook_first {
                by_webhook(true);
            }
            assert_eq!(poll_at(&f, 5).0, 4);
            if !webhook_first {
                by_webhook(false);
            }
            let mut names: Vec<_> = f.markers().into_iter().map(|row| row.event_name).collect();
            names.sort();
            let mut expected: Vec<_> = name.into_iter().collect();
            expected.push("github_ci_run_completed");
            assert_eq!(
                names, expected,
                "{conclusion}, webhook first: {webhook_first}"
            );
        }
    }
}

/// An invalid workflow file, or a run that nobody approved.
#[test]
fn a_failed_run_that_never_had_a_job_is_read_once_and_says_nothing() {
    let f = watched();
    ended(&f, 1, "failure", vec![]);
    assert_eq!(poll_at(&f, 5), (4, 0));
    for minutes in [6, 10, 60] {
        assert_eq!(poll_at(&f, minutes), (2, 0), "after {minutes} minutes");
    }
    assert_eq!(f.markers().len(), 1);
    assert!(f.gaps().is_empty());
}

#[test]
fn a_run_that_needs_no_explanation_costs_no_read() {
    let f = watched();
    let job = failed_job(&f, 11, 1);
    ended(&f, 1, "failure", vec![job.clone()]);
    assert_eq!(deliver(&f, "workflow_job", job), CommitOutcome::Stored);
    for (id, conclusion) in [(2, "success"), (3, "cancelled"), (4, "startup_failure")] {
        ended(&f, id, conclusion, vec![]);
    }
    assert_eq!(poll_at(&f, 5), (2, 0));
    assert_eq!(poll_at(&f, 10), (2, 0));

    // A poll reads the jobs of the runs that it finds itself.
    f.add(
        run(5, 1, f.now + 10 * MINUTE, "completed", Some("failure")),
        vec![],
        true,
    );
    assert_eq!(poll_at(&f, 15), (4, 1));
    assert_eq!(poll_at(&f, 20), (2, 0));
}

#[test]
fn runs_beyond_the_request_limit_wait_for_the_next_poll() {
    let f = watched();
    for id in 1..=4 {
        ended(&f, id, "timed_out", vec![failed_job(&f, 10 + id, id)]);
    }
    assert_eq!(poll_at(&f, 5), (8, 3));
    assert_eq!(
        f.cursor()["open"],
        json!({"4:1": {"created": f.now + MINUTE, "repo": 101, "checked": -1}})
    );
    assert_eq!(poll_at(&f, 10), (4, 1));
    assert_eq!(poll_at(&f, 15), (2, 0));
    let read = f
        .requests()
        .iter()
        .filter(|request| request.action == JOBS_READ)
        .count();
    assert_eq!(read, 4, "each run's jobs are read once");
}

/// GitHub didn't answer, so nothing is known about the jobs yet.
#[test]
fn a_failed_read_is_repeated() {
    let f = watched();
    ended(&f, 1, "failure", vec![failed_job(&f, 11, 1)]);
    f.fail(JOBS_READ, 1, 1, 1, "http_502");
    assert!(!matches!(f.poll(1), PollCycle::Completed { .. }));
    f.script.lock().unwrap().failures.clear();
    assert_eq!(poll_at(&f, 10), (4, 1));
}
