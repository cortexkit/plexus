use super::*;

const MIRROR_CONNECTION: &str = "conn-github-mirrored";

fn empty_store_engine() -> (
    Arc<PlexusStore>,
    Arc<MockTransport>,
    GovernanceEngine<StubCredentialSource, MockTransport>,
) {
    let descriptor = crate::storage::plexus_store_descriptor(crate::test_scratch::store_path());
    let store = Arc::new(PlexusStore::open(&descriptor).unwrap());
    let transport = Arc::new(MockTransport::default());
    let engine = GovernanceEngine::new(
        Arc::clone(&store),
        Arc::new(StubCredentialSource::default()),
        Arc::clone(&transport),
    );
    (store, transport, engine)
}

fn mirror(store: &PlexusStore, id: &str, cursor_kind: &str, status: &str) {
    let body = json!({
        "kind": "subscription", "subscription_id": id, "principal": "direct",
        "connection_id": MIRROR_CONNECTION, "action": "read_action", "cadence_s": 30,
        "cursor_kind": cursor_kind, "cursor_state": {}, "schema_hash": "hash-read",
        "fixed_args": {"owner":"octo", "repo":"test"}, "status": status,
        "suspended_reason": (status == "suspended").then_some("operator_paused"),
        "created_at_ms": now_ms(), "outside": false,
    });
    store
        .observe_fleet_watch(&format!("s.{id}"), 1, &body.to_string())
        .unwrap();
}

#[test]
fn non_holder_does_not_select_or_attempt_mirrored_watches_without_connections() {
    let (store, transport, engine) = empty_store_engine();
    let ids = ["without-catalog", "no-cursor-shape", "no-ci-actions"];
    for (id, kind) in ids
        .into_iter()
        .zip(["sync_token", "sorted_head", "ci_runs"])
    {
        mirror(&store, id, kind, "active");
    }
    let scheduler = Scheduler::new(engine, 86_400_000)
        .with_connector_home_check(|| true)
        .with_github_watch_check(|| false)
        .with_fleet_watches();

    let report = scheduler.run_pass_report(&principals(), now_ms());

    assert_eq!(report.selection_failures, 0);
    assert!(
        report.outcomes.is_empty(),
        "non-holder attempted mirrored watches: {:?}",
        report.outcomes
    );
    assert!(scheduler.due_now(&principals(), now_ms()).is_empty());
    assert!(transport.requests().is_empty());
    for id in ids {
        let watch = stored(&store, id);
        assert_eq!(watch.status, "active", "{id}");
        assert_eq!(watch.last_polled_at_ms, None, "{id}");
    }
}

#[test]
fn holder_records_local_refusals_at_cadence_without_suspending_mirrors() {
    let (store, transport, engine) = empty_store_engine();
    let cases = [
        ("without-catalog", "sync_token", "action_not_found"),
        ("no-cursor-shape", "sorted_head", "cursor_kind_unsupported"),
        ("no-ci-actions", "ci_runs", "action_not_found"),
    ];
    for (id, kind, _) in cases {
        mirror(&store, id, kind, "active");
    }
    let scheduler = Scheduler::new(engine, 86_400_000)
        .with_connector_home_check(|| false)
        .with_github_watch_check(|| true)
        .with_fleet_watches();

    let report = scheduler.run_pass_report(&principals(), now_ms());

    assert_eq!(report.selection_failures, 0);
    assert_eq!(report.poll_counts(), (3, 0));
    assert!(transport.requests().is_empty());
    for (id, _, code) in cases {
        let outcome = report
            .outcomes
            .iter()
            .find(|row| row.subscription_id == id)
            .unwrap();
        assert_eq!(outcome.cycle, PollCycle::Inconclusive { code: code.into() });
        let watch = stored(&store, id);
        assert_eq!(watch.status, "active", "{id}");
        assert_eq!(watch.suspended_reason, None, "{id}");
        assert_eq!(watch.consecutive_vendor_failures, 0, "{id}");
        assert!(watch.last_polled_at_ms.is_some(), "{id}");
    }
    assert!(scheduler.run_pass(&principals(), now_ms()).is_empty());
}

#[test]
fn lease_lost_after_selection_cannot_start_a_mirrored_poll() {
    let (store, transport, engine) = empty_store_engine();
    let id = "lease-lost";
    mirror(&store, id, "sync_token", "active");
    let held = Arc::new(AtomicBool::new(true));
    let scheduler = Scheduler::new(engine, 86_400_000)
        .with_github_watch_check({
            let held = Arc::clone(&held);
            move || held.load(Ordering::Relaxed)
        })
        .with_fleet_watches();
    // The second budget read is at the head of the candidate loop, after SQL
    // selection has completed. The final sweep checks the budget once more.
    let reads = std::cell::Cell::new(0);
    let clock = || {
        let previous = reads.replace(reads.get() + 1);
        if previous == 1 {
            held.store(false, Ordering::Relaxed);
        }
        std::time::Instant::now()
    };

    let report = scheduler.run_pass_report_with_clock(&principals(), now_ms(), Some(&clock));

    assert_eq!(
        reads.get(),
        3,
        "the watch was selected before the lease was lost"
    );
    assert!(report.outcomes.is_empty());
    assert_eq!(stored(&store, id).status, "active");
    assert_eq!(stored(&store, id).last_polled_at_ms, None);
    assert!(transport.requests().is_empty());
}

#[test]
fn a_local_only_watch_still_suspends_for_missing_action() {
    let (store, transport, engine) = empty_store_engine();
    let id = "kept-local";
    mirror(&store, id, "sync_token", "active");
    // A conflicting edit can leave a seen hub record alongside a local watch.
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO fleet_watch_local_only VALUES (?1,0)",
            [format!("s.{id}")],
        )
    });
    let scheduler = Scheduler::new(engine, 86_400_000)
        .with_github_watch_check(|| false)
        .with_fleet_watches();

    let outcomes = scheduler.run_pass(&principals(), now_ms());

    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0].cycle,
        PollCycle::Suspended {
            reason: "action_not_found".into()
        }
    );
    let watch = stored(&store, id);
    assert_eq!(watch.status, "suspended");
    assert_eq!(watch.suspended_reason.as_deref(), Some("action_not_found"));
    assert!(transport.requests().is_empty());
}

#[test]
fn opening_the_store_repairs_only_local_refusals_on_active_fleet_definitions() {
    let scratch = crate::test_scratch::Scratch::database("fleet-watch-refusal-repair");
    let descriptor =
        crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
    let store = PlexusStore::open(&descriptor).unwrap();
    store
        .insert_connection("direct", MIRROR_CONNECTION, "github", "pending", &json!({}))
        .unwrap();
    let recoverable = [
        "action_not_found",
        "action_risk_not_read",
        "action_disabled",
        "action_unavailable",
        "cursor_kind_unsupported",
        "connection_not_found",
        "grant_missing",
        "grant_expired",
    ];
    let safety = [
        "risk_drift",
        "quarantine",
        "action_quarantined",
        "catalog_action_quarantined",
        "revoked",
        "connection_revoked",
        CIRCUIT_BREAKER_SUSPENSION_REASON,
        "cursor_state_unusable",
    ];
    for reason in recoverable.into_iter().chain(safety) {
        mirror(&store, reason, "sync_token", "active");
        assert!(store.suspend("direct", reason, reason).unwrap());
    }
    mirror(&store, "fleet-paused", "sync_token", "suspended");
    mirror(&store, "kept-local", "sync_token", "active");
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO fleet_watch_local_only VALUES ('s.kept-local',0)",
            [],
        )
    });
    for id in ["fleet-paused", "kept-local"] {
        assert!(store.suspend("direct", id, "action_not_found").unwrap());
    }
    assert!(store.pending_fleet_watch_edits(100).unwrap().is_empty());
    drop(store);

    let store = PlexusStore::open(&descriptor).unwrap();
    for id in recoverable {
        let watch = stored(&store, id);
        assert_eq!(watch.status, "active", "{id}");
        assert_eq!(watch.suspended_reason, None, "{id}");
    }
    for (id, reason) in safety.into_iter().map(|reason| (reason, reason)).chain([
        ("fleet-paused", "action_not_found"),
        ("kept-local", "action_not_found"),
    ]) {
        let watch = stored(&store, id);
        assert_eq!(watch.status, "suspended", "{id}");
        assert_eq!(watch.suspended_reason.as_deref(), Some(reason), "{id}");
    }
    assert!(store.pending_fleet_watch_edits(100).unwrap().is_empty());
    let repaired_generation = stored(&store, recoverable[0]).generation;
    drop(store);

    let store = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(
        stored(&store, recoverable[0]).generation,
        repaired_generation
    );
}
