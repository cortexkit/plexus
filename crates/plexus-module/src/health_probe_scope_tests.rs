use super::*;

#[test]
fn health_count_pass_caches_app_display_names_even_before_sign_in() {
    let store = Arc::new(crate::test_support::open_memory_store(
        "health-display-names",
    ));
    let source = include_str!("../../../catalog/exa_rest.jsonc");
    let normalized = subc_jsonc::jsonc_to_json(source).unwrap();
    let manifest = plexus_core::ingest_value(serde_json::from_str(&normalized).unwrap()).unwrap();
    store.upsert_manifest("system", &manifest).unwrap();
    for (id, status) in [
        ("unsigned", "auth_required"),
        ("degraded", "degraded"),
        ("revoked", "revoked"),
    ] {
        store
            .insert_connection("direct", id, &manifest.manifest.key, status, &json!({}))
            .unwrap();
    }
    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(store),
    };
    crate::health_probes::count_connections(&state, &["direct".into()]);
    let names = state.health.connection_display_names.lock().unwrap();
    assert_eq!(names.get("direct/unsigned"), Some(&manifest.manifest.name));
    assert_eq!(names.get("direct/degraded"), Some(&manifest.manifest.name));
    assert!(!names.contains_key("direct/revoked"));
    drop(names);
    let report = serde_json::to_value(state.health.report()).unwrap();
    assert_eq!(report["metrics"]["connections"], 1);
    assert_eq!(report["metrics"]["connectionsDegraded"], 1);
}

#[test]
fn stop_between_probes_leaves_later_connections_unprobed() {
    let store = Arc::new(crate::test_support::open_memory_store("probe-stop"));
    let source = include_str!("../../../catalog/exa_rest.jsonc");
    let normalized = subc_jsonc::jsonc_to_json(source).unwrap();
    let manifest = plexus_core::ingest_value(serde_json::from_str(&normalized).unwrap()).unwrap();
    store.upsert_manifest("system", &manifest).unwrap();
    for id in ["first", "second"] {
        store
            .insert_connection("direct", id, &manifest.manifest.key, "pending", &json!({}))
            .unwrap();
        let ticket = store
            .create_binding_ticket("direct", id, b"test:probe-stop-handle")
            .unwrap();
        store
            .connect_with_ticket("direct", &ticket.ticket_id)
            .unwrap()
            .unwrap();
        store
            .set_connection_health("direct", id, "degraded", &json!({}))
            .unwrap();
    }
    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    };
    let checks = std::cell::Cell::new(0);

    crate::health_probes::run_health_probes_for(&state, &["direct".into()], false, || {
        let checked = checks.get();
        checks.set(checked + 1);
        checked > 0
    });

    let rows = store.list_connections("direct").unwrap();
    assert_eq!(
        rows.iter().filter(|row| row.status == "active").count(),
        1,
        "finish one probe but do not start a second"
    );
    assert_eq!(
        rows.iter().filter(|row| row.status == "degraded").count(),
        1
    );
}

/// The spawned probe task must probe DEGRADED connections, not only active ones.
///
/// This is the call-site half of the recovery fix. `clear_connection_degraded`
/// and its use inside `refresh` are proven in plexus-core, and both were
/// useless while this filter excluded the only connections
/// with something to recover: a refresh failure sets `degraded`, and the
/// probe that would succeed and clear it declined to look. Nothing else
/// re-runs discovery either -- reads return early from the freshness check
/// and `connect` needs a spent single-use ticket -- so the connection stays
/// stuck indefinitely with the vendor reachable throughout.
///
/// Uses a REST connector because its discovery is synthesized from the
/// manifest, so a real probe runs end to end with no vendor and no network.
/// The probe is observed through the spawned task, because a correct probe
/// function that no task calls cannot recover anyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_spawned_probes_reach_degraded_connections() {
    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "probe-scope-{}",
        std::process::id()
    )));

    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/exa_rest.jsonc"),
    )
    .expect("read rest manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize jsonc");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<serde_json::Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    store
        .upsert_manifest("system", &ingested)
        .expect("store manifest");
    store
        .insert_connection(
            "direct",
            "conn-rest",
            &ingested.manifest.key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("connection");
    // The manifest declares api_key auth, so the probe resolves a
    // credential before it can reach discovery. Bound through the real
    // ticket path rather than by writing the column, so the test exercises
    // the same shape production does.
    let ticket = store
        .create_binding_ticket("direct", "conn-rest", b"test:probe-scope-test-handle")
        .expect("binding ticket");
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .expect("consume ticket")
        .expect("connection activated");
    store
        .set_connection_health(
            "direct",
            "conn-rest",
            "degraded",
            &json!({"reason": "catalog_refresh_failed"}),
        )
        .expect("mark degraded");

    let state = Arc::new(ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    });
    let (shutdown, stop) = mpsc::channel::<()>(1);
    let (task, _legs) = crate::health_probes::spawn(Arc::clone(&state), stop);
    // After an update a probe can change the stored tools, which refuses a poll
    // that is just being sent. So the first polls go first.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        store
            .connection("direct", "conn-rest")
            .expect("read")
            .expect("row")
            .status,
        "degraded",
        "no probe before the first polls are through"
    );
    state.runtime.probe_waits.polls_done();
    let status = || {
        store
            .connection("direct", "conn-rest")
            .expect("read")
            .expect("row")
            .status
    };
    // Then the first probe is due immediately.
    assert!(
        crate::test_support::eventually(crate::bounded::HANG_GUARD, || status() == "active").await,
        "the health probe must reach a degraded connection and recover it"
    );
    drop(shutdown);
    task.await.expect("probe task joins");
}

/// The probe must PUBLISH what it counted, not merely count it.
///
/// `stamp_connections` and the null-until-observed rule are proven in
/// health.rs, and both are worthless if nothing calls them: deleting the
/// stamp from `run_health_probes` left the entire module suite green,
/// because those tests stamp the counts themselves. This observes the
/// numbers through a real probe over a real connection instead.
///
/// The point is operator-facing. Without it, a claim like "the live
/// connector is unaffected by this deploy" can only be taken on the word of
/// whoever made it; with it, the health report answers the question.
///
/// Mutation-proved: dropping the `stamp_connections` call from
/// `run_health_probes` fails this while every other test stays green.
#[test]
fn the_health_probe_publishes_the_connection_counts() {
    use subc_protocol::session::ModuleControlResponse;

    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "probe-counts-{}",
        std::process::id()
    )));

    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/exa_rest.jsonc"),
    )
    .expect("read rest manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize jsonc");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<serde_json::Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    store
        .upsert_manifest("system", &ingested)
        .expect("store manifest");
    store
        .insert_connection(
            "direct",
            "conn-rest",
            &ingested.manifest.key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("connection");
    let ticket = store
        .create_binding_ticket("direct", "conn-rest", b"test:probe-counts-test-handle")
        .expect("binding ticket");
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .expect("consume ticket")
        .expect("connection activated");
    store
        .set_connection_health(
            "direct",
            "conn-rest",
            "degraded",
            &json!({"reason": "catalog_refresh_failed"}),
        )
        .expect("mark degraded");

    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    };

    // Guard against a vacuous pass: before the probe the counts must be
    // null, so a green assertion below cannot come from a stale default.
    let ModuleControlResponse::HealthCheck { metrics, .. } = state.health.report() else {
        panic!("expected a health check response");
    };
    assert_eq!(
        metrics.expect("metrics").get("connections"),
        Some(&serde_json::Value::Null),
        "the fixture must start unobserved"
    );

    run_health_probes(&state);

    let ModuleControlResponse::HealthCheck { metrics, .. } = state.health.report() else {
        panic!("expected a health check response");
    };
    let metrics = metrics.expect("metrics present");
    assert_eq!(
        metrics
            .get("connections")
            .and_then(serde_json::Value::as_u64),
        Some(1),
        "the probe counted a connection but did not publish it"
    );
    // Counted from the rows as they stood at the start of the pass. The
    // probe RECOVERS this connection, so a count taken afterwards would
    // report zero degraded and hide the condition that prompted the work.
    assert_eq!(
        metrics
            .get("connectionsDegraded")
            .and_then(serde_json::Value::as_u64),
        Some(1),
        "the degraded count must describe what the pass set out to check"
    );
}

/// The WHOLE recovery chain, asserted end to end on a production-shaped
/// fixture rather than link by link.
///
/// Each link is tested on its own elsewhere, and that is exactly what made
/// an earlier claim about this wrong: reasoning "the probe runs, so
/// reconcile runs, so ask_first is rewritten" skipped over the fact that
/// the probe declined to look at degraded connections at all. A chain of
/// individually-correct links is not a working chain.
///
/// The fixture is the state a store can be in after migration 8:
/// a connection stuck `degraded` from an earlier refresh failure, and a
/// read action whose `ask_first` still carries the migration's fail-closed
/// default of 1. Both must clear from one probe, because that is precisely
/// what a restage is expected to fix.
#[test]
fn one_probe_clears_both_the_degraded_status_and_the_ask_first_default() {
    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "probe-chain-{}",
        std::process::id()
    )));

    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/exa_rest.jsonc"),
    )
    .expect("read rest manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize jsonc");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<serde_json::Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    let action_name = ingested.manifest.actions_baseline[0].name.clone();
    store
        .upsert_manifest("system", &ingested)
        .expect("store manifest");
    store
        .insert_connection(
            "direct",
            "conn-rest",
            &ingested.manifest.key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("connection");
    let ticket = store
        .create_binding_ticket("direct", "conn-rest", b"test:probe-chain-test-handle")
        .expect("binding ticket");
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .expect("consume ticket")
        .expect("connection activated");

    // Reproduce what migration 8 leaves behind: it added the `ask_first`
    // column with a fail-closed default of 1, so every pre-existing row
    // — including reads that never asked before — comes back asking for
    // approval until a refresh recomputes the value from the manifest.
    store
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: "conn-rest".to_string(),
            principal: "direct".to_string(),
            name: action_name.clone(),
            title: None,
            schema: json!({"type": "object"}),
            schema_hash: "sha256:stale".to_string(),
            risk: "read".to_string(),
            severity: "S1".to_string(),
            ask_first: true,
            status: "active".to_string(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .expect("seed migrated row");
    store
        .set_connection_health(
            "direct",
            "conn-rest",
            "degraded",
            &json!({"reason": "catalog_refresh_failed"}),
        )
        .expect("mark degraded");

    // Both halves of the stuck state must really be present, or the
    // assertions below would pass without the fix doing anything.
    assert_eq!(
        store
            .connection("direct", "conn-rest")
            .expect("read")
            .expect("row")
            .status,
        "degraded"
    );
    assert!(
        store
            .catalog_action("direct", "conn-rest", &action_name)
            .expect("read")
            .expect("row")
            .ask_first,
        "the fixture must start from the migrated fail-closed default"
    );

    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    };
    run_health_probes(&state);

    assert_eq!(
        store
            .connection("direct", "conn-rest")
            .expect("read")
            .expect("row")
            .status,
        "active",
        "the probe must clear the degraded status"
    );
    assert!(
        !store
            .catalog_action("direct", "conn-rest", &action_name)
            .expect("read")
            .expect("row")
            .ask_first,
        "the same probe must rewrite ask_first from the manifest, or a read \
             keeps asking for approval after the connection recovers"
    );
}

/// The scheduler must not count the connections on every one-second tick.
///
/// First observe the start-due count over an empty store, then add an active
/// connection. A second count would change the published number, which makes
/// the interval gate observable without waiting sixty seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_spawned_scheduler_gates_the_counts_to_their_interval() {
    use subc_protocol::session::ModuleControlResponse;

    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "probe-interval-{}",
        std::process::id()
    )));
    let health = Arc::new(health::HealthState::new());
    let state = Arc::new(ModuleState {
        health: Arc::clone(&health),
        runtime: runtime_for_test(Arc::clone(&store)),
    });
    let (shutdown, stop) = mpsc::channel::<()>(1);
    let task = crate::test_support::spawn_test_scheduler(state, stop);

    // The start-due count must run before the ordinary 60-second interval.
    let initial_metrics = tokio::time::timeout(std::time::Duration::from_secs(40), async {
        loop {
            health.stamp_heartbeat();
            let ModuleControlResponse::HealthCheck { metrics, .. } = health.report() else {
                unreachable!("HealthState always returns a health check response");
            };
            let metrics = metrics.expect("health report includes metrics");
            if !metrics["connections"].is_null() {
                break metrics;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the start-due count runs");
    assert_eq!(
        initial_metrics["connections"],
        json!(0),
        "the initial count must observe the empty store before the gate is tested"
    );

    store
        .insert_connection(
            "direct",
            "conn-new",
            "unused-app",
            "active",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("seed connection");
    // Wait for a whole later pass. An ungated count would now publish the new
    // row; a correctly gated one keeps the initial observation.
    assert!(
        crate::test_support::scheduler_passes(&health, 2).await,
        "the scheduler must keep running passes"
    );
    health.stamp_heartbeat();
    let ModuleControlResponse::HealthCheck { metrics, .. } = health.report() else {
        unreachable!("HealthState always returns a health check response");
    };
    let metrics = metrics.expect("health report includes metrics");
    drop(shutdown);
    task.await.expect("scheduler task joins");

    assert_eq!(
        metrics["connections"],
        json!(0),
        "the next scheduler pass must not count again"
    );
}

/// Every connection uses this computer's own sign-in, operator GitHub ones
/// included, so a computer without any role probes and counts them all.
#[test]
fn every_connection_is_probed_without_a_role() {
    use subc_protocol::session::ModuleControlResponse;

    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "probe-no-role-{}",
        std::process::id()
    )));
    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/exa_rest.jsonc"),
    )
    .expect("read rest manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize jsonc");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<serde_json::Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    store
        .upsert_manifest("system", &ingested)
        .expect("store manifest");
    store
        .insert_connection(
            "direct",
            "conn-rest",
            &ingested.manifest.key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("connection");
    let ticket = store
        .create_binding_ticket("direct", "conn-rest", b"test:probe-no-role-handle")
        .expect("binding ticket");
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .expect("consume ticket")
        .expect("connection activated");
    store
        .create_connection("direct", "conn-github-prs", "github")
        .expect("github connection");
    store
        .set_connection_health("direct", "conn-github-prs", "active", &json!({}))
        .expect("activate github connection");

    let mut runtime = runtime_for_test(Arc::clone(&store));
    runtime.without_a_role();
    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime,
    };
    assert!(!state.runtime.watch_github.held());

    run_health_probes(&state);

    let ModuleControlResponse::HealthCheck { metrics, .. } = state.health.report() else {
        panic!("expected a health check response");
    };
    assert_eq!(
        metrics
            .expect("metrics present")
            .get("connections")
            .and_then(serde_json::Value::as_u64),
        Some(2),
        "the search provider's and the operator's GitHub connection"
    );
}
