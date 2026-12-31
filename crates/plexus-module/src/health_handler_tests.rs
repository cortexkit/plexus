use super::*;

/// A health-check handler must report state without probing a recoverable connection.
///
/// The handler runs inline on the dispatch loop and the supervisor waits only
/// five seconds for its response. A sequential vendor probe belongs on the
/// scheduler task: answering this request must leave a connection that needs
/// recovery unchanged while still returning a fresh, populated health report.
///
/// Mutation-proved: restoring `run_health_probes` in the HealthCheck arm
/// recovers this REST connection and fails the unchanged-status assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_health_check_reports_without_probing_recoverable_connections() {
    use subc_protocol::session::{HealthStatus, ModuleControlResponse};

    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "handler-without-probe-{}",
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
        .create_binding_ticket("direct", "conn-rest", b"test:handler-without-probe-handle")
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

    let (writer, mut responses) = mpsc::channel(4);
    let health = Arc::new(health::HealthState::new());
    let state = Arc::new(ModuleState {
        health: Arc::clone(&health),
        runtime: runtime_for_test(Arc::clone(&store)),
    });
    let frame = Frame::build(
        FrameType::Request,
        wire::control_flags(),
        0,
        0,
        77,
        serde_json::to_vec(&subc_protocol::session::ModuleControlRequest::HealthCheck {})
            .expect("serialize health check"),
    )
    .expect("build health check frame");

    handle_control_request(frame, &writer, &state, &Arc::new(RouteBindings::new()))
        .await
        .expect("health check handled");

    let response = recv_within(
        responses.recv(),
        crate::bounded::HANG_GUARD,
        "health response frame",
    )
    .await;
    let wire: Value = serde_json::from_slice(&response.body).expect("health response JSON");
    assert!(wire.get("summary").is_none());
    let body: ModuleControlResponse =
        serde_json::from_slice(&response.body).expect("health response body");
    let ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics,
        ..
    } = body
    else {
        panic!("expected a health check response");
    };
    assert_eq!(
        status,
        HealthStatus::Ok,
        "health check reports cached state; detail={detail:?}"
    );
    let metrics = metrics.expect("health report includes metrics");
    assert_eq!(metrics["connections"], Value::Null);
    assert_eq!(metrics["connectionsDegraded"], Value::Null);
    for gauge in [
        "outboxDepth",
        "overlappingKeyRows",
        "droppedOnUnsubscribe",
        "droppedOnDelete",
        "orphanedMarkers",
        "effectiveCiCadenceS",
    ] {
        assert!(
            metrics.get(gauge).is_none(),
            "an unsampled store gauge must be absent, not a fabricated zero: {gauge}"
        );
    }

    assert!(
        metrics.get("schedulerAlive").is_some(),
        "the response must carry the regular health metrics: {metrics}"
    );
    assert_eq!(
        store
            .connection("direct", "conn-rest")
            .expect("read")
            .expect("row")
            .status,
        "degraded",
        "answering health.check must not perform the recovery probe"
    );
}

#[test]
fn a_problem_has_a_sentence_and_a_missing_hub_is_none_without_a_watch() {
    let health = Arc::new(health::HealthState::new());
    let state = ModuleState {
        health: Arc::clone(&health),
        runtime: runtime_for_test(Arc::new(crate::test_support::open_memory_store(
            "health-without-a-watch".to_owned(),
        ))),
    };
    let report = || {
        let answer = crate::background::health_report(&state);
        let value = serde_json::to_value(&answer).unwrap();
        (value["status"].clone(), value["summary"].clone())
    };
    health.hub_unreachable_for_test(std::time::Duration::from_secs(600));
    *health.store_metrics.lock().unwrap() = json!({"watchesAnything": true});
    let (status, summary) = report();
    assert_eq!(status, "degraded");
    assert_eq!(
        summary,
        "Notices from GitHub come later, because your computers can't share anything right now."
    );
    *health.store_metrics.lock().unwrap() = json!({"watchesAnything": false});
    assert_eq!(report(), (json!("ok"), Value::Null));
}
