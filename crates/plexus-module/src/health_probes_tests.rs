use super::*;
use serde_json::json;

const MINUTE: Duration = Duration::from_secs(60);

fn key() -> Key {
    ("direct".into(), "conn".into())
}

fn finished(waits: &ProbeWaits, started: Instant, probed: Probed) {
    waits.finished(waits.begin(key(), started), probed);
}

fn waits_after(failures: u32, probed_at: Instant) -> ProbeWaits {
    let waits = ProbeWaits::default();
    for _ in 0..failures {
        finished(&waits, probed_at, Probed::Failed);
    }
    waits
}

#[test]
fn repeated_failures_wait_longer_up_to_fifteen_minutes() {
    let at = Instant::now();
    for (failures, minutes) in [(0, 0), (1, 1), (2, 2), (3, 4), (4, 8), (5, 15), (40, 15)] {
        let waits = waits_after(failures, at);
        let wait = MINUTE * minutes;
        assert!(waits.due(&key(), None, at + wait), "after {failures}");
        if minutes > 0 {
            assert!(
                !waits.due(
                    &key(),
                    None,
                    at + wait - PASS_JITTER - Duration::from_secs(1)
                ),
                "after {failures}"
            );
        }
    }
    // Another connection isn't concerned, and a good probe ends the wait.
    let waits = waits_after(5, at);
    assert!(waits.due(&("direct".into(), "other".into()), None, at));
    finished(&waits, at, Probed::Local);
    assert!(waits.due(&key(), None, at));
}

/// A remote list is hundreds of kilobytes for some services.
#[test]
fn a_remote_list_is_read_again_after_fifteen_minutes_or_when_something_says_so() {
    let at = Instant::now();
    let listed = || {
        let waits = waits_after(3, at);
        finished(&waits, at, Probed::Remote);
        waits
    };
    let waits = listed();
    assert!(!waits.due(&key(), None, at + MINUTE));
    assert!(!waits.due(&key(), None, at + 14 * MINUTE));
    assert!(waits.due(&key(), None, at + 15 * MINUTE));

    // The first failure after it brings back the minutely probe.
    finished(&waits, at + 15 * MINUTE, Probed::Failed);
    assert!(waits.due(&key(), None, at + 16 * MINUTE));

    // Nothing was read, so nothing says that the list can wait.
    let waits = listed();
    finished(&waits, at + 15 * MINUTE, Probed::NotAsked);
    assert!(waits.due(&key(), None, at + 15 * MINUTE));

    let waits = listed();
    waits.forget("direct", "conn");
    assert!(
        waits.due(&key(), None, at),
        "a new sign-in reads it at once"
    );
    // What was asked before that sign-in and answered after it doesn't count.
    for probed in [Probed::Remote, Probed::Failed] {
        let waits = listed();
        let slow = waits.begin(key(), at);
        waits.forget("direct", "conn");
        waits.finished(slow, probed);
        assert!(waits.due(&key(), None, at), "nothing was read since");

        finished(&waits, at, Probed::Remote);
        let slow = waits.begin(key(), at);
        waits.forget("direct", "conn");
        finished(&waits, at + MINUTE, Probed::Remote);
        waits.finished(slow, probed);
        assert!(!waits.due(&key(), None, at + 15 * MINUTE));
        assert!(waits.due(&key(), None, at + 16 * MINUTE));
    }

    // A call without an answer, and an app that shows the tools.
    for end in [Some(CallEnd::NotSent), Some(CallEnd::Other), None] {
        let waits = listed();
        let again = |now| match end {
            Some(end) => waits.call_ended_at("direct", "conn", end, now),
            None => waits.shown_at("direct", "conn", now),
        };
        again(at + Duration::from_secs(30));
        assert!(waits.take_asked().is_empty(), "{end:?}: just read");
        again(at + 2 * MINUTE);
        let asked = waits.take_asked();
        assert!(waits.due(&key(), Some(&asked), at + 2 * MINUTE), "{end:?}");
    }

    // The same right after a reading, and then nobody calls again. A call that
    // failed has the next pass look; showing a list that is new changes nothing.
    for end in [CallEnd::NotSent, CallEnd::Other] {
        let waits = listed();
        for seconds in [10, 30] {
            waits.call_ended_at("direct", "conn", end, at + Duration::from_secs(seconds));
        }
        waits.shown_at("direct", "conn", at + Duration::from_secs(31));
        assert!(!waits.due(&key(), None, at + Duration::from_secs(31)));
        assert!(waits.due(&key(), None, at + MINUTE), "{end:?}");
        // It counts for one reading.
        finished(&waits, at + MINUTE, Probed::Remote);
        assert!(!waits.due(&key(), None, at + 2 * MINUTE), "{end:?}");
    }
    let waits = listed();
    waits.shown_at("direct", "conn", at + Duration::from_secs(30));
    assert!(!waits.due(&key(), None, at + 14 * MINUTE));
    let waits = listed();
    waits.call_ended_at("direct", "conn", CallEnd::Answered, at + 2 * MINUTE);
    assert!(waits.take_asked().is_empty(), "an answer changes nothing");
}

#[test]
fn an_answered_call_asks_for_a_probe_at_once_but_only_once_a_minute() {
    let at = Instant::now();
    let waits = waits_after(5, at);
    waits.call_ended_at("direct", "conn", CallEnd::Other, at + 2 * MINUTE);
    assert!(waits.take_asked().is_empty(), "a timeout is no recovery");
    assert!(!waits.due(&key(), None, at + 2 * MINUTE));

    for _ in 0..3 {
        waits.call_ended_at("direct", "conn", CallEnd::Answered, at + 2 * MINUTE);
    }
    let asked = waits.take_asked();
    assert_eq!(asked, BTreeSet::from([key()]));
    assert!(waits.due(&key(), Some(&asked), at + 2 * MINUTE));

    // The server answers calls, but its list still fails.
    finished(&waits, at + 2 * MINUTE, Probed::Failed);
    waits.call_ended_at(
        "direct",
        "conn",
        CallEnd::Answered,
        at + 2 * MINUTE + Duration::from_secs(1),
    );
    assert!(waits.take_asked().is_empty());
    assert!(waits.due(&key(), None, at + 3 * MINUTE), "the next pass");

    // A healthy connection costs nothing and asks for nothing.
    waits.call_ended_at("direct", "other", CallEnd::Answered, at + 9 * MINUTE);
    assert!(waits.take_asked().is_empty());
}

/// A local server whose program is started again can only be reached after a
/// probe registered it, so a call that couldn't be sent shortens the wait.
#[test]
fn a_call_that_could_not_be_sent_brings_back_the_minutely_probe() {
    let at = Instant::now();
    let waits = waits_after(5, at);
    assert!(!waits.due(&key(), None, at + 2 * MINUTE));
    waits.call_ended_at("direct", "conn", CallEnd::NotSent, at + 2 * MINUTE);
    assert!(waits.due(&key(), None, at + 2 * MINUTE));

    let waits = waits_after(5, at);
    waits.forget("direct", "conn");
    assert!(waits.due(&key(), None, at), "a new sign-in starts over");
}

/// A connection to a stub server with one read tool, which its owner may call.
fn connect_stub(state: &ModuleState) -> plexus_conformance::stub_server::StubMcpServer {
    let vendor = plexus_conformance::stub_server::StubMcpServer::start(vec![
        plexus_conformance::stub_server::StubTool::simple("read_tool"),
    ])
    .unwrap();
    let store = state.store();
    let schema = json!({"type": "object"});
    let mut manifest = crate::test_support::catalog_manifest_value("deepwiki.jsonc");
    manifest["key"] = json!("stub_read");
    manifest["transport"]["url"] = json!(vendor.endpoint());
    manifest["actions_baseline"] =
        json!([{"name": "read_tool", "risk": "read", "input_schema": schema}]);
    store
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &plexus_core::ingest_value(manifest).unwrap(),
        )
        .unwrap();
    store
        .insert_connection("direct", "conn-probed", "stub_read", "active", &json!({}))
        .unwrap();
    store
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: "conn-probed".into(),
            principal: "direct".into(),
            name: "read_tool".into(),
            title: None,
            schema: schema.clone(),
            schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    store
        .insert_grant(&plexus_core::storage::GrantInput {
            principal: "direct".into(),
            connection_id: "conn-probed".into(),
            grant_id: "grant-read".into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["read_tool".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    vendor
}

/// The engine tells the probes how a real call ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_governed_call_reaches_the_probe_waits() {
    let store = Arc::new(crate::test_support::open_memory_store("probe-observer"));
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store),
    });
    let waits = &state.runtime.probe_waits;
    let long_ago = Instant::now()
        .checked_sub(2 * MINUTE)
        .expect("the test host has run for two minutes");
    for _ in 0..5 {
        let key = ("direct".into(), "conn-probed".into());
        waits.finished(waits.begin(key, long_ago), Probed::Failed);
    }
    let _vendor = connect_stub(&state);
    let engine = &state.runtime.engine;
    let dispatched = blocking_section(|| {
        state
            .runtime
            .reconciler
            .register_connection_transport("direct", "conn-probed", None)
            .unwrap();
        let reservation = engine
            .authorize(plexus_core::AuthorizationRequest::new(
                "direct",
                "conn-probed",
                "read_tool",
                json!({}),
            ))
            .unwrap();
        engine.revalidate_and_dispatch(&reservation)
    });
    assert!(
        matches!(
            dispatched.outcome,
            plexus_core::TransportOutcome::Completed { .. }
        ),
        "{:?}",
        dispatched.outcome
    );
    assert_eq!(
        waits.take_asked(),
        BTreeSet::from([("direct".to_string(), "conn-probed".to_string())])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_reads_a_remote_list_only_when_its_time_has_come() {
    let store = Arc::new(crate::test_support::open_memory_store("probe-lists"));
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store),
    });
    let vendor = connect_stub(&state);
    let principals = ["direct".to_string()];
    let pass = || blocking_section(|| run_health_probes_for(&state, &principals, false, || false));
    pass();
    assert_eq!(vendor.list_reads(), 1);
    pass();
    assert_eq!(vendor.list_reads(), 1, "nothing says that it changed");

    // The check before a write found the server broken in between.
    state
        .store()
        .set_connection_health("direct", "conn-probed", "degraded", &json!({}))
        .unwrap();
    pass();
    assert_eq!(vendor.list_reads(), 2);

    // A list that was read right after an install counts, too.
    state.runtime.probe_waits.forget("direct", "conn-probed");
    blocking_section(|| {
        crate::catalog_consumer::activation::discover_added(&state, "conn-probed");
    });
    assert_eq!(vendor.list_reads(), 3);
    pass();
    assert_eq!(vendor.list_reads(), 3);

    // But not for a sign-in that comes after it.
    state.runtime.probe_waits.forget("direct", "conn-probed");
    pass();
    assert_eq!(vendor.list_reads(), 4);
}

/// Its actions come with Plexus, so all that a probe finds out is whether the
/// vault still has the credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_healthy_rest_connection_is_looked_at_every_fifteen_minutes() {
    let store = Arc::new(crate::test_support::open_memory_store("probe-rest"));
    let manifest = plexus_core::ingest_value(crate::test_support::catalog_manifest_value(
        "exa_rest.jsonc",
    ))
    .unwrap();
    store
        .upsert_manifest(plexus_core::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    store
        .insert_connection(
            "direct",
            "conn",
            &manifest.manifest.key,
            "pending",
            &json!({}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", "conn", b"test:probe-rest-handle")
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    let vault = Arc::new(plexus_core::StubCredentialSource::with_default_success(
        b"mock-credential".to_vec(),
    ));
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::clone(&vault),
            Arc::new(plexus_core::MockTransport::default()),
        ),
    };
    let waits = &state.runtime.probe_waits;
    let pass = || {
        let principals = ["direct".to_string()];
        blocking_section(|| run_health_probes_for(&state, &principals, false, || false));
        Instant::now()
    };
    let probed = pass();
    assert!(!waits.due(&key(), None, probed + 14 * MINUTE));
    assert!(waits.due(&key(), None, probed + 15 * MINUTE));

    // A credential that can't be read is tried again in every pass.
    waits.forget("direct", "conn");
    vault.set_default_response(plexus_core::StubCredentialResponse::Error(
        plexus_core::credentials::CredentialError::Transient(
            plexus_core::credentials::TransientCredentialError::VaultLocked,
        ),
    ));
    assert!(waits.due(&key(), None, pass()));
}
