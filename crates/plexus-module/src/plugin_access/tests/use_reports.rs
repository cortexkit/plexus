use super::*;
use crate::catalog_consumer::uses::fixture::{install_view, params, Harness, Request};

const INC_A: &str = "12121212121212121212121212121212";
const INC_B: &str = "13131313131313131313131313131313";

fn fixture() -> Arc<ModuleState> {
    let store = Arc::new(test_support::open_memory_store("plugin-use-reports"));
    install(&store, "v1", true);
    module(store, FixtureFleet(Ok(fleet()))).0
}

fn lock_reply(request: Request, pins: &[(&str, &str)]) {
    assert_eq!(request.params, json!({}));
    request.answer(Ok(lock_view(pins)));
}

fn lock_view(pins: &[(&str, &str)]) -> Value {
    let mut reply = install_view();
    let template = reply["locked"][0].clone();
    reply["locked"] = json!(pins
        .iter()
        .map(|(name, incarnation)| {
            let mut pin = template.clone();
            pin["name"] = json!(name);
            pin["incarnation"] = json!(incarnation);
            pin
        })
        .collect::<Vec<_>>());
    reply
}

fn observed(request: &Request) -> Value {
    let mut body = request.params.clone();
    let key = body.as_object_mut().unwrap().remove("request_key").unwrap();
    assert!(key.as_str().is_some_and(|key| !key.is_empty()));
    body
}

fn delta(request: &Request, case: &str, incarnation: &str) {
    let mut expected = params(case);
    expected.as_object_mut().unwrap().remove("request_key");
    expected["package"] = json!(PACKAGE);
    expected["incarnation"] = json!(incarnation);
    expected["user"]["id"] = json!(A);
    assert_eq!(observed(request), expected);
}

fn sync(request: &Request, pins: &[(&str, &str)], ids: &[&str], granted: &[(&str, &str)]) {
    let mut expected = params("noop");
    expected.as_object_mut().unwrap().remove("request_key");
    let seen = expected["seen"][0].clone();
    expected["seen"] = json!(pins
        .iter()
        .map(|(package, incarnation)| {
            let mut pin = seen.clone();
            pin["package"] = json!(package);
            pin["incarnation"] = json!(incarnation);
            pin
        })
        .collect::<Vec<_>>());
    let user = expected["users"][0].clone();
    expected["users"] = json!(ids
        .iter()
        .map(|id| {
            let mut user = user.clone();
            user["id"] = json!(id);
            user
        })
        .collect::<Vec<_>>());
    let usage = expected["uses"][0].clone();
    expected["uses"] = json!(granted
        .iter()
        .map(|(package, id)| {
            let incarnation = pins.iter().find(|pin| pin.0 == *package).unwrap().1;
            let mut entry = usage.clone();
            entry["package"] = json!(package);
            entry["incarnation"] = json!(incarnation);
            entry["user"]["id"] = json!(id);
            entry
        })
        .collect::<Vec<_>>());
    assert_eq!(observed(request), expected);
}

async fn start_empty(state: &Arc<ModuleState>) -> Harness {
    let mut reporter = Harness::start(state.clone());
    lock_reply(
        reporter.next("catalog.install_generation").await,
        &[(PACKAGE, INC_A)],
    );
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &[(PACKAGE, INC_A)], &[], &[]);
    request.success("noop");
    reporter
}

#[tokio::test(start_paused = true)]
async fn committed_grant_sets_and_revoke_clears_the_plugin_incarnation() {
    let state = fixture();
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
    let mut reporter = start_empty(&state).await;

    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );
    let request = reporter.next("catalog.use_set").await;
    delta(&request, "write", INC_A);
    request.success("write");

    assert_eq!(
        switch(&state, &service, REVOKE, A).await,
        json!({"result":{"state":"none"}})
    );
    let request = reporter.next("catalog.use_clear").await;
    delta(&request, "clear", INC_A);
    request.success("clear");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn startup_syncs_all_granted_pairs_and_includes_previously_revoked_users() {
    let state = fixture();
    install_drive(state.store());
    for (agent, package) in [(A, PACKAGE), (A, PACKAGE_TWO), (B, PACKAGE)] {
        state
            .store()
            .grant_catalog_plugin_access(agent, package, "v1", &fresh_request_id())
            .unwrap();
    }
    state
        .store()
        .revoke_catalog_plugin_access(B, PACKAGE, "direct")
        .unwrap();

    let pins = [(PACKAGE_TWO, INC_B), (PACKAGE, INC_A)];
    let mut reporter = Harness::start(state.clone());
    lock_reply(reporter.next("catalog.install_generation").await, &pins);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A, B], &[(PACKAGE_TWO, A), (PACKAGE, A)]);
    request.success("noop");
    reporter.expect_idle(Duration::from_secs(5)).await;
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn residence_refusal_does_not_block_another_users_sync() {
    let state = fixture();
    for agent in [A, B] {
        state
            .store()
            .grant_catalog_plugin_access(agent, PACKAGE, "v1", &fresh_request_id())
            .unwrap();
    }
    let pins = [(PACKAGE, INC_A)];
    let mut reporter = Harness::start(state);
    lock_reply(reporter.next("catalog.install_generation").await, &pins);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A, B], &[(PACKAGE, A), (PACKAGE, B)]);
    request.refuse_user("wrong-residence", A);

    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A], &[(PACKAGE, A)]);
    request.refuse_user("wrong-residence", A);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[B], &[(PACKAGE, B)]);
    request.success("noop");
    reporter.expect_idle(Duration::from_millis(500)).await;

    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A], &[(PACKAGE, A)]);
    request.success("replanned-sync");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn retired_user_is_not_repeated_in_future_syncs() {
    use plexus_core::agent_registry::{AgentLookup, StubAgentRegistry};

    let mut state = fixture();
    for agent in [A, B] {
        state
            .store()
            .grant_catalog_plugin_access(agent, PACKAGE, "v1", &fresh_request_id())
            .unwrap();
    }
    state
        .store()
        .revoke_catalog_plugin_access(B, PACKAGE, "direct")
        .unwrap();
    let registry = StubAgentRegistry::default();
    registry.set_response(B, AgentLookup::Retired);
    Arc::get_mut(&mut state).unwrap().runtime.agent_registry = Arc::new(registry);

    let pins = [(PACKAGE, INC_A)];
    let mut reporter = Harness::start(state.clone());
    lock_reply(reporter.next("catalog.install_generation").await, &pins);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A, B], &[(PACKAGE, A)]);
    request.refuse_user("missing-user", B);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A], &[(PACKAGE, A)]);
    request.success("noop");

    state.runtime.catalog_plugin_wakes.uses.recovered();
    lock_reply(reporter.next("catalog.install_generation").await, &pins);
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &pins, &[A], &[(PACKAGE, A)]);
    request.success("noop");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stale_write_reads_the_new_lock_and_resyncs() {
    let state = fixture();
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let mut reporter = start_empty(&state).await;
    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );
    let request = reporter.next("catalog.use_set").await;
    delta(&request, "write", INC_A);
    request.refuse("stale-incarnation");

    lock_reply(
        reporter.next("catalog.install_generation").await,
        &[(PACKAGE, INC_B)],
    );
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &[(PACKAGE, INC_B)], &[A], &[(PACKAGE, A)]);
    request.success("replanned-sync");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn lower_install_generation_cannot_replace_the_reporters_lock() {
    let state = fixture();
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let mut reporter = Harness::start(state.clone());
    let mut current = lock_view(&[(PACKAGE, INC_A)]);
    current["generation"] = json!(8);
    reporter
        .next("catalog.install_generation")
        .await
        .answer(Ok(current));
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &[(PACKAGE, INC_A)], &[], &[]);
    request.success("noop");

    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );
    reporter
        .next("catalog.use_set")
        .await
        .refuse("stale-incarnation");
    let mut stale = lock_view(&[]);
    stale["generation"] = json!(7);
    reporter
        .next("catalog.install_generation")
        .await
        .answer(Ok(stale));
    reporter.expect_idle(Duration::from_millis(500)).await;

    let mut fresh = lock_view(&[(PACKAGE, INC_B)]);
    fresh["generation"] = json!(9);
    reporter
        .next("catalog.install_generation")
        .await
        .answer(Ok(fresh));
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &[(PACKAGE, INC_B)], &[A], &[(PACKAGE, A)]);
    request.success("replanned-sync");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn outage_retries_with_backoff_and_does_not_hold_up_the_grant_reply() {
    let state = fixture();
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let mut reporter = start_empty(&state).await;
    // The test peer won't answer a write until after this reply has arrived.
    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );

    let mut sent = None;
    for delay in [500, 1500] {
        let request = reporter.next("catalog.use_set").await;
        delta(&request, "write", INC_A);
        assert_eq!(
            sent.get_or_insert_with(|| request.params.clone()),
            &request.params
        );
        request.answer(Err(ErrorBody::new("catalog_read_failed", "test outage")));
        reporter.expect_idle(Duration::from_millis(delay)).await;
    }
    let request = reporter.next("catalog.use_set").await;
    assert_eq!(request.params, sent.unwrap());
    request.success("write");
    reporter.stop().await;
}

/// Use reports go to this computer's own Agents and Projects about this
/// computer's installs, so a computer without the connector home still
/// syncs at startup and reports a new grant.
#[tokio::test(start_paused = true)]
async fn grant_and_startup_report_uses_without_connector_home() {
    let mut state = fixture();
    Arc::get_mut(&mut state).unwrap().runtime.connector_home =
        Arc::new(crate::connector_home::ConnectorHome::unavailable());
    assert!(!state.runtime.connector_home.held());
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let mut reporter = start_empty(&state).await;
    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );
    let request = reporter.next("catalog.use_set").await;
    delta(&request, "write", INC_A);
    request.success("write");
    reporter.stop().await;
}

#[tokio::test(start_paused = true)]
async fn completed_recovery_resyncs_the_revoked_user() {
    let path = Scratch::database("plugin-use-report-recovery");
    let store = Arc::new(test_support::open_file_store(&path));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
    let mut reporter = start_empty(&state).await;
    assert_eq!(
        approve(&state, &direct, A, "Let Ada use Notion workspace").await["result"]["state"],
        "granted"
    );
    reporter.next("catalog.use_set").await.success("write");

    let db = rusqlite::Connection::open(path.as_ref()).unwrap();
    db.execute_batch("CREATE TABLE revoke_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE revoke_child (id INTEGER REFERENCES revoke_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_switch_revoke AFTER DELETE ON grants
        BEGIN INSERT INTO revoke_child VALUES (7); END;").unwrap();
    assert_eq!(
        switch(&state, &service, REVOKE, A).await["error"]["code"],
        "store_failure"
    );
    reporter.expect_idle(Duration::from_secs(5)).await;
    db.execute_batch("DROP TRIGGER fail_switch_revoke").unwrap();
    assert_eq!(
        switch(&state, &service, REVOKE, A).await["result"]["state"],
        "none"
    );

    lock_reply(
        reporter.next("catalog.install_generation").await,
        &[(PACKAGE, INC_A)],
    );
    let request = reporter.next("catalog.use_sync").await;
    sync(&request, &[(PACKAGE, INC_A)], &[A], &[]);
    request.success("replanned-sync");
    reporter.next("catalog.use_clear").await.success("clear");
    reporter.stop().await;
}
