use super::always::shared_rows;
use super::denies::{listed, mail_rig, permission, BIRCH, CEDAR, CONNECTION, MAIL};
use super::*;

const HOLD: &str = "recovery-one";

fn book_with_hold(hold: &str) -> Value {
    let mut book = key_book();
    book["hold"] = json!(hold);
    book
}

fn restart(rig: SharingRig) -> (SharingRig, FleetStep) {
    let SharingRig {
        state,
        approvals,
        database,
    } = rig;
    drop(state);
    let mut state = module_on(&database);
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.engine = runtime
        .engine
        .clone()
        .with_consent_cards(Arc::new(ConsentCards::new(approvals.clone())));
    set_time(&state, NOW);
    let opening = step(
        &state,
        FleetCall::Opened {
            machine_id: Some(HERE),
        },
    )
    .unwrap()
    .unwrap();
    (
        SharingRig {
            state,
            approvals,
            database,
        },
        opening,
    )
}

fn hold_in_store(rig: &SharingRig) -> Option<String> {
    rusqlite::Connection::open(&*rig.database)
        .unwrap()
        .query_row("SELECT hold FROM fleet_guard", [], |row| row.get(0))
        .unwrap()
}

async fn resync(state: &ModuleState, fake: &Fake) -> Vec<Value> {
    carrier::send_all(state, fake).await;
    fake.take_calls()
        .into_iter()
        .filter_map(|(method, params)| (method == RESYNC).then_some(params))
        .collect()
}

fn caught_up_with(state: &ModuleState, request: &Value) -> Value {
    let mut params = caught_up_now();
    params["request"] = request.clone();
    call(state, RECORDS_CAUGHT_UP, params)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_book_hold_survives_restart_and_requires_a_new_answer() {
    let rig = mail_rig("fleet-hold-first-book");
    rig.deliver(&permission(1, CEDAR).sign());
    assert!(rig.may_use(CEDAR, MAIL));
    let (rig, opening) = restart(rig);
    assert!(opening.awaits_book && opening.pair_changes.is_empty());
    assert!(!names_resync(&rig.state));
    let fake = Fake::default();
    let mut first = book_with_hold(HOLD);
    first.as_object_mut().unwrap().remove("fleet_id");
    follow(&rig.state, &first);
    assert!(
        names_resync(&rig.state),
        "the hold proves the carrier knows named questions"
    );
    assert_eq!(hold_in_store(&rig).as_deref(), Some(HOLD));
    assert!(!rig.may_use(CEDAR, MAIL));
    let step = step(&rig.state, FleetCall::Recheck).unwrap().unwrap();
    assert!(step.awaits_book && step.needs_records);
    let unnamed = resync(&rig.state, &fake).await;
    assert!(
        unnamed.is_empty(),
        "no answer before the book names a group"
    );
    follow(&rig.state, &book_with_hold(HOLD));
    // A version from before holds reads only the state. It has to find there that this computer
    // hasn't caught up, or it would count the permissions again after an update was undone.
    let state: String = rusqlite::Connection::open(&*rig.database)
        .unwrap()
        .query_row("SELECT state_json FROM fleet_guard", [], |row| row.get(0))
        .unwrap();
    let state: Value = serde_json::from_str(&state).unwrap();
    assert!(state.get("caught_up").is_none(), "{state}");
    *fake.refuses.lock().unwrap() = Some(RESYNC);
    let refused = resync(&rig.state, &fake).await;
    *fake.refuses.lock().unwrap() = None;
    let acks = resync(&rig.state, &fake).await;
    assert_eq!(acks, refused, "retry the same acknowledgment");
    assert_eq!(acks.len(), 1);
    let first_ack = &acks[0];
    assert_eq!(first_ack["hold"], HOLD);
    assert!(first_ack["request"].is_string());
    assert!(resync(&rig.state, &fake).await.is_empty());
    assert_eq!(caught_up_with(&rig.state, &first_ack["request"]), done());
    assert_eq!(call(&rig.state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    assert!(!rig.may_use(CEDAR, MAIL));

    rig.state.runtime.fleet_guard.lose_keys();
    follow(&rig.state, &book_with_hold(HOLD));
    let acks = resync(&rig.state, &fake).await;
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0]["hold"], HOLD);
    assert_ne!(acks[0]["request"], first_ack["request"]);

    let SharingRig {
        state,
        approvals,
        database,
    } = rig;
    drop(state);
    let (state, _) = super::asking_again::started(&database, true);
    let rig = SharingRig {
        state,
        approvals,
        database,
    };
    let mut partial = key_book();
    partial.as_object_mut().unwrap().remove("fleet_id");
    follow(&rig.state, &partial);
    assert_eq!(hold_in_store(&rig).as_deref(), Some(HOLD));
    assert!(!rig.may_use(CEDAR, MAIL));
    assert!(resync(&rig.state, &fake).await.is_empty());

    follow(&rig.state, &key_book());
    assert_eq!(hold_in_store(&rig), None);
    assert!(!rig.may_use(CEDAR, MAIL));
    let questions = resync(&rig.state, &fake).await;
    assert_eq!(questions.len(), 1);
    let request = &questions[0]["request"];
    assert!(request.is_string() && questions[0].get("hold").is_none());
    assert_ne!(request, &acks[0]["request"]);
    assert_eq!(caught_up_with(&rig.state, &acks[0]["request"]), done());
    assert_eq!(call(&rig.state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    assert!(!rig.may_use(CEDAR, MAIL));
    assert_eq!(caught_up_with(&rig.state, request), done());
    assert!(rig.may_use(CEDAR, MAIL));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_inventory_pages_share_a_snapshot_until_delivery() {
    let rig = mail_rig("fleet-recovery-inventory");
    follow(&rig.state, &book_with_hold(HOLD));
    let one = permission(1, CEDAR).sign();
    let two = permission(2, BIRCH).sign();
    rig.deliver(&one);
    rig.deliver(&two);
    assert!(!rig.may_use(CEDAR, MAIL));
    let limit = PageLimit {
        containers: 1,
        bytes: HELD_PAGE.bytes,
    };
    let params = json!({"hold": HOLD, "fleet_id": FLEET});
    let read = |params: &Value| inventory(&rig.state, params, limit).unwrap();
    let page = read(&params);
    assert_eq!(
        page["result"]["containers_b64url"],
        json!([URL_SAFE_NO_PAD.encode(one)])
    );
    let snapshot = &page["result"]["snapshot"];
    assert_eq!(snapshot.as_str().unwrap().len(), 64);
    assert_eq!(page["result"]["to_sign"], 0);
    let next = json!({"hold": HOLD, "fleet_id": FLEET, "snapshot": snapshot,
        "cursor": page["result"]["next_cursor"]});
    let page = read(&next);
    assert_eq!(page["result"]["snapshot"], *snapshot);
    assert_eq!(
        page["result"]["containers_b64url"],
        json!([URL_SAFE_NO_PAD.encode(two)])
    );
    assert!(page["result"].get("next_cursor").is_none());
    let mut bad = next.clone();
    bad["cursor"] = json!("held.not_an_inventory_cursor");
    assert_eq!(read(&bad)["error"]["code"], "cursor_invalid");
    let forbidden = may_not(Some(CEDAR), MAIL, ("tool:save_note", "Use save_note"), None);
    rig.deliver(&deny(3, vec![forbidden], NOW - 1_000));
    assert_eq!(read(&next)["error"]["code"], "snapshot_changed");
    for (field, wrong) in [("hold", "old-recovery"), ("fleet_id", "different-fleet")] {
        let mut bad = params.clone();
        bad[field] = json!(wrong);
        assert_eq!(read(&bad)["error"]["code"], "hold_unknown");
    }
    let body = json!({"method": RECOVERY_INVENTORY, "params": params});
    let (_, routes) = bind(
        &rig.state,
        reserved("callosum"),
        "callosum-fleet",
        surface(),
    )
    .await;
    let full = ask(&rig.state, &routes, body.clone()).await;
    assert_eq!(
        full["result"]["containers_b64url"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let (_, routes) = bind(&rig.state, reserved("cingulate"), "test", surface()).await;
    assert_eq!(
        ask(&rig.state, &routes, body).await["error"]["code"],
        "caller_not_allowed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_offers_even_a_queued_own_removal_until_its_container_returns() {
    let rig = mail_rig("fleet-recovery-own-removal");
    rig.deliver(&permission(1, CEDAR).sign());
    rig.state
        .store()
        .revoke_catalog_plugin_access(CEDAR, MAIL, "person")
        .unwrap();
    let records = rig.state.store().fleet_records_to_sign().unwrap();
    assert_eq!(records.len(), 1);
    let signed = by_computer(&records[0].1.record);
    let fake = Fake::default();
    assert!(carrier::send_all(&rig.state, &fake).await);
    assert_eq!(fake.take_calls()[0].0, REVOKE_SIGN);
    assert!(rig
        .state
        .store()
        .fleet_records_to_sign()
        .unwrap()
        .is_empty());

    follow(&rig.state, &book_with_hold(HOLD));
    assert!(!carrier::send_all(&rig.state, &fake).await);
    let calls = fake.take_calls();
    assert_eq!(calls[0].0, RESYNC);
    assert_eq!(calls[0].1["hold"], HOLD);
    assert_eq!(calls[1].0, REVOKE_SIGN);
    let params = json!({"hold": HOLD, "fleet_id": FLEET});
    assert_eq!(
        call(&rig.state, RECOVERY_INVENTORY, params.clone())["result"]["to_sign"],
        1
    );
    assert!(!carrier::send_all(&rig.state, &fake).await);
    assert_eq!(fake.take_calls(), [calls[1].clone()]);

    rig.deliver(&signed);
    assert!(carrier::send_all(&rig.state, &fake).await);
    assert!(!fake
        .take_calls()
        .iter()
        .any(|(method, _)| *method == REVOKE_SIGN));
    assert_eq!(
        call(&rig.state, RECOVERY_INVENTORY, params)["result"]["to_sign"],
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissions_list_keeps_every_shared_row_after_the_wait() {
    let rig = mail_rig("fleet-wait-permissions-list");
    super::always::list_tools(&rig);
    let always = always_tool(
        CEDAR,
        MAIL,
        "save_note",
        &super::always::tool_digest("save_note"),
    );
    rig.deliver(&GrantSpec::new(2, vec![always], NOW - 2_000).sign());
    rig.deliver(&permission(1, CEDAR).sign());
    let before = shared_rows(&listed(&rig, Some(CEDAR)).await);
    assert_eq!(before.len(), 2);
    let (rig, opening) = restart(rig);
    assert!(opening.pair_changes.is_empty());
    let waiting = listed(&rig, Some(CEDAR));
    let mut waiting = std::pin::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());
    let reply = recv_within(
        async { Some(waiting.await) },
        crate::bounded::HANG_GUARD,
        "permissions wait",
    )
    .await;
    let after = shared_rows(&reply);
    assert_eq!(after.len(), before.len());
    for row in &after {
        assert!(before.iter().any(|before| before["id"] == row["id"]));
        assert_eq!(row["problem"]["reason"], "catching_up", "{row}");
    }
    assert!(rig
        .state
        .store()
        .awaits_book_for_permissions(Some(CEDAR), Some(CONNECTION))
        .unwrap());
}

#[test]
fn record_hold_is_not_a_manifest_capability() {
    let manifest = serde_json::to_value(crate::manifest::build(crate::DEFAULT_MODULE_ID)).unwrap();
    let capabilities = manifest["capabilities"]["provides"].as_array().unwrap();
    assert!(!capabilities
        .iter()
        .any(|capability| capability == RECORD_HOLD_CAPABILITY));
}

#[test]
fn overdue_first_book_is_a_note_only_while_a_shared_row_waits() {
    let rig = mail_rig("fleet-first-book-health");
    rig.deliver(&permission(1, CEDAR).sign());
    let (mut rig, _) = restart(rig);
    Arc::get_mut(&mut rig.state).unwrap().health = Arc::new(
        crate::health::HealthState::new()
            .with_permission_wait_origin(std::time::Instant::now() - Duration::from_secs(5 * 60)),
    );
    let mut metrics = json!({});
    read_health(&rig.state, &mut metrics);
    assert_eq!(metrics["sharedPermissions"]["waiting_for_book"], true);
    let findings = health_findings(&metrics);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].why.cause().unwrap().code,
        "shared_permissions_wait"
    );

    follow(&rig.state, &key_book());
    read_health(&rig.state, &mut metrics);
    assert!(metrics["sharedPermissions"]["waiting_for_book"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_stops_a_call_waiting_for_the_first_book() {
    let rig = mail_rig("fleet-first-book-cancel");
    rig.deliver(&permission(1, CEDAR).sign());
    let (rig, _) = restart(rig);
    let budget =
        crate::request_execution::RequestBudget::for_tool(std::time::Instant::now(), false);
    let cancel = budget.cancel.clone().unwrap();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let state = Arc::clone(&rig.state);
    let mut call = tokio::task::spawn_blocking(move || {
        started.send(()).unwrap();
        first_book::call(&state, Some(CEDAR), CONNECTION, &budget, budget.deadline)
    });
    recv_within(
        async { waiting.await.ok() },
        crate::bounded::HANG_GUARD,
        "call begins",
    )
    .await;
    assert!(tokio::time::timeout(Duration::from_millis(100), &mut call)
        .await
        .is_err());
    cancel.cancel();
    let ran = recv_within(
        async { call.await.ok() },
        Duration::from_secs(2),
        "cancelled call wakes",
    )
    .await;
    assert!(!ran);
    assert!(rig
        .state
        .store()
        .awaits_book_for_permissions(Some(CEDAR), Some(CONNECTION))
        .unwrap());
}
