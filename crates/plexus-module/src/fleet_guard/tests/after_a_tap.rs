//! Permissions that a person gave with a tap: when they count on this computer, and what the
//! pages say about those that wait for the person's check.

use super::always::{
    catch_up, email_digest, list_tools, remove_everywhere, restore, shared_rows, tool_digest, ME,
};
use super::denies::{app, cingulate, listed, mail_rig, permission, CEDAR, CONNECTION, MAIL};
use super::*;

const TAP: Option<&str> = Some("tap");
const CHECK: Option<&str> = Some("tap_and_check");

/// The person's setting on this computer. Approvals doesn't answer with `None`.
fn set(rig: &SharingRig, card_check: Option<&str>) {
    rig.approvals.now().card_check = card_check.map(|value| json!({"card_check": value}));
}

/// A computer with the mail plugin that knows both keys of the person's phone.
fn rig(label: &str, card_check: Option<&str>) -> SharingRig {
    let rig = mail_rig(label);
    list_tools(&rig);
    set(&rig, card_check);
    rig.know_second_key();
    rig
}

/// Cedar may use the plugin.
fn uses_mail() -> GrantSpec {
    permission(1, CEDAR)
}

/// Cedar may save notes without asking.
fn saves_notes() -> GrantSpec {
    let row = always_tool(CEDAR, MAIL, "save_note", &tool_digest("save_note"));
    GrantSpec::new(2, vec![row], NOW - 3_000)
}

fn writes_to_anna() -> GrantSpec {
    let anna = "exact:anna@example.com";
    let row = always_email(CEDAR, MAIL, ME, anna, &email_digest());
    GrantSpec::new(3, vec![row], NOW - 2_000)
}

fn tapped(grant: &GrantSpec) -> Vec<u8> {
    grant.sign_with(&phone_after_a_tap())
}

fn deliver_both(rig: &SharingRig) {
    rig.deliver(&tapped(&uses_mail()));
    rig.deliver(&tapped(&saves_notes()));
}

fn count(rig: &SharingRig, what: &str) -> i64 {
    rusqlite::Connection::open(&*rig.database)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {what}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// Whether Cedar may use the plugin, and may save notes without asking.
fn gives(rig: &SharingRig) -> (bool, bool) {
    (rig.may_use(CEDAR, MAIL), count(rig, "fleet_allows") > 0)
}

/// What Connected Devices has to hear about this record: the state and the reason.
fn answer(rig: &SharingRig, grant: &GrantSpec) -> String {
    let answers = rig.state.runtime.fleet_guard.unheard();
    let answer = answers
        .iter()
        .find(|answer| answer.record_id == grant.id())
        .unwrap();
    let state = json!(answer.state);
    let reason = answer.reason.as_deref().unwrap_or("-");
    format!("{} {reason}", state.as_str().unwrap())
}

/// The shared rows of the Permissions page.
async fn page(rig: &SharingRig) -> Vec<Value> {
    shared_rows(&listed(rig, None).await)
}

async fn of_row(rig: &SharingRig, method: &str, row: &Value) -> Value {
    let request = json!({"method": method, "params": {"id": row["id"]}});
    ask(&rig.state, &cingulate(rig).await, request).await
}

/// Without the declaration Connected Devices leaves the second keys out of its key book.
#[test]
fn the_declaration_brings_the_second_keys_and_with_them_the_signer_is_known() {
    let manifest: Value = serde_json::from_str(&crate::runtime_loop::printed_manifest()).unwrap();
    let provides = manifest["capabilities"]["provides"].as_array().unwrap();
    assert!(provides.contains(&json!(TAP_CAPABILITY)));
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/callosum-tap-key-v1/key-book.json"
    );
    let recorded: Value = serde_json::from_slice(&std::fs::read(folder).unwrap()).unwrap();
    // The recorded second key that wasn't replaced. All of these keys are made up of one byte.
    let key = p256::ecdsa::SigningKey::from_slice(&[114; 32]).unwrap();
    let mut seen = Vec::new();
    for case in recorded["cases"].as_array().unwrap() {
        if case["caller"] != "a guard" {
            continue;
        }
        let rig = mail_rig("tap-recorded");
        let mut book = case["reply"].clone();
        book["fleet_id"] = json!(FLEET);
        follow(&rig.state, &book);
        rig.deliver(&uses_mail().sign_with(&key));
        let declared = case["provides_fleet_guard_tap_v1"].as_bool().unwrap();
        seen.push((declared, answer(&rig, &uses_mail())));
    }
    assert_eq!(
        seen,
        [
            (false, "waiting signer_unknown".to_owned()),
            (true, "waiting needs_check".to_owned()),
        ]
    );
}

/// Catches a permission that a later, stricter setting takes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_is_enough_only_where_the_setting_says_so_at_that_moment() {
    let rig = rig("tap-allowed", TAP);
    deliver_both(&rig);
    assert_eq!(gives(&rig), (true, true));
    assert_eq!(answer(&rig, &uses_mail()), "applied -");
    let rows = page(&rig).await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.get("waiting").is_none()));

    for card_check in [CHECK, None] {
        set(&rig, card_check);
        call_step(&rig.state);
        rig.know_second_key();
        assert_eq!(gives(&rig), (true, true), "{card_check:?}");
        assert_eq!(page(&rig).await, rows, "{card_check:?}");
    }
}

/// Catches a waiting permission that gives something, and a page that hides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_that_waits_for_the_check_gives_nothing_and_stands_on_the_page() {
    let elsewhere = rig("tap-elsewhere", TAP);
    deliver_both(&elsewhere);
    let in_force = page(&elsewhere).await;

    let rig = rig("tap-needs-check", CHECK);
    let before = listed(&rig, None).await;
    deliver_both(&rig);
    assert_eq!(gives(&rig), (false, false));
    assert_eq!(answer(&rig, &uses_mail()), "waiting needs_check");
    let desktop = app(&rig).await;
    let request = json!({"method": "policies.list", "params": {"connection_id": CONNECTION}});
    let rules = ask(&rig.state, &desktop, request).await;
    assert_eq!(rules["rules"].as_array().map_or(0, Vec::len), 0, "{rules}");
    let request = json!({"method": "plugin_access.list", "params": {"agent_id": CEDAR}});
    let access = ask(&rig.state, &desktop, request).await;
    assert_eq!(access["result"]["plugins"][0]["state"], "none", "{access}");
    assert!(!rig.is_shared(CEDAR, MAIL));

    let mut rows = page(&rig).await;
    for row in &mut rows {
        let row = row.as_object_mut().unwrap();
        let waiting = row.remove("waiting");
        assert_eq!(waiting, Some(json!({"reason": "needs_check"})));
        assert_eq!(row.get("problem"), None);
    }
    assert_eq!(rows, in_force, "the same row as one in force");
    // An older Approvals would show the rows as permissions in force.
    rig.approvals.now().lifts_denies = false;
    assert_eq!(listed(&rig, None).await, before);
    let one = listed(&rig, Some("agent_birch")).await;
    assert_eq!(one, json!({"result": {"grants": []}}));
}

/// The two ways of a confirmation: a new record that takes the place of the old one, and the same
/// record with the signature of the first key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_counts_once_the_person_has_confirmed_it() {
    let [access, notes] = [uses_mail(), saves_notes()];
    for confirmations in [
        [access.confirmed().sign(), notes.confirmed().sign()],
        [access.sign(), notes.sign()],
    ] {
        let rig = rig("tap-confirmed", CHECK);
        deliver_both(&rig);
        let waiting = page(&rig).await;
        assert_eq!(waiting.len(), 2);
        for (row, grant) in waiting.iter().zip([&access, &notes]) {
            let record = of_row(&rig, "permissions.record", row).await;
            assert_eq!(
                record["result"]["container_b64url"],
                json!(URL_SAFE_NO_PAD.encode(tapped(grant)))
            );
            assert_eq!(record["result"]["subject_names"], json!({MAIL: "Mail"}));
        }
        for confirmation in &confirmations {
            rig.deliver(confirmation);
        }
        assert_eq!(gives(&rig), (true, true));
        let rows = page(&rig).await;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.get("waiting").is_none()));
        assert_eq!(rows[0]["id"], waiting[0]["id"]);
    }
}

/// Catches a page that offers to confirm what nobody knows to be waiting for a check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_it_waits_and_isnt_on_the_page() {
    type Change = fn(&SharingRig);
    let cases: [(&str, Change); 4] = [
        ("no answer", |rig| set(rig, None)),
        ("a later value", |rig| set(rig, Some("wave"))),
        ("an empty reply", |rig| {
            rig.approvals.now().card_check = Some(json!({}));
        }),
        ("an older or a stopped Approvals", |rig| {
            let mut approvals = rig.approvals.now();
            approvals.has_setting = false;
            approvals.while_asked = Some(Box::new(|| panic!("it was asked all the same")));
        }),
    ];
    for (case, change) in cases {
        let rig = rig("tap-unknown", TAP);
        change(&rig);
        deliver_both(&rig);
        assert_eq!(gives(&rig), (false, false), "{case}");
        assert_eq!(answer(&rig, &uses_mail()), "waiting guard_unavailable");
        assert_eq!(page(&rig).await, Vec::<Value>::new(), "{case}");
    }
}

/// Catches a permission for email that is worth a tap, whoever signs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_email_permission_after_a_tap_never_counts_and_is_never_offered() {
    for card_check in [TAP, CHECK, None] {
        let rig = rig("tap-email", card_check);
        rig.deliver(&tapped(&writes_to_anna()));
        assert_eq!(count(&rig, "fleet_allows"), 0, "{card_check:?}");
        let said = answer(&rig, &writes_to_anna());
        assert_eq!(said, "waiting guard_unavailable");
        assert_eq!(page(&rig).await, Vec::<Value>::new(), "{card_check:?}");
        assert!(!rig.state.runtime.fleet_guard.needs_check());
    }
}

/// Catches a page that shows what only the sender of a record claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_nobody_could_check_is_never_shown() {
    let known = rig("tap-proven", CHECK);
    deliver_both(&known);
    let rows = page(&known).await;

    let rig = mail_rig("tap-unproven");
    list_tools(&rig);
    deliver_both(&rig);
    assert_eq!(answer(&rig, &uses_mail()), "waiting signer_unknown");
    // Nor while Connected Devices can't be reached, so that there are no keys at all.
    rig.state.runtime.fleet_guard.lose_keys();
    rig.deliver(&tapped(&writes_to_anna()));
    assert_eq!(page(&rig).await, Vec::<Value>::new());
    for row in &rows {
        for method in ["permissions.record", "permissions.revoke"] {
            let reply = of_row(&rig, method, row).await;
            assert_eq!(reply, json!({"result": {"outcome": "not_found"}}));
        }
    }
    rig.know_second_key();
    assert_eq!(page(&rig).await, rows);
}

/// Catches a question that holds the store, and one that is asked for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_setting_is_asked_for_each_step_and_never_while_the_store_is_busy() {
    let rig = rig("tap-asked", TAP);
    let path = rig.database.to_path_buf();
    rig.approvals.now().while_asked = Some(Box::new(move || {
        let other = rusqlite::Connection::open(&path).unwrap();
        other.busy_timeout(Duration::ZERO).unwrap();
        other.execute_batch("BEGIN IMMEDIATE; COMMIT").unwrap();
    }));
    let asked = |step: &dyn Fn()| {
        let before = rig.approvals.now().asked;
        step();
        rig.approvals.now().asked - before
    };
    let state = &rig.state;
    assert_eq!(asked(&|| rig.deliver(&tapped(&uses_mail()))), 1);
    assert_eq!(asked(&|| rig.know_second_key()), 1);
    assert_eq!(asked(&|| call_step(state)), 1);
    let take = || {
        let container = tapped(&uses_mail());
        writing::take_grant(state, &container, CEDAR, MAIL)
            .unwrap()
            .unwrap();
    };
    assert_eq!(asked(&take), 1);
    // These change no permission.
    let answer = state.runtime.fleet_guard.unheard().remove(0);
    let answered = || {
        let call = FleetCall::Answered { answer: &answer };
        step(state, call).unwrap().unwrap();
    };
    assert_eq!(asked(&answered), 0);
    // Nothing waits, so nobody has to know whether the setting is another one now.
    set(&rig, CHECK);
    assert_eq!(asked(&|| follow_setting(state).unwrap()), 0);
    rig.deliver(&tapped(&saves_notes()));
    assert_eq!(asked(&|| follow_setting(state).unwrap()), 1);
}

/// Catches a page whose rows come and go with every question that gets no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_without_an_answer_changes_nothing() {
    let rig = rig("tap-silent", CHECK);
    deliver_both(&rig);
    let rows = page(&rig).await;
    assert_eq!(rows.len(), 2);
    set(&rig, None);
    follow_setting(&rig.state).unwrap();
    assert_eq!(page(&rig).await, rows);
    // A step that has to run now can't tell.
    call_step(&rig.state);
    assert_eq!(page(&rig).await, Vec::<Value>::new());
    follow_setting(&rig.state).unwrap();
    assert_eq!(page(&rig).await, Vec::<Value>::new());
    set(&rig, CHECK);
    follow_setting(&rig.state).unwrap();
    assert_eq!(page(&rig).await, rows);
    assert_eq!(answer(&rig, &uses_mail()), "waiting needs_check");
}

/// The task that runs beside the module, with a clock that jumps ahead.
#[tokio::test(start_paused = true)]
async fn a_new_setting_is_noticed_within_a_minute_while_something_waits() {
    let rig = rig("tap-minute", CHECK);
    let fake = Fake::default();
    let minute = Duration::from_secs(61);
    let runs_for_a_minute = || async {
        let (_stop, stopped) = mpsc::channel(1);
        tokio::select! {
            () = carrier::run(&rig.state, &fake, stopped) => panic!("it stopped"),
            () = tokio::time::sleep(minute) => {}
        }
    };
    // The installation of the plugin still has its step to come.
    runs_for_a_minute().await;
    rig.approvals.now().asked = 0;
    runs_for_a_minute().await;
    assert_eq!(rig.approvals.now().asked, 0, "nothing waits");

    deliver_both(&rig);
    assert_eq!(gives(&rig), (false, false));
    set(&rig, TAP);
    runs_for_a_minute().await;
    assert_eq!(gives(&rig), (true, true));
    let told = fake
        .take_calls()
        .into_iter()
        .rfind(|(_, params)| params["record_id"] == uses_mail().id().as_str());
    assert_eq!(told.unwrap().1["state"], "applied");
}

/// Catches a removal that reaches this computer only, and one that a later setting undoes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_row_is_removed_like_any_other() {
    let here = rig("tap-remove-here", CHECK);
    deliver_both(&here);
    for row in page(&here).await {
        let reply = of_row(&here, "permissions.revoke", &row).await;
        assert_eq!(reply, json!({"result": {"outcome": "revoked"}}), "{row}");
        let again = of_row(&here, "permissions.revoke", &row).await;
        assert_eq!(again, json!({"result": {"outcome": "not_found"}}), "{row}");
    }
    assert_eq!(here.removals(), [json!([HERE]), json!([HERE])]);

    let everywhere = rig("tap-remove-everywhere", CHECK);
    deliver_both(&everywhere);
    for (number, row) in page(&everywhere).await.iter().enumerate() {
        let request = format!("revoke-{number}");
        let confirmation = remove_everywhere(&everywhere, &request, row).await;
        assert_eq!(confirmation["outcome"], "revoked", "{confirmation}");
        assert!(confirmation["fleet_revoke"]["id"].is_string());
    }
    assert_eq!(everywhere.removals(), [json!("fleet"), json!("fleet")]);

    for rig in [here, everywhere] {
        assert_eq!(page(&rig).await, Vec::<Value>::new());
        set(&rig, TAP);
        call_step(&rig.state);
        assert_eq!(gives(&rig), (false, false));
        assert_eq!(answer(&rig, &uses_mail()), "removed -");
        assert_eq!(answer(&rig, &saves_notes()), "removed -");
    }
}

/// The row says what the person can do now, and the other computers have nothing to do with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_row_stays_as_it_is_while_this_computer_catches_up() {
    let rig = rig("tap-catching-up", CHECK);
    deliver_both(&rig);
    let rows = page(&rig).await;
    restore(&rig);
    rig.know_second_key();
    assert_eq!(page(&rig).await, rows);
    catch_up(&rig);
    assert_eq!(page(&rig).await, rows);
}

/// Catches a page that stays as it was although a row came or went.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_page_hears_of_a_waiting_row() {
    let rig = rig("tap-digest", CHECK);
    let digest = || {
        let request = json!({"method": crate::connections_app::OVERVIEW, "params": {}});
        crate::connections_app::execute(&rig.state, &Principal::Direct, request).unwrap()["digest"]
            .clone()
    };
    let changes = rig.state.store().subscribe_connections_overview();
    let (nothing, seen) = (digest(), changes.borrow().structure);
    rig.deliver(&tapped(&saves_notes()));
    let waiting = digest();
    assert_ne!(waiting, nothing);
    assert_ne!(changes.borrow().structure, seen);
    let seen = changes.borrow().structure;
    let row = page(&rig).await.remove(0);
    of_row(&rig, "permissions.revoke", &row).await;
    assert_eq!(digest(), nothing);
    assert_ne!(changes.borrow().structure, seen);
}

/// Catches a confirmation that is offered for what the person can do already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_that_another_record_gives_has_one_row() {
    let rig = rig("tap-twice", CHECK);
    deliver_both(&rig);
    for (number, grant) in [(7, uses_mail()), (8, saves_notes())] {
        rig.deliver(&GrantSpec { number, ..grant }.sign());
    }
    let rows = page(&rig).await;
    let named: Vec<_> = rows.iter().map(|row| &row["fleet"]["grant_id"]).collect();
    assert_eq!(named, [&json!(id(7)), &json!(id(8))]);
    assert!(rows.iter().all(|row| row.get("waiting").is_none()));
    // Taking it away here takes the waiting one with it. It would come back as a row to confirm.
    for row in &rows {
        of_row(&rig, "permissions.revoke", row).await;
    }
    call_step(&rig.state);
    assert_eq!(page(&rig).await, Vec::<Value>::new());
}

/// Catches one row that takes all the others with it, and a device that nobody hears of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_cant_be_read_is_said_in_health_and_the_others_count() {
    let rig = rig("tap-unread", TAP);
    let notes = || {
        let mut metrics = json!({});
        read_health(&rig.state, &mut metrics);
        assert!(!has_unread_denies(&metrics));
        health_notes(&metrics)
    };
    assert_eq!(notes(), Vec::<String>::new());
    rig.key_book(|book| {
        let mut known = Book(book.take());
        known.register_for_taps(&phone_after_a_tap());
        known.0["tap_devices"][0]["public_key_b64url"] = json!("AAAA");
        *book = known.0;
    });
    assert_eq!(notes(), [UNREAD_KEYS]);
    rig.deliver(&tapped(&uses_mail()));
    rig.deliver(&saves_notes().sign());
    assert_eq!(gives(&rig), (false, true));
    rig.know_second_key();
    assert_eq!(notes(), Vec::<String>::new());
    assert_eq!(gives(&rig), (true, true));
}

/// Catches keys that count beyond the end of the watch, when a device could have been removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_readable_key_book_nothing_new_counts_and_the_rest_stays() {
    let rig = rig("tap-no-keys", TAP);
    rig.deliver(&tapped(&uses_mail()));
    let state = &rig.state;
    let lose: [&dyn Fn(); 2] = [&|| state.runtime.fleet_guard.lose_keys(), &|| {
        assert!(!follow_key_book(state, b"[]").unwrap());
    }];
    for (number, lose) in lose.into_iter().enumerate() {
        lose();
        let row = saves_notes();
        let grant = GrantSpec {
            number: 20 + number as u64,
            ..row
        };
        rig.deliver(&grant.sign());
        assert_eq!(gives(&rig), (true, false), "{number}");
        assert_eq!(answer(&rig, &grant), "waiting guard_unavailable");
        rig.know_second_key();
        assert_eq!(gives(&rig), (true, true), "{number}");
        rig.deliver(&removal(90 + number as u64, &[20 + number as u64], NOW));
    }
    // A book without a group is one that can be read: the computer left it.
    rig.key_book(|book| book["fleet_id"] = Value::Null);
    assert_eq!(gives(&rig), (false, false));
}

/// Whether the switch on a plugin's page needs the check, and what comes back signed after a tap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_switch_signs_as_the_setting_says_and_keeps_nothing_when_it_became_stricter() {
    let rig = rig("tap-switch", TAP);
    let routes = app(&rig).await;
    let prepare = || async { ask(&rig.state, &routes, prepare_request()).await };
    let grant = |prepared: Value| {
        let (state, routes) = (&rig.state, &routes);
        async move { ask(state, routes, grant_request(&prepared)).await }
    };
    for (card_check, signing) in [(TAP, "tap"), (CHECK, "check"), (None, "check")] {
        set(&rig, card_check);
        let prepared = prepare().await;
        assert_eq!(prepared["result"]["records"][0]["signing"], signing);
        set(&rig, TAP);
        let prepared = prepare().await;
        set(&rig, card_check);
        let reply = grant(prepared).await;
        if card_check == TAP {
            assert_eq!(reply, json!({"result": {"state": "granted"}}));
            let store = rig.state.store();
            store
                .revoke_catalog_plugin_access(CEDAR, MAIL, "direct")
                .unwrap();
            call_step(&rig.state);
        } else {
            assert_eq!(reply["error"]["code"], "grant_changed", "{reply}");
            assert_eq!(reply["error"].get("retryable"), None);
            assert_eq!(page(&rig).await, Vec::<Value>::new());
        }
        assert_eq!(rig.records_held(), 1, "{card_check:?}");
        assert!(!rig.may_use(CEDAR, MAIL));
    }
}

fn prepare_request() -> Value {
    json!({"method": "plugin_access.prepare", "params": {"agent_id": CEDAR, "package": MAIL}})
}

/// What the app sends once the person has tapped.
fn grant_request(prepared: &Value) -> Value {
    let record = &prepared["result"]["records"][0];
    let part = |name: &str| {
        let text = record[name].as_str();
        let text = text.unwrap_or_else(|| panic!("nothing was prepared: {prepared}"));
        URL_SAFE_NO_PAD.decode(text).unwrap()
    };
    let container = sign_drawn(
        &part("record_b64url"),
        &part("payload_b64url"),
        &phone_after_a_tap(),
    );
    json!({"method": "plugin_access.grant", "params": {"agent_id": CEDAR, "package": MAIL,
           "container_b64url": URL_SAFE_NO_PAD.encode(container)}})
}

/// The calls and replies for the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn samples_of_permissions_after_a_tap_are_recorded() {
    let mut samples = Vec::new();
    let mut record = |name: &'static str, request: &Value, reply: &Value| {
        samples.push((name, json!({"request": request, "reply": reply})));
    };
    let switch = rig("tap-samples-switch", TAP);
    let routes = app(&switch).await;
    let send = |request: Value| {
        let (state, routes) = (&switch.state, &routes);
        async move { ask(state, routes, request).await }
    };
    let prepared = send(prepare_request()).await;
    record("switch-prepare-tap.json", &prepare_request(), &prepared);
    set(&switch, CHECK);
    let request = grant_request(&prepared);
    let refused = send(request.clone()).await;
    record("switch-grant-needs-check.json", &request, &refused);
    let again = send(prepare_request()).await;
    record("switch-prepare-check.json", &prepare_request(), &again);
    set(&switch, TAP);
    let granted = send(request.clone()).await;
    record("switch-grant-tap.json", &request, &granted);
    assert_eq!(granted["result"]["state"], "granted");
    assert!(crate::history_reports::take_test_report(
        switch.state.store(),
        plexus_core::storage::history_reports::ReportKind::Given,
    )
    .is_none());

    let rig = rig("tap-samples-page", CHECK);
    deliver_both(&rig);
    let list = json!({"method": "permissions.list", "params": {}});
    let waiting = listed(&rig, None).await;
    record("permissions-list-waiting.json", &list, &waiting);
    let rows = shared_rows(&waiting);
    for (name, row) in [
        ("permissions-record-plugin.json", &rows[0]),
        ("permissions-record-tool.json", &rows[1]),
    ] {
        let request = json!({"method": "permissions.record", "params": {"id": row["id"]}});
        let reply = of_row(&rig, "permissions.record", row).await;
        record(name, &request, &reply);
    }
    for grant in [uses_mail(), saves_notes()] {
        rig.deliver(&grant.confirmed().sign());
    }
    let confirmed = listed(&rig, None).await;
    record("permissions-list-confirmed.json", &list, &confirmed);
    crate::test_fixtures::check_captured_samples(
        "shared-permissions-by-tap-v1",
        "PLEXUS_REGENERATE_SHARED_PERMISSIONS_BY_TAP",
        samples,
    );
}
