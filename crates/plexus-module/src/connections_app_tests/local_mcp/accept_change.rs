//! `connections.accept_mcp_change`: one presence check accepts the changed
//! program of a local server, its list is read, and its tools come back.

use super::*;

const ACCEPT: &str = "connections.accept_mcp_change";
const DECLINED: Option<&str> = Some(subc_protocol::error_codes::OPERATOR_DECLINED);

/// The fixture entry with another program.
fn program(command: &str) -> Value {
    let mut entry = first_entry();
    entry["command"] = json!(command);
    entry
}

/// The fixture entry with another value of `FILES_MODE`.
fn other_value() -> Value {
    let mut entry = first_entry();
    entry["env"]["FILES_MODE"]["value"] = json!(format!("{PLAIN_VALUE}-later"));
    entry
}

fn params(entry: &Value) -> Value {
    json!({"connection_id": CONNECTION, "server_digest": digest(entry)})
}

/// Accept `entry` and confirm the check: its wire form and the reply.
async fn accept(rig: &mut Rig, entry: &Value) -> (Value, Frame) {
    let (id, check, wire) = begin_check(rig, ACCEPT, params(entry)).await;
    (wire, answer_check(rig, id, &check, None).await)
}

pub(super) async fn accepted(rig: &mut Rig, entry: &Value) -> Value {
    let (wire, reply) = accept(rig, entry).await;
    assert_eq!(
        body(&reply),
        json!({"outcome":"accepted"}),
        "{}",
        body(&reply)
    );
    wire
}

/// An added server whose adapter checks the reviewed digest, as every released
/// adapter does. Nothing is listed yet.
async fn added(entry: Value) -> (Arc<FakeAdapter>, Scratch, Rig) {
    let adapter = FakeAdapter::with_entry(SERVER, entry.clone());
    adapter.expect_digest.store(true, Ordering::SeqCst);
    let (scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig.call(ADD, adopt(SERVER, &digest(&entry), &[])).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    (adapter, scratch, rig)
}

/// An added and listed server, whose settings then change to `entry`.
async fn changed_to(entry: &Value) -> (Arc<FakeAdapter>, Scratch, Rig) {
    let (adapter, scratch, rig) = added(first_entry()).await;
    probe(&rig).unwrap();
    adapter.set_entry(SERVER, entry.clone());
    assert!(probe(&rig).is_err());
    (adapter, scratch, rig)
}

fn database(scratch: &Scratch) -> rusqlite::Connection {
    rusqlite::Connection::open(scratch.join(STORE)).unwrap()
}

/// The program can't be started.
fn does_not_start(adapter: &FakeAdapter, fails: bool) {
    let refusal = ("spawn_failed", json!({"cause":"exec"}));
    adapter.refuse_list(fails.then_some(refusal));
}

async fn grant_to_ada(rig: &mut Rig, entry: &Value) {
    let grant = crate::plugin_access::GRANT;
    let request = json!({"agent_id":ADA,"package":PACKAGE,"server_digest":digest(entry)});
    let (id, check, _) = begin_check(rig, grant, request).await;
    let reply = answer_check(rig, id, &check, None).await;
    assert_eq!(body(&reply)["result"]["state"], "granted");
}

#[tokio::test]
async fn operator_questions_for_changed_program_with_and_without_fonsos() {
    use crate::operator_question_tests::{enable, record};
    let changed = changed_entry();
    let (adapter, _scratch, mut rig) = added(first_entry()).await;
    enable(&rig.routes);
    probe(&rig).unwrap();
    adapter.set_entry(SERVER, changed.clone());
    assert!(probe(&rig).is_err());
    let (id, check, wire) = begin_check(&mut rig, ACCEPT, params(&changed)).await;
    record(&wire, "ask_accept_program");
    answer_check(&mut rig, id, &check, DECLINED).await;

    let (adapter, scratch, mut rig) = added(first_entry()).await;
    enable(&rig.routes);
    grant_to_ada(&mut rig, &first_entry()).await;
    probe(&rig).unwrap();
    let fleet = fleet_with(&mut rig, &scratch, vec![(ADA.into(), "Ada".into())]).await;
    adapter.set_entry(SERVER, changed.clone());
    assert!(probe(&rig).is_err());
    let (id, check, wire) = begin_check(&mut rig, ACCEPT, params(&changed)).await;
    record(&wire, "ask_accept_program_for");
    assert!(wire["summary"].as_str().unwrap().ends_with(" for Ada"));
    answer_check(&mut rig, id, &check, DECLINED).await;
    fleet.await.unwrap();
}

/// The row and the tool list, as a page reads them.
async fn page(rig: &mut Rig) -> Value {
    json!({"row": local_row(rig).await, "tools": tools(rig).await})
}

fn is_reading(page: &Value) -> bool {
    page["tools"]["listing"] == "pending"
}

/// Accept `entry` and keep what a page sees before, during and after.
async fn story(rig: &mut Rig, entry: &Value) -> Value {
    let before = page(rig).await;
    let (check, reply) = accept(rig, entry).await;
    assert_eq!(body(&reply), json!({"outcome":"accepted"}));
    let reading = page(rig).await;
    assert!(is_reading(&reading), "{reading}");
    assert_eq!(reading["row"]["state"], "active");
    assert!(reading["row"].get("change").is_none(), "{reading}");
    probe(rig).unwrap();
    let after = page(rig).await;
    assert_eq!(after["tools"]["listing"], "listed");
    json!({
        "before": before,
        "request": {"method": ACCEPT, "params": params(entry)},
        "check": check,
        "reply": sample_frame(&reply),
        "while_reading": reading,
        "after": after,
    })
}

pub(super) async fn samples() -> Value {
    let corrected = program("/usr/bin/npx");
    let (adapter, scratch, mut rig) = added(first_entry()).await;
    let fleet = fleet_with(&mut rig, &scratch, vec![(ADA.into(), "Ada".into())]).await;
    probe(&rig).unwrap();
    grant_to_ada(&mut rig, &first_entry()).await;
    adapter.set_entry(SERVER, corrected.clone());
    assert!(probe(&rig).is_err());
    let after_tools_were_listed = story(&mut rig, &corrected).await;
    fleet.await.unwrap();
    let request = params(&corrected);
    let unchanged = rig.call(ACCEPT, request.clone()).await;
    let unchanged = sample(ACCEPT, request, &unchanged);

    // One tool of a changed program is approved before anything listed it.
    let (_adapter, _scratch, mut rig) = changed_to(&corrected).await;
    let approval = approve_write_note(&mut rig).await;
    let approving_one_tool =
        json!({"approval": approval, "tools_while_reading": tools(&mut rig).await});

    // The accepted program doesn't start.
    let broken = program("npxx");
    let (adapter, _scratch, mut rig) = changed_to(&broken).await;
    let (id, check, wire) = begin_check(&mut rig, ACCEPT, params(&broken)).await;
    let declined = answer_check(&mut rig, id, &check, DECLINED).await;
    let declined = json!({"request":{"method":ACCEPT,"params":params(&broken)},"check":wire,"reply":sample_frame(&declined)});
    accepted(&mut rig, &broken).await;
    does_not_start(&adapter, true);
    assert!(probe(&rig).is_err());
    let start_failed = page(&mut rig).await;

    // The program never started until the person corrected it.
    let (adapter, _scratch, mut rig) = added(program("npxx")).await;
    does_not_start(&adapter, true);
    assert!(probe(&rig).is_err());
    let first_failure = page(&mut rig).await;
    does_not_start(&adapter, false);
    adapter.set_entry(SERVER, first_entry());
    assert!(probe(&rig).is_err());
    let mut never_started = story(&mut rig, &first_entry()).await;
    never_started["before_the_correction"] = first_failure;

    // What a row says about the change.
    let (_adapter, _scratch, mut rig) = changed_to(&other_value()).await;
    let only_env = local_row(&mut rig).await;
    // Without rows in the table, the store is as an older version left it.
    let (adapter, scratch, mut rig) = added(first_entry()).await;
    let forget = || {
        database(&scratch)
            .execute("DELETE FROM local_server_reviews", [])
            .unwrap()
    };
    probe(&rig).unwrap();
    forget();
    adapter.set_entry(SERVER, corrected.clone());
    assert!(probe(&rig).is_err());
    let added_by_older_version = local_row(&mut rig).await;
    forget();
    assert!(probe(&rig).is_err());
    let changed_under_older_version = local_row(&mut rig).await;

    json!({
        "corrected_after_tools_were_listed": after_tools_were_listed,
        "corrected_before_the_first_list": never_started,
        "accepted_program_does_not_start": start_failed,
        "approving_one_tool": approving_one_tool,
        "declined": declined,
        "unchanged": unchanged,
        "refusals": refusals().await,
        "rows": {
            "only_a_variable_changed": only_env,
            "added_by_an_older_version": added_by_older_version,
            "changed_under_an_older_version": changed_under_older_version,
        },
    })
}

/// Approve `write_note` as the page shows it: the request and its reply.
async fn approve_write_note(rig: &mut Rig) -> Value {
    let revision = tool(&tools(rig).await, "write_note")["revision"].clone();
    let request =
        json!({"connection_id":CONNECTION,"tools":[{"name":"write_note","revision":revision}]});
    let (id, check, _) = begin_check(rig, APPROVE, request.clone()).await;
    let reply = answer_check(rig, id, &check, None).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    sample(APPROVE, request, &reply)
}

/// The status of the two fixture tools, `read_note` first.
fn statuses(tools: &Value) -> [&str; 2] {
    ["read_note", "write_note"].map(|name| tool(tools, name)["status"].as_str().unwrap())
}

async fn refusals() -> Value {
    let changed = changed_entry();
    let (adapter, _scratch, mut rig) = changed_to(&changed).await;
    let mut refusals = serde_json::Map::new();
    let mut refuse = |name: &str, params: Value, frame: Frame, code: &str| {
        refused(&frame, code);
        refusals.insert(name.into(), sample(ACCEPT, params, &frame));
    };
    let shown_before = params(&first_entry());
    let frame = rig.call(ACCEPT, shown_before.clone()).await;
    refuse("server_changed", shown_before, frame, "server_changed");
    let request = params(&changed);
    *adapter.next_entry_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
    let frame = rig.call(ACCEPT, request.clone()).await;
    refuse(
        "adapter_unavailable",
        request.clone(),
        frame,
        "adapter_unavailable",
    );
    let forged = json!({"server":SERVER,"entry":first_entry(),"server_digest":digest(&changed)});
    *adapter.next_entry_reply.lock().unwrap() = Some(Ok(McpManagementReply::Response(forged)));
    let frame = rig.call(ACCEPT, request.clone()).await;
    refuse(
        "adapter_protocol_error",
        request.clone(),
        frame,
        "adapter_protocol_error",
    );
    adapter.remove_entry(SERVER);
    let frame = rig.call(ACCEPT, request.clone()).await;
    refuse(
        "server_not_configured",
        request.clone(),
        frame,
        "server_not_configured",
    );
    adapter.set_entry(SERVER, changed.clone());
    let mut malformed = request.clone();
    malformed["server_digest"] = json!(digest(&changed).to_ascii_uppercase());
    let frame = rig.call(ACCEPT, malformed.clone()).await;
    refuse("invalid_digest", malformed, frame, "invalid_request");
    let mut unknown = request.clone();
    unknown["connection_id"] = json!("plugin-added__other");
    let frame = rig.call(ACCEPT, unknown.clone()).await;
    refuse("unknown_connection", unknown, frame, "unknown_connection");
    // A remote server that the person added has no program to accept.
    let remote =
        json!({"name":"Team docs","url":"https://docs.example.test/mcp","auth":"none","picks":[]});
    let (id, check, _) = begin_check(&mut rig, ADD, remote).await;
    let reply = answer_check(&mut rig, id, &check, None).await;
    let mut remote = request.clone();
    remote["connection_id"] = body(&reply)["connection_id"].clone();
    let frame = rig.call(ACCEPT, remote.clone()).await;
    refuse("not_added_server", remote, frame, "not_added_server");
    // None of them asked anything or accepted the program.
    assert_eq!(reviewed(&rig), digest(&first_entry()));

    let paired = paired_bind("fed-app", "app");
    let bound = rig.bind_wire(paired.clone()).await;
    assert_eq!(bound.header.ty, FrameType::Response);
    let frame = rig.call(ACCEPT, request.clone()).await;
    refuse(
        "local_server_needs_this_computer",
        request.clone(),
        frame,
        "local_server_needs_this_computer",
    );
    refusals["local_server_needs_this_computer"]["bind"] = paired;
    rig.bind(Some("alfonso-desktop")).await;

    // The settings change while the person answers.
    let (id, check, wire) = begin_check(&mut rig, ACCEPT, request.clone()).await;
    adapter.set_entry(SERVER, program("/opt/npx"));
    let frame = answer_check(&mut rig, id, &check, None).await;
    refused(&frame, "server_changed");
    let mut late = sample(ACCEPT, request, &frame);
    late["check"] = wire;
    late["row_after"] = local_row(&mut rig).await;
    refusals.insert("server_changed_while_asking".into(), late);
    Value::Object(refusals)
}

#[tokio::test]
async fn history_marks_the_check_that_withdraws_rules_for_a_changed_program() {
    use plexus_core::storage::target_rules::{
        AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    };
    let (adapter, _scratch, mut rig) = added(first_entry()).await;
    probe(&rig).unwrap();
    let rule = rig
        .state
        .store()
        .add_target_rule(
            "direct",
            CONNECTION,
            &NewTargetRule {
                holder: RuleHolder::AnyLocal,
                action: "write_note".into(),
                target: RuleTarget::Action,
                effect: RuleEffect::Allow,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
    assert!(matches!(rule, AddRuleOutcome::Applied(_)), "{rule:?}");
    let next = changed_entry();
    adapter.set_entry(SERVER, next.clone());
    accepted(&mut rig, &next).await;
    let report = crate::history_reports::take_test_report(rig.state.store(), ReportKind::Removed)
        .expect("the rules for the old program were reported");
    assert_eq!(report["pressed"], "server_change_accepted");
    assert_eq!(report["by"]["verified"], true);

    let reply = rig.call(ACCEPT, params(&next)).await;
    assert_eq!(body(&reply), json!({"outcome":"unchanged"}));
    assert!(
        crate::history_reports::take_test_report(rig.state.store(), ReportKind::Removed).is_none()
    );
}

#[tokio::test]
async fn the_check_names_the_changed_program_and_the_fonsos_that_use_it() {
    let (adapter, scratch, mut rig) = added(first_entry()).await;
    let fleet = fleet_with(&mut rig, &scratch, vec![(ADA.into(), "Ada".into())]).await;
    probe(&rig).unwrap();
    let head = |program: &str| {
        format!(
            "accept the changed local program \u{201c}Files\u{201d} ({program} -y @acme/mcp-files /home/example/notes)"
        )
    };
    let next = program("/usr/bin/npx");
    adapter.set_entry(SERVER, next.clone());
    assert_eq!(
        accepted(&mut rig, &next).await["summary"],
        head("/usr/bin/npx")
    );
    grant_to_ada(&mut rig, &next).await;
    let next = program("/opt/npx");
    adapter.set_entry(SERVER, next.clone());
    assert_eq!(
        accepted(&mut rig, &next).await["summary"],
        format!("{} for Ada", head("/opt/npx"))
    );
    fleet.await.unwrap();
    // The fleet can't be read any more, so only the number is known.
    let next = program("/bin/npx");
    adapter.set_entry(SERVER, next.clone());
    assert_eq!(
        accepted(&mut rig, &next).await["summary"],
        format!("{} for 1 Fonso", head("/bin/npx"))
    );
}

#[tokio::test]
async fn a_digest_that_changed_before_or_during_the_check_accepts_nothing() {
    let (adapter, _scratch, mut rig) = changed_to(&changed_entry()).await;
    // The settings changed after the page was read: no question is asked.
    let later = program("/opt/npx");
    adapter.set_entry(SERVER, later.clone());
    refused(
        &rig.call(ACCEPT, params(&changed_entry())).await,
        "server_changed",
    );
    assert_eq!(local_row(&mut rig).await["server_digest"], digest(&later));
    // They change again while the person answers.
    let (id, check, _) = begin_check(&mut rig, ACCEPT, params(&later)).await;
    let last = program("/bin/npx");
    adapter.set_entry(SERVER, last.clone());
    let reply = answer_check(&mut rig, id, &check, None).await;
    refused(&reply, "server_changed");
    let page = page(&mut rig).await;
    assert_eq!(page["row"]["server_digest"], digest(&last));
    assert_eq!(page["row"]["change"]["differs"], json!(["command"]));
    assert_eq!(tool(&page["tools"], "read_note")["status"], "held");
    assert_eq!(reviewed(&rig), digest(&first_entry()));
}

#[tokio::test]
async fn a_declined_check_leaves_everything_as_it_was() {
    let (_adapter, scratch, mut rig) = changed_to(&changed_entry()).await;
    let before = overview(&mut rig).await;
    let listed = tools(&mut rig).await;
    let audits = || -> i64 {
        let count = "SELECT count(*) FROM audit_journal";
        database(&scratch)
            .query_row(count, [], |row| row.get(0))
            .unwrap()
    };
    let audited = audits();
    let (id, check, _) = begin_check(&mut rig, ACCEPT, params(&changed_entry())).await;
    let reply = answer_check(&mut rig, id, &check, DECLINED).await;
    assert_eq!(body(&reply), json!({"outcome":"declined"}));
    assert_eq!(overview(&mut rig).await, before);
    assert_eq!(tools(&mut rig).await, listed);
    assert_eq!(audits(), audited);
    assert_eq!(reviewed(&rig), digest(&first_entry()));
}

/// Only the app on the server's own computer may accept its program. Every
/// other route is refused before the adapter is read or anybody is asked.
#[tokio::test]
async fn every_other_route_is_refused_before_any_question() {
    let (adapter, _scratch, mut rig) = changed_to(&changed_entry()).await;
    let read = adapter.ops().len();
    let codemode = {
        let mut bind = local_bind(Some("alfonso-desktop"));
        bind["call_mode"] =
            serde_json::to_value(subc_protocol::call_mode::CallMode::Codemode).unwrap();
        bind
    };
    for (route, bind) in [
        ("paired desktop", paired_bind("fed-app", "app")),
        ("phone", phone_bind(Some("production"))),
        ("phone without proof", phone_bind(None)),
        ("Fonso", scoped_bind(false)),
        ("flow", scoped_bind(true)),
        ("program", local_bind(None)),
        ("code program", codemode),
        ("other computer", paired_bind("fed-computer", "computer")),
    ] {
        let bound = rig.bind_wire(bind).await;
        assert_eq!(bound.header.ty, FrameType::Response, "{route}");
        let frame = rig.call(ACCEPT, params(&changed_entry())).await;
        let reply = body(&frame);
        assert_eq!(frame.header.ty, FrameType::Error, "{route}: {reply}");
        assert_eq!(
            reply["code"], "local_server_needs_this_computer",
            "{route}: {reply}"
        );
    }
    assert_eq!(adapter.ops().len(), read, "no route reached the adapter");
    assert_eq!(reviewed(&rig), digest(&first_entry()));
}

#[tokio::test]
async fn calls_carry_the_new_digest_only_after_the_acceptance() {
    let (adapter, _scratch, mut rig) = changed_to(&changed_entry()).await;
    let transport = Arc::clone(&rig.state.runtime.local_mcp);
    let expected = |op: &str| -> Vec<Value> {
        let requests = adapter.requests.lock().unwrap();
        let sent = requests.iter().filter(|request| request["op"] == op);
        sent.map(|request| request["expect_digest"].clone())
            .collect()
    };
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
    // Past every check of the tool, the adapter still gets the old digest.
    let early = dispatch(&transport);
    assert_eq!(early.error_code.as_deref(), Some("server_changed"));
    let old = json!(digest(&first_entry()));
    assert!(expected("tools/call").iter().all(|digest| *digest == old));
    assert!(expected("tools/list").iter().all(|digest| *digest == old));

    accepted(&mut rig, &changed_entry()).await;
    let new = json!(digest(&changed_entry()));
    probe(&rig).unwrap();
    assert_eq!(expected("tools/list").last(), Some(&new));
    assert_eq!(statuses(&tools(&mut rig).await), ["active"; 2]);
    assert_eq!(dispatch(&transport).response, Some(json!({"ok":true})));
    assert_eq!(expected("tools/call").last(), Some(&new));
}

/// Until the accepted program's own list is read, its tools are only known from
/// the program before, so they stay held: while the list is read, and also when
/// it can't be. This holds for both ways of accepting a program.
#[tokio::test]
async fn an_accepted_program_has_no_usable_tool_before_its_own_list() {
    for whole_program in [true, false] {
        let (adapter, _scratch, mut rig) = changed_to(&changed_entry()).await;
        if whole_program {
            accepted(&mut rig, &changed_entry()).await;
        } else {
            let approval = approve_write_note(&mut rig).await;
            assert_eq!(approval["reply"]["body"]["outcome"], "approved");
        }
        assert_eq!(reviewed(&rig), digest(&changed_entry()));
        let reading = tools(&mut rig).await;
        assert_eq!(reading["listing"], "pending", "{whole_program}");
        assert_eq!(statuses(&reading), ["held"; 2], "{whole_program}");
        does_not_start(&adapter, true);
        assert!(probe(&rig).is_err());
        let failed = tools(&mut rig).await;
        assert_eq!(failed["listing"], "failed", "{whole_program}");
        assert_eq!(statuses(&failed), ["held"; 2], "{whole_program}");
        does_not_start(&adapter, false);
        probe(&rig).unwrap();
        let expected = if whole_program { "active" } else { "held" };
        assert_eq!(statuses(&tools(&mut rig).await), [expected, "active"]);
    }
}

/// Approving a tool of a program that hasn't listed anything reads its list
/// right away, so the person doesn't wait for the next regular one.
#[tokio::test]
async fn approving_one_tool_of_an_unlisted_program_reads_its_list() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    adapter.expect_digest.store(true, Ordering::SeqCst);
    let (_scratch, mut rig) = local_rig(&adapter, true);
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    read_to_the_end(&mut rig, "listed").await;
    adapter.set_entry(SERVER, changed_entry());
    assert!(probe(&rig).is_err());
    approve_write_note(&mut rig).await;
    read_to_the_end(&mut rig, "listed").await;
    assert_eq!(statuses(&tools(&mut rig).await), ["held", "active"]);
}

/// A mistyped program never listed a tool. Once the person has corrected and
/// accepted it, its list is read at once, and it is the server's first one.
#[tokio::test]
async fn a_program_that_never_started_is_usable_after_one_acceptance() {
    let adapter = FakeAdapter::with_entry(SERVER, program("npxx"));
    adapter.expect_digest.store(true, Ordering::SeqCst);
    does_not_start(&adapter, true);
    let (_scratch, mut rig) = local_rig(&adapter, true);
    rig.bind(Some("alfonso-desktop")).await;
    let request = adopt(SERVER, &digest(&program("npxx")), &[]);
    let reply = rig.call(ADD, request).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    read_to_the_end(&mut rig, "failed").await;
    assert_eq!(local_row(&mut rig).await["start_error"], "start_failed");
    does_not_start(&adapter, false);
    adapter.set_entry(SERVER, first_entry());
    assert!(probe(&rig).is_err());
    let before = page(&mut rig).await;
    assert_eq!(before["tools"], json!({"listing":"failed","tools":[]}));
    assert_eq!(before["row"]["start_error"], "server_changed");
    accepted(&mut rig, &first_entry()).await;
    read_to_the_end(&mut rig, "listed").await;
    let page = page(&mut rig).await;
    for name in ["read_note", "write_note"] {
        assert_eq!(tool(&page["tools"], name)["status"], "active", "{page}");
    }
    assert_eq!(page["row"]["state"], "active");
    assert_eq!(page["row"]["tools"], json!({"usable":2,"held":0}));
}

/// Wait until the list that the module reads by itself has ended.
async fn read_to_the_end(rig: &mut Rig, listing: &str) {
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while tools(rig).await["listing"] != listing {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the list never became {listing}"));
}

/// After an acceptance the list is `pending` until its reading has ended, and
/// each way in which it ends moves the overview's digest and wakes the watch,
/// also when the list is the one from before.
#[tokio::test]
async fn an_app_can_tell_when_the_list_after_an_acceptance_was_read() {
    for ending in ["same list", "does not start", "adapter unreachable"] {
        let (adapter, _scratch, mut rig) = changed_to(&changed_entry()).await;
        let old_tools = tools(&mut rig).await;
        let waiting = overview(&mut rig).await;
        accepted(&mut rig, &changed_entry()).await;
        let reading = overview(&mut rig).await;
        assert_ne!(reading["digest"], waiting["digest"], "{ending}");
        assert!(is_reading(&page(&mut rig).await), "{ending}");
        let request = json!({"method":"connections.watch","params":{"digest":"stale"}});
        let watch = rig.request(17, 3, request).await;
        let first = body(&rig.frame(watch).await);
        assert_eq!(first["digest"], reading["digest"], "{ending}");

        match ending {
            "does not start" => does_not_start(&adapter, true),
            "adapter unreachable" => {
                *adapter.next_entry_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
            }
            _ => {}
        }
        assert_eq!(probe(&rig).is_ok(), ending == "same list", "{ending}");
        let moved = body(&rig.frame(watch).await);
        assert_ne!(moved["digest"], reading["digest"], "{ending}");
        assert_eq!(overview(&mut rig).await["digest"], moved["digest"]);
        let page = page(&mut rig).await;
        let (listing, state, start_error) = match ending {
            "same list" => ("listed", "active", Value::Null),
            "does not start" => ("failed", "degraded", json!("start_failed")),
            _ => ("failed", "degraded", Value::Null),
        };
        assert_eq!(page["tools"]["listing"], listing, "{ending}: {page}");
        assert_eq!(page["row"]["state"], state, "{ending}: {page}");
        assert_eq!(page["row"]["start_error"], start_error, "{ending}: {page}");
        for name in ["read_note", "write_note"] {
            let (old, new) = (tool(&old_tools, name), tool(&page["tools"], name));
            assert_eq!(old["revision"], new["revision"]);
            let usable = ending == "same list";
            let status = if usable { "active" } else { "held" };
            assert_eq!(new["status"], status, "{ending}");
        }
        assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
    }
}

/// Another change makes another `change`, and so another digest, also when only
/// a variable's value is different.
#[tokio::test]
async fn the_overviews_digest_follows_the_change() {
    let (adapter, _scratch, mut rig) = added(first_entry()).await;
    probe(&rig).unwrap();
    let mut digests = BTreeSet::from([overview(&mut rig).await["digest"].to_string()]);
    for (entry, differs) in [
        (other_value(), json!(["env"])),
        (program("/opt/npx"), json!(["command"])),
        (changed_entry(), json!(["args"])),
    ] {
        adapter.set_entry(SERVER, entry);
        assert!(probe(&rig).is_err());
        let overview = overview(&mut rig).await;
        assert_no_env(&overview);
        let row = connection_row(&overview, &json!(CONNECTION));
        assert_eq!(row["change"]["differs"], differs);
        let names = json!(["FILES_MODE", "FILES_TOKEN"]);
        assert_eq!(row["change"]["reviewed"]["env_names"], names);
        assert!(digests.insert(overview["digest"].to_string()), "{differs}");
    }
}
