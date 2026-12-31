//! Calls of code programs that are held while the person decides, from the program's first call
//! to the late result that Automations collects. Two tests record the samples for Automations
//! and for Approvals.

use super::*;
use crate::connections_app_tests::AppRoute;
use crate::late_calls::pass_for_test;
use cortexkit_role_tool_provider::result::MAX_RESULT_BYTES;
use cortexkit_role_tool_provider::{HELD_REPLY_V1, TOOL_RESULT_V1_CAPABILITY};
use plexus_core::agent_registry::{AgentLookup, AgentRegistry, BotResidence};
use plexus_core::consent_card::{Declared, CONSENT_GET, CONSENT_WITHDRAW, OPTION_APPROVE};
use plexus_core::storage::held_calls::LateRow;
use plexus_core::transport::MockResponse;
use std::sync::atomic::{AtomicBool, Ordering};

/// The samples for Automations.
const HELD: &str = "held-program-calls-v1";
/// The samples for Approvals.
const WAITING: &str = "waiting-cards-v1";
const TOOL: &str = "zeta_edit";

/// Approvals that lets Plexus reach its cards without their session, and hands the card of an
/// ended program over to the next one.
#[derive(Default)]
struct Desk {
    cards: Mutex<Vec<(Value, Value)>>,
    /// Each call with the session of its route, or null for Plexus's own route.
    calls: Mutex<Vec<Value>>,
    /// The operation that Approvals can't serve yet after a restart, and how often it fails.
    not_ready: Mutex<Option<(&'static str, usize)>>,
    /// Whether the daemon lists Approvals as running.
    is_listed: AtomicBool,
}

impl Desk {
    fn answer(&self, id: &str, state: &str, choice: Option<&str>) {
        let index = id.strip_prefix("card-").unwrap().parse::<usize>().unwrap();
        let record = &mut self.cards.lock().unwrap()[index - 1].1;
        record["state"] = json!(state);
        if let Some(choice) = choice {
            record["answered_choice_id"] = json!(choice);
            record["answered_at_ms"] = json!(plexus_core::now_ms());
        }
    }

    /// Approvals keeps a card's text in memory only, so a restart withdraws the card.
    fn restart(&self) {
        for (_, record) in self.cards.lock().unwrap().iter_mut() {
            if record["state"] == "pending" {
                record["state"] = json!("withdrawn");
                record["withdrawn_reason"] = json!("preview_unavailable");
            }
        }
    }

    fn fails(&self, operation: &str) -> bool {
        let mut not_ready = self.not_ready.lock().unwrap();
        match &mut *not_ready {
            Some((failing, left)) if *failing == operation && *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }

    fn state(&self, id: &str) -> Value {
        let index = id.strip_prefix("card-").unwrap().parse::<usize>().unwrap();
        self.cards.lock().unwrap()[index - 1].1["state"].clone()
    }

    fn serve(&self, session: Value, operation: &str, params: Value) -> Value {
        self.calls.lock().unwrap().push(json!({"session": session,
            "request": {"method": operation, "params": params}}));
        let mut cards = self.cards.lock().unwrap();
        if operation == CONSENT_REQUEST {
            let open = cards.iter().position(|(filed, record)| {
                record["state"] == "pending"
                    && record["left_over"] == true
                    && filed["dedup_key"] == params["dedup_key"]
            });
            let shown = plexus_core::jcs::canonicalize(&json!({
                "label": params["transient_preview"]["label"],
                "text": params["transient_preview"]["text"]}))
            .unwrap();
            let id = format!("card-{}", open.unwrap_or(cards.len()) + 1);
            let record = json!({"elicitation_id": id, "kind": "consent", "state": "pending",
                "args_digest": params["args_digest"],
                "preview_digest": plexus_core::jcs::sha256_hex(&shown)});
            match open {
                Some(index) => cards[index] = (params, record),
                None => cards.push((params, record)),
            }
            return json!({"elicitation_id": id});
        }
        let id = params["elicitation_id"].as_str().unwrap();
        let index = id.strip_prefix("card-").unwrap().parse::<usize>().unwrap();
        let record = &mut cards[index - 1].1;
        if params["session_ended"] == true {
            assert_eq!(operation, CONSENT_DETACH);
            record["left_over"] = json!(true);
        }
        if operation == CONSENT_WITHDRAW && record["state"] == "pending" {
            record["state"] = json!("withdrawn");
        }
        record.clone()
    }
}

impl ElicitationRoute for Desk {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn declared_by(&self, _: &str) -> Declared {
        if self.is_listed.load(Ordering::Relaxed) {
            Declared::Separately
        } else {
            Declared::Unread
        }
    }

    fn module_provides(&self, _: &str, capability: &str) -> bool {
        matches!(
            capability,
            "consent-own-cards/v1" | "consent-take-over/v1" | "withdraw-person-stopped/v1"
        )
    }

    fn call_unscoped(
        &self,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if self.fails(operation) {
            return Err(ElicitationCallError::NotSent);
        }
        Ok(self.serve(Value::Null, operation, params))
    }

    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if operation == CONSENT_AWAIT || self.fails(operation) {
            // A call that waits inside its request gives up at once.
            return Err(ElicitationCallError::NotSent);
        }
        Ok(self.serve(json!(scope.scope_ref), operation, params))
    }
}

/// The daemon's word about the programs. Each is live until a test ends it.
#[derive(Default)]
struct Runs(Mutex<Vec<String>>);

impl ScopeReader for Runs {
    fn describe(&self, owner: &str, scope_ref: &str) -> Result<ScopeDescription, ScopeReadError> {
        self.describe_plugin_run(owner, scope_ref)
            .map(|(scope, _)| scope)
    }

    fn describe_plugin_run(
        &self,
        _: &str,
        scope_ref: &str,
    ) -> Result<(ScopeDescription, Option<String>), ScopeReadError> {
        let is_over = self.0.lock().unwrap().iter().any(|over| over == scope_ref);
        let scope = ScopeDescription {
            status: if is_over {
                ScopeStatus::Ended
            } else {
                ScopeStatus::Live
            },
            owner_configured: true,
            owner_synced: true,
            live: (!is_over).then(|| CallScope::from_stamp(&program(scope_ref))),
            parent: None,
            expires_at_ms: None,
        };
        Ok((scope, Some(format!("run-of-{scope_ref}"))))
    }
}

struct EverybodyIsHere;

impl AgentRegistry for EverybodyIsHere {
    fn lookup(&self, _: &str) -> AgentLookup {
        AgentLookup::Unavailable
    }

    fn bot_residence(&self, _: &str) -> BotResidence {
        BotResidence::Local
    }
}

/// A code program of the Fonso.
fn program(scope_ref: &str) -> ScopeStamp {
    ScopeStamp::new(principal("prefrontal"), scope_ref, 1, ScopeKind::Ephemeral)
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some(AGENT.into()))
                .with_delegates(false)
                .with_run_id(Some(format!("run-of-{scope_ref}"))),
        )
}

struct Rig {
    state: Arc<ModuleState>,
    transport: Arc<MockTransport>,
    desk: Arc<Desk>,
    runs: Arc<Runs>,
}

fn rig() -> Rig {
    let (mut state, transport) = mock_module();
    let (desk, runs) = (Arc::new(Desk::default()), Arc::new(Runs::default()));
    desk.is_listed.store(true, Ordering::Relaxed);
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.agent_registry = Arc::new(EverybodyIsHere);
    runtime.engine = GovernanceEngine::new(
        runtime.store.clone(),
        Arc::new(StubCredentialSource::default()) as Arc<dyn CredentialSource>,
        transport.clone() as Arc<dyn Transport>,
    )
    .with_scope_reader(runs.clone())
    .with_consent_cards(Arc::new(ConsentCards::new(desk.clone())));
    state.runtime.late_calls.hold_for_test();
    install_server_tools(&state);
    transport.set_response(MockResponse::Success(json!({"saved": true})));
    Rig {
        state,
        transport,
        desk,
        runs,
    }
}

fn reads_held() -> Vec<String> {
    vec![TOOL_RESULT_V1_CAPABILITY.into(), HELD_REPLY_V1.into()]
}

fn edit(key: &str, what: &str) -> Value {
    json!({"name": TOOL, "arguments": {"page": what}, "call_key": key})
}

impl Rig {
    async fn route(&self, name: &str) -> Arc<RouteBindings> {
        let declared = Some(reads_held());
        bound_declaring(
            &self.state,
            "basal",
            program(name),
            CallMode::Codemode,
            declared,
        )
        .await
    }

    /// One request of a program's route, as a sample.
    async fn on(&self, name: &str, request: Value) -> Value {
        let reply = call_request(&self.state, &self.route(name).await, &request).await;
        json!({"route": {"principal": principal("basal"), "scope": program(name),
                "call_mode": CallMode::Codemode, "consumer_capabilities": reads_held()},
            "request": request, "reply": reply})
    }

    /// One request of Automations' own route, on which it collects late results.
    async fn own(&self, op: &str, arguments: Value) -> Value {
        let routes = Arc::new(RouteBindings::new());
        let bind = bind_route(&self.state, &routes, principal("basal"), None, None).await;
        assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
        let request = json!({"name": op, "arguments": arguments});
        let reply = call_request(&self.state, &routes, &request).await;
        json!({"route": {"principal": principal("basal")}, "request": request, "reply": reply})
    }

    /// The card that a held call waits for.
    async fn hold(&self, name: &str, key: &str, what: &str) -> String {
        let sample = self.on(name, edit(key, what)).await;
        let held = &sample["reply"]["held"];
        assert_eq!(held["reason"], "consent", "{sample}");
        assert!(sample["reply"].get("isError").is_none(), "{sample}");
        held["detail"]["elicitation_id"].as_str().unwrap().into()
    }

    fn late(&self) -> Vec<LateRow> {
        let page = self
            .state
            .store()
            .late_results("reserved:basal", 0, 100, usize::MAX);
        page.unwrap().rows
    }

    fn sent(&self) -> usize {
        self.transport.requests().len()
    }
}

/// Replace what differs from run to run.
fn steady(sample: &mut Value) {
    match sample {
        Value::Object(members) => {
            for (name, value) in members {
                match name.as_str() {
                    "settled_at" => *value = json!(1_767_225_600_000_u64),
                    "provider_incarnation" => *value = json!("plexus-start-1"),
                    "requester_ref" => *value = json!("req_fixture"),
                    _ => steady(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(steady),
        _ => {}
    }
}

fn record(folder: &str, name: &str, mut sample: Value) {
    steady(&mut sample);
    pinned_in(folder, name, &sample);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_calls_are_recorded_for_automations() {
    let rig = rig();
    let hold = rig.on("program-1", edit("run-1/save", "Garden plan")).await;
    let card = hold["reply"]["held"]["detail"]["elicitation_id"].clone();
    let card = card.as_str().unwrap();
    pass_for_test(&rig.state).await;
    let nothing = rig.own("late_results", json!({})).await;
    assert_eq!(nothing["reply"]["entries"], json!([]), "{nothing}");
    record(HELD, "hold.json", hold);

    rig.desk.answer(card, "answered", Some(OPTION_APPROVE));
    pass_for_test(&rig.state).await;
    let yes = rig.own("late_results", json!({"limit": 10})).await;
    let entry = &yes["reply"]["entries"][0];
    assert_eq!(entry["kind"], "result", "{yes}");
    assert_eq!(
        entry["result"],
        json!({"content": [{"type": "text", "text": "{\"saved\":true}"}],
            "isError": false, "structuredContent": {"saved": true}}),
        "the bytes of a direct reply"
    );
    assert_eq!(rig.sent(), 1);
    let cursor = yes["reply"]["cursor"].clone();
    // Automations asks over the program's own route, and names its scope in a withdrawal.
    let request = json!({"name": "late_results", "arguments": {"limit": 10}});
    let same = rig.on("program-1", request).await;
    assert_eq!(same["reply"], yes["reply"]);
    let stamp = CallScope::from_stamp(&program("program-1"));
    let scope = json!({"owner": stamp.owner, "ref": stamp.scope_ref,
        "scope_epoch": stamp.scope_epoch});
    let request = json!({"name": manifest::WITHDRAW_TOOL,
        "arguments": {"call_key": "run-1/save", "scope": scope}});
    let named = rig.on("program-1", request).await;
    assert_eq!(named["reply"]["answer"], "already_started", "{named}");
    record(HELD, "yes.json", yes);

    let after = rig
        .on(
            "program-1",
            json!({"name": manifest::WITHDRAW_TOOL, "arguments": {"call_key": "run-1/save"}}),
        )
        .await;
    assert_eq!(after["reply"]["answer"], "already_started", "{after}");
    record(HELD, "withdrawal-after-the-claim.json", after);

    let ack = rig
        .own("late_results.ack", json!({"through": cursor}))
        .await;
    assert_eq!(ack["reply"], json!({}), "{ack}");
    let request = json!({"name": "late_results.ack", "arguments": {"through": cursor}});
    let again = rig.on("program-1", request).await;
    assert_eq!(again["reply"], json!({}), "{again}");
    record(HELD, "acknowledgement.json", ack);
    assert!(rig.late().is_empty());

    for (name, state, choice, reason) in [
        ("no.json", "answered", Some("deny"), "denied"),
        ("expiry.json", "expired", None, "expired"),
    ] {
        let card = rig.hold("program-1", name, name).await;
        rig.desk.answer(&card, state, choice);
        pass_for_test(&rig.state).await;
        let cursor = rig.own("late_results", json!({})).await;
        let entries = cursor["reply"]["entries"].as_array().unwrap();
        let entry = entries.last().unwrap();
        assert_eq!(entry["kind"], "not_started", "{cursor}");
        assert_eq!(entry["reason"], reason, "{cursor}");
        assert_eq!(entry["detail"], json!({"consent": reason}), "{cursor}");
        let through = cursor["reply"]["cursor"].clone();
        rig.own("late_results.ack", json!({"through": through}))
            .await;
        record(HELD, name, cursor);
    }

    rig.hold("program-1", "run-1/stopped", "Stopped").await;
    let request = json!({"name": manifest::WITHDRAW_TOOL,
        "arguments": {"call_key": "run-1/stopped", "reason": "person_stopped"}});
    let stopped = rig.on("program-1", request).await;
    assert_eq!(stopped["reply"], json!({"answer": "withdrawn"}));
    record(HELD, "withdrawal-after-a-stop.json", stopped);

    rig.hold("program-1", "run-1/later", "Notes").await;
    let before = rig
        .on(
            "program-1",
            json!({"name": manifest::WITHDRAW_TOOL, "arguments": {"call_key": "run-1/later"}}),
        )
        .await;
    assert_eq!(before["reply"], json!({"answer": "withdrawn"}));
    record(HELD, "withdrawal-before-the-claim.json", before);
    assert_eq!(rig.sent(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_card_is_recorded_for_approvals() {
    let rig = rig();
    let card = rig.hold("program-1", "run-1/save", "Garden plan").await;
    rig.on(
        "program-1",
        json!({"name": manifest::WITHDRAW_TOOL, "arguments": {"call_key": "run-1/save"}}),
    )
    .await;
    rig.runs.0.lock().unwrap().push("program-1".into());
    pass_for_test(&rig.state).await;
    let again = rig.hold("program-2", "run-2/save", "Garden plan").await;
    assert_eq!(again, card, "the card goes over to the next program");

    let calls = rig.desk.calls.lock().unwrap().clone();
    let of = |method: &str| -> Vec<Value> {
        let mut calls = calls.clone();
        calls.retain(|call| call["request"]["method"] == method);
        calls
    };
    let [mut filing, mut refiling] = <[Value; 2]>::try_from(of(CONSENT_REQUEST)).unwrap();
    let detach = of(CONSENT_DETACH).remove(0);
    assert_eq!(detach["request"]["params"]["session_ended"], true);
    assert_eq!(filing["session"], "program-1");
    assert_eq!(refiling["session"], "program-2");
    let key = |call: &Value| call["request"]["params"]["dedup_key"].clone();
    assert_eq!(key(&filing), key(&refiling));
    for (call, left) in [(&mut filing, 86_400_000), (&mut refiling, 86_100_000)] {
        let ends = &mut call["request"]["params"]["expires_in_ms"];
        assert!((86_000_000..=86_400_000).contains(&ends.as_i64().unwrap()));
        // The second filing sends the time that is left.
        *ends = json!(left);
    }
    record(WAITING, "filing.json", filing);
    record(WAITING, "detach.json", detach);
    record(WAITING, "refiling.json", refiling);
}

/// What an app reads in "Done in your name" about calls that asked: one that waits, one that the
/// person allowed and that ran, and one that they didn't allow. A row keeps its place when its
/// card is answered between two reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_of_calls_that_asked_is_recorded_for_the_apps() {
    let rig = rig();
    let ran = rig.hold("program-1", "run-1/plan", "Garden plan").await;
    rig.desk.answer(&ran, "answered", Some(OPTION_APPROVE));
    let declined = rig.hold("program-1", "run-1/list", "Shopping list").await;
    rig.desk.answer(&declined, "answered", Some("deny"));
    pass_for_test(&rig.state).await;
    rig.hold("program-1", "run-1/notes", "Notes").await;
    let late = rig.hold("program-1", "run-1/recipes", "Recipes").await;

    let app = AppRoute::desktop(&rig.state).await;
    let read = async |params: Value| {
        let (kind, body) = app.call("audit.list", params.clone()).await;
        assert_eq!(kind, FrameType::Response, "{body}");
        json!({"request": {"method": "audit.list", "params": params}, "reply": body})
    };
    let codes = |sample: &Value| -> Vec<(String, String)> {
        let rows = sample["reply"]["entries"].as_array().unwrap();
        rows.iter()
            .map(|row| {
                let text = |name: &str| row[name].as_str().unwrap().to_owned();
                (text("verdict_code"), text("reason_code"))
            })
            .collect()
    };
    let pair = |verdict: &str, reason: &str| (verdict.to_owned(), reason.to_owned());
    let waits = || pair("held", "action_request_created");
    let allowed = || pair("allowed", "approved_by_person");

    let first = read(json!({"limit": 2})).await;
    assert_eq!(codes(&first), [waits(), waits()]);
    rig.desk.answer(&late, "answered", Some(OPTION_APPROVE));
    pass_for_test(&rig.state).await;
    let cursor = first["reply"]["next_cursor"].clone();
    let second = read(json!({"limit": 2, "cursor": cursor})).await;
    assert_eq!(
        codes(&second),
        [pair("refused", "consent_denied"), allowed()]
    );
    assert_eq!(second["reply"]["next_cursor"], Value::Null);
    let again = read(json!({"limit": 2})).await;
    assert_eq!(codes(&again), [allowed(), waits()]);
    let place = |sample: &Value| sample["reply"]["entries"][0]["journal_id"].clone();
    assert_eq!(place(&first), place(&again), "the row keeps its place");

    // The card runs out, and the plugin is turned off while a card is open. Nobody said no.
    let unanswered = rig.hold("program-1", "run-1/books", "Books").await;
    rig.desk.answer(&unanswered, "expired", None);
    pass_for_test(&rig.state).await;
    let store = rig.state.store();
    store
        .revoke_catalog_plugin_access(AGENT, SERVER_PACKAGE, "reserved:prefrontal")
        .unwrap();
    let without_an_answer = read(json!({"limit": 3})).await;
    assert_eq!(
        codes(&without_an_answer),
        [
            pair("refused", "approval_expired"),
            allowed(),
            pair("refused", "approval_withdrawn"),
        ]
    );

    let mut sample = json!({
        "first_page": first,
        "second_page_after_an_answer": second,
        "first_page_again": again,
        "ended_without_an_answer": without_an_answer,
    });
    let mut requests = Vec::new();
    for page in sample.as_object_mut().unwrap().values_mut() {
        for row in page["reply"]["entries"].as_array_mut().unwrap() {
            let id = row["request_id"].as_str().expect("a held call").to_owned();
            let known = requests.iter().position(|request| *request == id);
            let number = known.unwrap_or_else(|| {
                requests.push(id);
                requests.len() - 1
            });
            row["request_id"] = json!(format!("request-{}", number + 1));
            row["ts"] = json!(1_767_225_600_000_i64);
        }
    }
    assert_eq!(requests.len(), 5);
    pinned_in(
        "person-action-rules-v1",
        "history-of-calls-that-asked.json",
        &sample,
    );
}

/// Automations must see nothing of all this before it is switched on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_held_or_declared_before_it_is_switched_on() {
    let mut rig = rig();
    Arc::get_mut(&mut rig.state).unwrap().runtime.late_calls = Default::default();
    assert_eq!(
        rig.state.runtime.late_calls.holds(),
        crate::late_calls::HOLDS_PROGRAM_CALLS
    );
    let sample = rig.on("program-1", edit("run-1/save", "Garden plan")).await;
    let reads = rig.own("late_results", json!({})).await;
    if crate::late_calls::HOLDS_PROGRAM_CALLS {
        assert!(sample["reply"].get("held").is_some(), "{sample}");
        return;
    }
    assert_eq!(sample["reply"]["errorCode"], "access_pending", "{sample}");
    let text = sample["reply"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        text,
        "The person hasn't answered yet. Make the same call again in this program to go on waiting."
    );
    assert_eq!(reads["reply"]["error"]["code"], "unknown_method", "{reads}");
}

/// A program on a route that can't read `held` waits inside its call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_without_the_declaration_is_never_held() {
    let rig = rig();
    for declared in [None, Some(vec![TOOL_RESULT_V1_CAPABILITY.to_owned()])] {
        let route = bound_declaring(
            &rig.state,
            "basal",
            program("program-1"),
            CallMode::Codemode,
            declared,
        )
        .await;
        let reply = call_request(&rig.state, &route, &edit("run-1/save", "Garden plan")).await;
        assert!(reply.get("held").is_none(), "{reply}");
        assert_eq!(reply["errorCode"], "access_pending", "{reply}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_that_is_too_big_says_that_the_call_was_made() {
    let rig = rig();
    let card = rig.hold("program-1", "run-1/save", "Garden plan").await;
    rig.transport.set_response(MockResponse::Success(
        json!({"text": "x".repeat(MAX_RESULT_BYTES)}),
    ));
    rig.desk.answer(&card, "answered", Some(OPTION_APPROVE));
    pass_for_test(&rig.state).await;
    let late = rig.late().remove(0);
    let reply = late.result.unwrap();
    assert!(reply.len() < 10_000, "{}", reply.len());
    assert!(reply.contains("The operation completed"), "{reply}");
    pass_for_test(&rig.state).await;
    assert_eq!(rig.sent(), 1);
}

/// The plugin is turned off for the Fonso while the card is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_that_lost_the_plugin_gets_no_send_and_the_card_closes() {
    let rig = rig();
    let card = rig.hold("program-1", "run-1/save", "Garden plan").await;
    rig.state
        .store()
        .revoke_catalog_plugin_access(AGENT, SERVER_PACKAGE, "reserved:prefrontal")
        .unwrap();
    let late = rig.late().remove(0);
    assert_eq!(late.kind, "not_started");
    assert_eq!(late.reason.as_deref(), Some("withdrawn"));
    pass_for_test(&rig.state).await;
    assert_eq!(rig.desk.state(&card), "withdrawn");
    rig.desk.answer(&card, "answered", Some(OPTION_APPROVE));
    pass_for_test(&rig.state).await;
    assert_eq!(rig.sent(), 0);
}

/// Catches a card that outlives the person's Stop: a late yes would let the same action run in a
/// later turn. When only the program's time is over, the question stays with the Fonso.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_closes_when_the_person_stops_the_program() {
    let take_back = |key: &str, reason: Option<&str>| {
        json!({"name": manifest::WITHDRAW_TOOL,
        "arguments": {"call_key": key, "reason": reason}})
    };
    let rig = rig();
    let stopped = rig.hold("program-1", "run-1/save", "Garden plan").await;
    let answered = rig.hold("program-1", "run-1/list", "Shopping list").await;
    let late = rig.hold("program-1", "run-1/note", "A note").await;
    let shared = rig.hold("program-1", "run-1/both", "Both").await;
    assert_eq!(rig.hold("program-2", "run-2/both", "Both").await, shared);

    // The yes is there, but nothing has been sent for it yet.
    rig.desk.answer(&answered, "answered", Some(OPTION_APPROVE));
    for (key, reason) in [
        ("run-1/save", Some("person_stopped")),
        ("run-1/list", Some("person_stopped")),
        ("run-1/both", Some("person_stopped")),
        ("run-1/note", Some("a_word_of_a_later_version")),
    ] {
        let reply = rig.on("program-1", take_back(key, reason)).await["reply"].take();
        assert_eq!(reply, json!({"answer": "withdrawn"}), "{key}");
    }
    pass_for_test(&rig.state).await;
    assert_eq!(rig.desk.state(&stopped), "withdrawn");
    let told = |card: &str| {
        let calls = rig.desk.calls.lock().unwrap();
        let asked = calls.iter().map(|call| &call["request"]);
        asked
            .filter(|request| request["method"] == CONSENT_WITHDRAW)
            .filter(|request| request["params"]["elicitation_id"] == card)
            .map(|request| request["params"]["reason"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(told(&stopped), ["person_stopped"]);
    assert_eq!(rig.desk.state(&shared), "pending", "another program waits");
    assert_eq!(rig.desk.state(&late), "pending", "nobody pressed Stop");

    // A later turn asks again, also where the person had said yes before the Stop.
    let again = rig.hold("program-3", "run-3/list", "Shopping list").await;
    assert_ne!(again, answered);
    let again = rig.hold("program-3", "run-3/save", "Garden plan").await;
    assert_ne!(again, stopped);
    assert_eq!(rig.sent(), 0);
}

/// `Promise.all` over forty changes, and a person who answers them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_calls_at_once_are_each_sent_once() {
    let rig = Arc::new(rig());
    let mut calls = tokio::task::JoinSet::new();
    for index in 0..40 {
        let rig = Arc::clone(&rig);
        let (key, what) = (format!("run-1/{index}"), format!("Page {index}"));
        calls.spawn(async move { rig.hold("program-1", &key, &what).await });
    }
    let mut cards = Vec::new();
    while let Some(card) = calls.join_next().await {
        cards.push(card.unwrap());
    }
    cards.sort();
    cards.dedup();
    assert_eq!(cards.len(), 40);
    for card in &cards {
        rig.desk.answer(card, "answered", Some(OPTION_APPROVE));
    }
    pass_for_test(&rig.state).await;
    pass_for_test(&rig.state).await;
    let late = rig.late();
    assert_eq!((rig.sent(), late.len()), (40, 40));
    assert!(late.iter().all(|row| row.outcome == "ok"), "{late:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_goes_on_waiting_when_approvals_restarts_more_than_once() {
    let rig = rig();
    rig.hold("program-1", "run-1/save", "Garden plan").await;
    for card in ["card-2", "card-3"] {
        rig.desk.restart();
        pass_for_test(&rig.state).await;
        assert_eq!(rig.desk.state(card), "pending");
        assert!(rig.late().is_empty(), "{card}: nobody has decided anything");
    }
    rig.desk.answer("card-3", "answered", Some(OPTION_APPROVE));
    pass_for_test(&rig.state).await;
    assert_eq!(rig.late().len(), 1);
    assert_eq!(rig.sent(), 1);
}

/// Right after a restart the daemon may not list Approvals yet, or Approvals can't take a card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_goes_on_waiting_while_approvals_is_not_ready_for_a_card() {
    let rig = rig();
    rig.hold("program-1", "run-1/save", "Garden plan").await;
    rig.desk.restart();
    rig.desk.is_listed.store(false, Ordering::Relaxed);
    pass_for_test(&rig.state).await;
    rig.desk.is_listed.store(true, Ordering::Relaxed);
    *rig.desk.not_ready.lock().unwrap() = Some((CONSENT_REQUEST, 1));
    pass_for_test(&rig.state).await;
    assert!(rig.late().is_empty(), "the program still waits");
    assert_eq!(rig.desk.cards.lock().unwrap().len(), 1);
    pass_for_test(&rig.state).await;
    assert_eq!(rig.desk.state("card-2"), "pending");
    assert!(rig.late().is_empty());
}

/// Approvals sends no notice about a card that it lost in a restart. The daemon's list of modules
/// changes then, first when Approvals goes and again when it's back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_that_a_restart_lost_is_back_within_seconds() {
    let rig = rig();
    rig.hold("program-1", "run-1/save", "Garden plan").await;
    let (_stop, stopped) = tokio::sync::mpsc::channel(1);
    let task = crate::late_calls::spawn(Arc::clone(&rig.state), stopped);
    let reads = || {
        let calls = rig.desk.calls.lock().unwrap();
        let is_read = |call: &&Value| call["request"]["method"] == CONSENT_GET;
        calls.iter().filter(is_read).count()
    };
    let before_the_next_look = Duration::from_secs(45);
    let done = tokio::time::timeout(before_the_next_look, async {
        // The first look at everything. The next one is a minute away.
        while reads() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rig.desk.restart();
        rig.desk.is_listed.store(false, Ordering::Relaxed);
        rig.state.runtime.late_calls.modules_changed.notify_one();
        tokio::time::sleep(Duration::from_millis(300)).await;
        rig.desk.is_listed.store(true, Ordering::Relaxed);
        rig.state.runtime.late_calls.modules_changed.notify_one();
        while rig.desk.cards.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    done.await
        .expect("the new card is there before the next look at everything");
    task.abort();
    assert_eq!(rig.desk.state("card-2"), "pending");
    assert!(rig.late().is_empty(), "the program still waits");
}

/// The notice about a card can come before Approvals can be asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_card_that_cannot_be_read_yet_is_read_again_soon() {
    let rig = rig();
    let card = rig.hold("program-1", "run-1/save", "Garden plan").await;
    let reads = || {
        let calls = rig.desk.calls.lock().unwrap();
        let is_read = |call: &&Value| call["request"]["method"] == CONSENT_GET;
        calls.iter().filter(is_read).count()
    };
    let (_stop, stopped) = tokio::sync::mpsc::channel(1);
    let task = crate::late_calls::spawn(Arc::clone(&rig.state), stopped);
    let before_the_next_look = Duration::from_secs(45);
    let done = tokio::time::timeout(before_the_next_look, async {
        // The first look at everything. The next one is a minute away.
        while reads() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        *rig.desk.not_ready.lock().unwrap() = Some((CONSENT_GET, 1));
        rig.desk.answer(&card, "answered", Some(OPTION_APPROVE));
        rig.state.runtime.late_calls.card_settled(&card);
        while rig.late().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    done.await
        .expect("the answer is acted on before the next look at everything");
    task.abort();
    assert_eq!(rig.sent(), 1);
}
