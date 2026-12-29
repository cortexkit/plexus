//! "Always allow" on the card of a call, for all of the person's computers.

use super::always::{email_digest, list_tools, shared_rows, tool_digest, ME};
use super::denies::{listed, mail_rig, permission, BIRCH, CEDAR, CONNECTION, MAIL};
use super::*;
use cortexkit_fleet_guard::cingulate_grant::{ResourceKind, RowInput};
use plexus_core::consent_card::CONTROL_RPC_TIMEOUT;
use plexus_core::credentials::{CredentialError, CredentialSource, ResolvedCredential};
use plexus_core::email::SignIn;
use plexus_core::scope::CallScope;
use plexus_core::{
    AuthorizationRequest, Denial, DispatchOutcome, GovernanceEngine, MockTransport, OtherComputers,
    PersonsComputers, Transport,
};
use std::time::Instant;

pub(super) const ANNA: &str = "anna@example.com";
const ALWAYS_ACTION: &str = "always_action";
const ALWAYS_EXACT: &str = "always_exact";

/// The sign-in of the mail plugin.
struct Mailbox;

impl CredentialSource for Mailbox {
    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        plexus_core::StubCredentialSource::with_default_success(vec![42]).get_by_id(id)
    }

    fn email_sign_ins(&self) -> Result<Vec<SignIn>, CredentialError> {
        Ok(vec![SignIn {
            credential_id: Some("oauth:mail".into()),
            account_id: Some("account-example".into()),
            address: Some("Me@example.com".into()),
        }])
    }
}

/// What the person does with a card, and what their app signs with it.
pub(super) enum Answer {
    Nothing,
    Choice(&'static str),
    Signed(&'static str, Vec<Vec<u8>>),
}

type OnCard = Box<dyn FnMut(&Value) -> Answer + Send>;

/// Approvals, as far as a held call needs it.
pub(super) struct Desk {
    pub filed: Mutex<Vec<Value>>,
    /// What it answered to the last question about a card.
    replied: Mutex<Value>,
    pub takes_grants: AtomicBool,
    /// Whether everyday choices ask for "Verify it's you", too.
    pub checks_all: AtomicBool,
    pub verifies: AtomicBool,
    pub answer: Mutex<OnCard>,
    /// Whether anybody answers the cards.
    attended: AtomicBool,
}

impl Desk {
    fn card(&self) -> Value {
        self.filed.lock().unwrap().last().unwrap().clone()
    }

    pub(super) fn answers(&self, answer: impl FnMut(&Value) -> Answer + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(answer);
        self.attended.store(true, Ordering::Relaxed);
    }

    fn nobody_answers(&self) {
        *self.answer.lock().unwrap() = Box::new(|_| Answer::Nothing);
        self.attended.store(false, Ordering::Relaxed);
    }
}

impl ElicitationRoute for Desk {
    fn module_provides(&self, module: &str, capability: &str) -> bool {
        match (module, capability) {
            ("cingulate", "option-grant/v1") => self.takes_grants.load(Ordering::Relaxed),
            (
                "cingulate",
                "card-check-setting/v1" | "card-target-id/v1" | "permissions-sign/v1",
            ) => true,
            _ => false,
        }
    }

    fn supports_option_presence(&self) -> bool {
        true
    }

    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn supports_transient_preview_once(&self) -> bool {
        true
    }

    fn call_unscoped(
        &self,
        operation: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        assert_eq!(operation, "consent.card_check");
        let all = self.checks_all.load(Ordering::Relaxed);
        Ok(json!({"card_check": if all { "tap_and_check" } else { "tap" }}))
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if operation == "consent.request" {
            let mut filed = self.filed.lock().unwrap();
            filed.push(params);
            return Ok(json!({"elicitation_id": format!("card-{}", filed.len())}));
        }
        if operation == "consent.report_execution" {
            return Ok(json!({}));
        }
        let card = self.card();
        let mut reply = json!({"elicitation_id": params["elicitation_id"], "kind": "consent",
            "state": "answered", "args_digest": card["args_digest"],
            "requester_ref": card["requester_ref"]});
        let (choice, containers) = match (self.answer.lock().unwrap())(&card) {
            Answer::Nothing => {
                reply["state"] = json!("pending");
                return Ok(reply);
            }
            Answer::Choice(choice) => (choice, Vec::new()),
            Answer::Signed(choice, containers) => (choice, containers),
        };
        reply["answered_choice_id"] = json!(choice);
        if choice == ALWAYS_EXACT && self.verifies.load(Ordering::Relaxed) {
            reply["presence"] = json!("verified");
        }
        if !containers.is_empty() {
            let containers = containers.iter().map(|container| {
                let decoded: Value = serde_json::from_slice(container).unwrap();
                json!({"grant_id": decoded["record"]["id"],
                       "container_b64url": URL_SAFE_NO_PAD.encode(container)})
            });
            reply["grant_containers"] = containers.collect();
        }
        if let Some(preview) = card.get("transient_preview") {
            let content = json!({"label": preview["label"], "text": preview["text"]});
            let content = plexus_core::jcs::canonicalize(&content).unwrap();
            reply["preview_digest"] = json!(plexus_core::jcs::sha256_hex(&content));
        }
        *self.replied.lock().unwrap() = reply.clone();
        Ok(reply)
    }
}

fn cedar() -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "scope-example".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(CEDAR.into()),
        flow_id: None,
        delegates: true,
        owner_authorized: true,
    }
}

/// A person with two computers, and Cedar with the mail plugin on this one.
pub(super) struct CardRig {
    pub rig: SharingRig,
    pub desk: Arc<Desk>,
    pub sent: Arc<MockTransport>,
}

impl CardRig {
    /// Permissions for several computers are switched off.
    pub(super) fn switched_off(label: &str) -> Self {
        let mut rig = mail_rig(label);
        list_tools(&rig);
        // Reads and writes that ask are dated by the real clock, and so are records then.
        *rig.state.runtime.fleet_guard.fixed_time.lock().unwrap() = None;
        let desk = Arc::new(Desk {
            filed: Mutex::default(),
            replied: Mutex::default(),
            takes_grants: true.into(),
            checks_all: true.into(),
            verifies: true.into(),
            answer: Mutex::new(Box::new(|_| Answer::Nothing)),
            attended: false.into(),
        });
        let sent = Arc::new(MockTransport::default());
        let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
        Self::connect_desk(runtime, &desk, &sent);
        let rig = Self { rig, desk, sent };
        rig.sql("UPDATE connections SET status='active'");
        let store = rig.rig.state.store();
        let connection = store.connection("direct", CONNECTION).unwrap().unwrap();
        assert!(store
            .rebind_credential_reference("direct", CONNECTION, connection.generation, "oauth:mail")
            .unwrap());
        let mut access = permission(9, CEDAR);
        access.issued_at_ms = now() - 9_000;
        rig.rig.deliver(&access.sign());
        assert!(rig.rig.may_use(CEDAR, MAIL));
        rig
    }

    fn connect_desk(
        runtime: &mut crate::composition::ModuleRuntime,
        desk: &Arc<Desk>,
        sent: &Arc<MockTransport>,
    ) {
        runtime.engine = GovernanceEngine::new(
            Arc::clone(&runtime.store),
            Arc::new(Mailbox) as Arc<dyn CredentialSource>,
            sent.clone() as Arc<dyn Transport>,
        )
        .with_machine_id(Some(HERE.into()))
        .with_scope_reader(crate::consent_test_support::live_reader(cedar()))
        .with_persons_computers(Arc::new(writing::OnCards(Arc::clone(&runtime.fleet_guard))))
        .with_consent_cards(Arc::new(ConsentCards::new(desk.clone()).with_fleet_labels(
            |_| BTreeMap::from([(CEDAR.to_owned(), "Cedar".to_owned())]),
        )));
    }

    fn restart(self) -> (Self, FleetStep) {
        let Self {
            rig:
                SharingRig {
                    state,
                    approvals,
                    database,
                },
            desk,
            sent,
        } = self;
        drop(state);
        let mut state = module_on(&database);
        let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
        Self::connect_desk(runtime, &desk, &sent);
        let opening = step(
            &state,
            FleetCall::Opened {
                machine_id: Some(HERE),
            },
        )
        .unwrap()
        .unwrap();
        let rig = SharingRig {
            state,
            approvals,
            database,
        };
        (Self { rig, desk, sent }, opening)
    }

    pub(super) fn new(label: &str) -> Self {
        let rig = Self::switched_off(label);
        rig.rig.state.runtime.fleet_guard.writes.turn_on();
        rig
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(&*self.rig.database)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn count(&self, what: &str) -> i64 {
        rusqlite::Connection::open(&*self.rig.database)
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {what}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// One call of Cedar, held for its card.
    pub(super) fn call(&self, tool: &str, args: Value) -> Result<DispatchOutcome, Denial> {
        let request = AuthorizationRequest::new("reserved:basal", CONNECTION, tool, args)
            .with_scope(cedar())
            .with_attributed_agent(CEDAR);
        // The engine waits for an answer until only the time to take the card back is left. A
        // card that nobody answers uses up the whole wait, so its call gets a short one.
        let wait = if self.desk.attended.load(Ordering::Relaxed) {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(250)
        };
        let deadline = Instant::now() + CONTROL_RPC_TIMEOUT + wait;
        let engine = &self.rig.state.runtime.engine;
        engine.invoke_held(request, deadline)
    }

    pub(super) fn save(&self, note: &str) -> Result<DispatchOutcome, Denial> {
        self.call("save_note", json!({"note": note}))
    }

    pub(super) fn mail(&self, to: &str, subject: &str) -> Result<DispatchOutcome, Denial> {
        let mail = json!({"to": [to], "subject": subject, "body": "Hello."});
        self.call("send_message", mail)
    }

    fn sent(&self) -> usize {
        self.sent.requests().len()
    }

    /// The card of a call that nobody has answered yet.
    fn card_of(&self, call: Result<DispatchOutcome, Denial>) -> Value {
        assert!(
            matches!(call, Err(Denial::AccessPending { .. })),
            "{call:?}"
        );
        self.desk.card()
    }

    /// Whether the call runs without another card.
    fn runs(&self, call: impl FnOnce() -> Result<DispatchOutcome, Denial>) -> bool {
        let (cards, sent) = (self.desk.filed.lock().unwrap().len(), self.sent());
        self.desk.nobody_answers();
        let done = call().is_ok();
        assert_eq!(self.sent() - sent, usize::from(done));
        assert_eq!(
            self.desk.filed.lock().unwrap().len() - cards,
            usize::from(!done)
        );
        done
    }

    /// Everything that would let a later call run.
    fn allows(&self) -> (i64, i64, i64) {
        (
            self.count("fleet_allows"),
            self.count("target_rules WHERE effect='allow' AND revoked_at_ms IS NULL"),
            self.count("email_rules WHERE effect='allow' AND revoked_at_ms IS NULL"),
        )
    }
}

fn now() -> u64 {
    now_ms() as u64
}

fn shared_save(rig: &CardRig, number: u64) {
    let rule = always_tool(CEDAR, MAIL, "save_note", &tool_digest("save_note"));
    rig.rig
        .deliver(&GrantSpec::new(number, vec![rule], now() - 3_000).sign());
}

fn give_access_here(rig: &CardRig) {
    let store = rig.rig.state.store();
    let install = store.catalog_plugin_installs().unwrap().remove(0);
    store
        .revoke_catalog_plugin_access(CEDAR, MAIL, "person")
        .unwrap();
    store
        .grant_catalog_plugin_access(CEDAR, MAIL, &install.manifest_sha256, "person")
        .unwrap();
    assert!(rig.rig.may_use(CEDAR, MAIL));
}

fn wait_and_save(state: &ModuleState, note: &str) -> Result<DispatchOutcome, Denial> {
    let budget =
        crate::request_execution::RequestBudget::until(Instant::now() + Duration::from_secs(8));
    assert!(first_book::call(
        state,
        Some(CEDAR),
        CONNECTION,
        &budget,
        budget.deadline
    ));
    state.runtime.engine.invoke_held(
        AuthorizationRequest::new(
            "reserved:basal",
            CONNECTION,
            "save_note",
            json!({"note": note}),
        )
        .with_scope(cedar())
        .with_attributed_agent(CEDAR),
        Instant::now() + CONTROL_RPC_TIMEOUT + Duration::from_millis(250),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_keeps_grant_and_open_card_and_wakes_the_waiting_call() {
    let rig = CardRig::switched_off("fleet-start-keeps-card");
    rig.card_of(rig.mail(ANNA, "keep this card"));
    shared_save(&rig, 11);
    let instance = || {
        rig.rig
            .state
            .store()
            .catalog_plugin_grant_instance(CEDAR, MAIL)
            .unwrap()
    };
    let before = instance().unwrap();
    assert_eq!(rig.count("action_requests WHERE status='pending'"), 1);
    let (rig, step) = rig.restart();
    assert!(step.awaits_book && step.pair_changes.is_empty());
    assert_eq!(
        rig.rig
            .state
            .store()
            .catalog_plugin_grant_instance(CEDAR, MAIL)
            .unwrap(),
        Some(before.clone())
    );
    assert_eq!(rig.allows(), (1, 0, 0));
    assert_eq!(rig.count("action_requests WHERE status='pending'"), 1);

    let state = Arc::clone(&rig.rig.state);
    let (started, waiting) = tokio::sync::oneshot::channel();
    let mut call = tokio::task::spawn_blocking(move || {
        started.send(()).unwrap();
        wait_and_save(&state, "after the book")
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
    assert_eq!(rig.sent(), 0);
    follow(&rig.rig.state, &key_book());
    assert!(recv_within(
        async { call.await.ok() },
        crate::bounded::HANG_GUARD,
        "call wakes"
    )
    .await
    .is_ok());
    assert_eq!(rig.sent(), 1);
    assert_eq!(rig.desk.filed.lock().unwrap().len(), 1);
    assert_eq!(rig.count("action_requests WHERE status='pending'"), 1);
    assert_eq!(
        rig.rig
            .state
            .store()
            .catalog_plugin_grant_instance(CEDAR, MAIL)
            .unwrap(),
        Some(before)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_first_book_means_retry_access_but_ask_for_a_shared_always_allow() {
    let rig = CardRig::switched_off("fleet-start-no-book");
    shared_save(&rig, 11);
    let (rig, _) = rig.restart();
    let state = Arc::clone(&rig.rig.state);
    let call = tokio::task::spawn_blocking(move || wait_and_save(&state, "can't check access"));
    let denied = recv_within(
        async { call.await.ok() },
        crate::bounded::HANG_GUARD,
        "first-book grace expires",
    )
    .await;
    let reply = crate::facade::plugin_call_reply(&rig.rig.state, None, Some(CEDAR), denied);
    assert_eq!(reply["error"]["code"], "access_not_checked_yet");
    assert_eq!(reply["error"]["retryable"], true);
    assert_eq!(reply["error"]["transmission"], "not_sent");
    assert!(rig.desk.filed.lock().unwrap().is_empty());
    assert_eq!(rig.sent(), 0);

    // Replace just the access with a local permission. The saved "Always allow"
    // remains visible but cannot satisfy this call, so it gets the ordinary card.
    give_access_here(&rig);
    assert_eq!(rig.allows(), (1, 0, 0));
    rig.card_of(rig.save("ordinary card"));
    assert_eq!(rig.sent(), 0);
}

#[test]
fn local_access_and_dont_allow_count_before_the_first_fleet_answer() {
    let rig = CardRig::switched_off("fleet-start-deny-local");
    give_access_here(&rig);
    let forbidden = may_not(Some(CEDAR), MAIL, ("tool:save_note", "Use save_note"), None);
    rig.rig.deliver(&deny(12, vec![forbidden], now() - 1_000));
    let (rig, _) = rig.restart();
    let mut partial = key_book();
    partial.as_object_mut().unwrap().remove("fleet_id");
    follow(&rig.rig.state, &partial);
    assert_eq!(
        rig.save("still denied").unwrap_err().reason_code(),
        "target_denied"
    );
    rig.desk.answers(|_| Answer::Choice("approve"));
    assert!(rig.mail(ANNA, "local access").is_ok());
    assert_eq!(rig.sent(), 1);
}

#[test]
fn a_changed_first_membership_removes_access_before_any_call_can_use_it() {
    let rig = CardRig::switched_off("fleet-start-changed-membership");
    shared_save(&rig, 11);
    let mut book = key_book();
    book["membership"] = json!("before-removal");
    follow(&rig.rig.state, &book);
    assert!(rig.rig.may_use(CEDAR, MAIL));
    let (rig, _) = rig.restart();
    assert!(matches!(
        rig.save("before the book"),
        Err(Denial::PluginAccessNotCheckedYet { .. })
    ));
    book["membership"] = json!("after-removal");
    follow(&rig.rig.state, &book);
    assert!(!rig.rig.may_use(CEDAR, MAIL));
    assert!(matches!(
        rig.save("after the book"),
        Err(Denial::PluginAgentGrantAbsent(_))
    ));
    assert_eq!(rig.sent(), 0);
}

pub(super) fn option<'a>(card: &'a Value, id: &str) -> &'a Value {
    let options = card["options"].as_array().unwrap();
    options.iter().find(|option| option["id"] == id).unwrap()
}

/// Sign the record behind this option, as the person's device does.
pub(super) fn sign_option(card: &Value, id: &str) -> Vec<u8> {
    sign_option_with(card, id, &phone())
}

fn sign_option_with(card: &Value, id: &str, key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let part = |name: &str| {
        let text = option(card, id)["grant"][name].as_str().unwrap();
        URL_SAFE_NO_PAD.decode(text).unwrap()
    };
    sign_drawn(&part("record_b64url"), &part("payload_b64url"), key)
}

/// What the app shows and the device signs.
fn payload(card: &Value, id: &str) -> Value {
    let text = option(card, id)["grant"]["payload_b64url"]
        .as_str()
        .unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(text).unwrap()).unwrap()
}

/// A permission names its computers. One for this computer alone would give nothing that a
/// permission stored here doesn't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_with_one_computer_signs_nothing() {
    let rig = SharingRig::writing("alone", json!({"agents": []}));
    let place = writing::place(&rig.state).unwrap();
    assert_eq!(place.computers.len(), 2);
    rig.key_book(|book| book["computers"].as_array_mut().unwrap().clear());
    assert!(writing::place(&rig.state).is_none());
}

/// The cards and an answer for the samples of `always.rs`.
pub(super) async fn samples() -> Vec<(&'static str, Value)> {
    let rig = CardRig::new("card-samples");
    set_time(&rig.rig.state, NOW);
    let filed = |mut card: Value| {
        // These three differ each time.
        for (member, fixed) in [
            ("requester_ref", json!("req_fixture")),
            ("dedup_key", json!("req_fixture")),
            ("expires_in_ms", json!(300_000)),
        ] {
            card[member] = fixed;
        }
        json!({"request": {"method": "consent.request", "params": card}})
    };
    let mut samples = vec![
        ("card-tool.json", filed(rig.card_of(rig.save("Milk")))),
        (
            "card-email.json",
            filed(rig.card_of(rig.mail(ANNA, "Hello"))),
        ),
    ];
    rig.desk.takes_grants.store(false, Ordering::Relaxed);
    let card = filed(rig.card_of(rig.save("Bread")));
    samples.push(("card-tool-this-computer.json", card));
    let card = filed(rig.card_of(rig.mail(ANNA, "Again")));
    samples.push(("card-email-this-computer.json", card));

    rig.desk.takes_grants.store(true, Ordering::Relaxed);
    rig.desk
        .answers(|card| Answer::Signed(ALWAYS_ACTION, vec![sign_option(card, ALWAYS_ACTION)]));
    rig.save("Butter").unwrap();
    let mut answer = rig.desk.replied.lock().unwrap().clone();
    answer["requester_ref"] = json!("req_fixture");
    assert!(rig.runs(|| rig.save("Eggs")));
    let mut rows = shared_rows(&listed(&rig.rig, None).await);
    rows.retain(|row| row["scope"] == "action_rule");
    let follows = json!({"sent": true, "next_call_without_a_card": true, "permissions_list": rows});
    samples.push((
        "answer-signed.json",
        json!({"answer": answer, "follows": follows}),
    ));
    samples
}

/// Catches a card that changes for people before anything can read what it offers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_stays_the_same_byte_for_byte_while_the_switch_is_off() {
    let cards = |rig: &CardRig| {
        let calls = [rig.save("Milk"), rig.mail(ANNA, "Hello")];
        assert!(calls.iter().all(Result::is_err));
        assert_eq!(
            rig.count("action_requests WHERE offered_rules_json LIKE '%reach%'"),
            0
        );
        let mut filed = rig.desk.filed.lock().unwrap().clone();
        for card in &mut filed {
            for random in ["requester_ref", "dedup_key", "expires_in_ms"] {
                assert!(!card[random].is_null());
                card[random] = json!(null);
            }
        }
        json!(filed).to_string()
    };
    let off = CardRig::switched_off("card-off");
    let mut without = CardRig::switched_off("card-off-without");
    let runtime = &mut Arc::get_mut(&mut without.rig.state).unwrap().runtime;
    struct Nobody;
    impl PersonsComputers for Nobody {
        fn others(&self, _: &PlexusStore) -> Option<OtherComputers> {
            None
        }
        fn key_book(&self) -> Option<Arc<CarrierBook>> {
            panic!("no card was answered")
        }
        fn new_record_id(&self) -> String {
            panic!("nothing is drawn up")
        }
        fn now_ms(&self) -> i64 {
            panic!("nothing is dated")
        }
    }
    runtime.engine = runtime
        .engine
        .clone()
        .with_persons_computers(Arc::new(Nobody));
    assert_eq!(cards(&off), cards(&without));
    let card = off.desk.card();
    assert_eq!(
        option(&card, ALWAYS_EXACT),
        &json!({"id": "always_exact", "label": "Always allow Cedar to email anna@example.com",
                "effect": "grant", "require_presence": true})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_offers_exactly_this_permission_for_all_computers() {
    let rig = CardRig::new("card-offer");
    let card = rig.card_of(rig.save("Milk"));
    let always = option(&card, ALWAYS_ACTION);
    assert_eq!(always["label"], "Always allow Cedar to use this tool");
    assert_eq!(
        always["local_label"],
        "Always allow Cedar to use this tool on this computer"
    );
    assert_eq!(always["grant"]["subject_names"], json!({MAIL: "Mail"}));
    let signed = payload(&card, ALWAYS_ACTION);
    assert_eq!(signed["decision"], "use");
    assert_eq!(signed["computers"], json!([HERE, ELSEWHERE]));
    assert_eq!(signed["expires_at_ms"], json!(null));
    assert_eq!(
        signed["rows"],
        json!([always_tool(
            CEDAR,
            MAIL,
            "save_note",
            &tool_digest("save_note")
        )])
    );
    for once in ["approve", "deny"] {
        assert!(option(&card, once).get("grant").is_none());
    }

    let card = rig.card_of(rig.mail("Anna@Example.com", "Hello"));
    let always = option(&card, ALWAYS_EXACT);
    assert_eq!(
        always["label"],
        "Always allow Cedar to email anna@example.com"
    );
    assert_eq!(
        always["local_label"],
        "Always allow Cedar to email anna@example.com on this computer"
    );
    assert_eq!(always["require_presence"], true);
    let account = format!("{MAIL}:{ME}");
    assert_eq!(
        always["grant"]["subject_names"],
        json!({&account: "Mail (me@example.com)"})
    );
    assert_eq!(
        payload(&card, ALWAYS_EXACT)["rows"],
        json!([always_email(
            CEDAR,
            MAIL,
            ME,
            "exact:anna@example.com",
            &email_digest()
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removals_dated_ahead_keep_lasting_card_choices_here_until_their_time() {
    let rig = CardRig::new("card-removals-ahead");
    let now = now();
    let from = now + 60_001;
    set_time(&rig.rig.state, now);
    let mail = format!("connection:{MAIL}:{ME}");
    let tool = cancel_row(
        &format!("package:{MAIL}"),
        row_key(CEDAR, MAIL),
        Some("tool.unasked:save_note"),
    );
    let email = cancel_row(
        &mail,
        format!("agent:{CEDAR}|{mail}|email:exact:{ANNA}"),
        Some("email.send_unasked"),
    );
    rig.rig.deliver(&removal_with(90, vec![tool, email], from));
    for (card, id, label) in [
        (
            rig.card_of(rig.save("Milk")),
            ALWAYS_ACTION,
            "Always allow Cedar to use this tool",
        ),
        (
            rig.card_of(rig.mail(ANNA, "Hello")),
            ALWAYS_EXACT,
            "Always allow Cedar to email anna@example.com",
        ),
    ] {
        let always = option(&card, id);
        assert_eq!(always["label"], format!("{label} on this computer"));
        assert!(always.get("grant").is_none());
        assert!(always.get("local_label").is_none());
    }
    set_time(&rig.rig.state, from);
    let tool = rig.card_of(rig.save("Apples"));
    let email = rig.card_of(rig.mail(ANNA, "Hello again"));
    assert!(option(&tool, ALWAYS_ACTION)["grant"].is_object());
    assert!(option(&email, ALWAYS_EXACT)["grant"].is_object());
}

/// The removal of Cedar's "Always allow" for one tool, as another computer sends it.
fn removal_for_the_tool(number: u64, at: u64) -> Vec<u8> {
    let tool = cancel_row(
        &format!("package:{MAIL}"),
        row_key(CEDAR, MAIL),
        Some("tool.unasked:save_note"),
    );
    removal_with(number, vec![tool], at)
}

/// Catches an "Always allow" that the person signs on an open card and that is removed already,
/// because somebody removed the older one after the card was filed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_closes_an_open_card_only_when_it_is_later_than_its_offer() {
    let rig = CardRig::new("card-removed-meanwhile");
    let now = now();
    set_time(&rig.rig.state, now);
    let card = rig.card_of(rig.save("Milk"));
    assert!(option(&card, ALWAYS_ACTION)["grant"].is_object());
    let outdated = || rig.count("action_requests WHERE scope_outcome='not_run:offer_outdated'");
    let pending = || rig.count("action_requests WHERE status='pending'");

    rig.rig.deliver(&removal_for_the_tool(90, now - 1_000));
    assert_eq!((pending(), outdated()), (1, 0));
    rig.rig.deliver(&removal_for_the_tool(91, now + 1));
    assert_eq!((pending(), outdated()), (0, 1));
    assert_eq!(rig.count("cards_to_close WHERE elicitation_id='card-1'"), 1);

    // The same call in the same chat asks with a permission that counts.
    set_time(&rig.rig.state, now + 2);
    let again = rig.card_of(rig.save("Milk"));
    assert_eq!(rig.desk.filed.lock().unwrap().len(), 2);
    assert!(option(&again, ALWAYS_ACTION)["grant"].is_object());
    assert_eq!((pending(), outdated()), (1, 1));
}

/// Catches a call that takes the closed card for a "no" of the person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_waits_on_a_card_that_is_out_of_date_hears_to_ask_again() {
    let rig = CardRig::new("card-removed-while-waiting");
    let now = now();
    set_time(&rig.rig.state, now);
    let state = Arc::clone(&rig.rig.state);
    let mut removal = Some(removal_for_the_tool(90, now + 1));
    rig.desk.answers(move |_| {
        if let Some(removal) = removal.take() {
            let delivered = call(&state, RECORD_DELIVER, container(&removal));
            assert_eq!(delivered, done());
        }
        Answer::Nothing
    });
    let denial = rig.save("Milk").unwrap_err();
    assert_eq!(denial.reason_code(), "consent_outdated");
    let reply = crate::denial_response(&denial);
    let text = reply["error"]["message"].as_str().unwrap();
    assert!(
        text.ends_with("Make the same call again to ask with a new card."),
        "{text}"
    );
    assert_eq!(rig.sent(), 0);
}

/// Catches an offer that a person signs and that then counts nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_choice_that_stays_on_this_computer_says_so() {
    type Change = fn(&CardRig);
    let here = "Always allow Cedar to use this tool on this computer";
    let mail_here = "Always allow Cedar to email anna@example.com on this computer";
    let cases: [(&str, Change, bool, bool); 6] = [
        ("everything", |_| {}, true, true),
        (
            "an older Approvals",
            |rig| rig.desk.takes_grants.store(false, Ordering::Relaxed),
            false,
            false,
        ),
        // It makes a difference only for how the person signs.
        (
            "a tap is enough",
            |rig| rig.desk.checks_all.store(false, Ordering::Relaxed),
            true,
            true,
        ),
        (
            "the person calls the tools destructive",
            |rig| {
                rig.sql(
                    "UPDATE catalog_actions SET tool_label='destructive', tool_label_source='you'",
                )
            },
            false,
            false,
        ),
        (
            "catching up",
            |rig| {
                rig.sql("UPDATE fleet_guard SET state_json=json_remove(state_json,'$.caught_up')")
            },
            false,
            false,
        ),
        (
            "a server that the person added",
            |rig| {
                rig.sql(
                    "UPDATE catalog_plugin_installs SET package='@local/plugin-mail';
                     UPDATE app_manifests SET plugin_package='@local/plugin-mail'
                         WHERE plugin_package IS NOT NULL",
                )
            },
            false,
            false,
        ),
    ];
    for (case, change, tool_is_signed, mail_is_signed) in cases {
        let rig = CardRig::new("card-local");
        change(&rig);
        let card = rig.card_of(rig.save("Milk"));
        let offered = card["options"]
            .as_array()
            .unwrap()
            .iter()
            .find(|option| option["id"] == ALWAYS_ACTION);
        match offered {
            Some(always) if tool_is_signed => assert!(always.get("grant").is_some(), "{case}"),
            Some(always) => {
                assert_eq!(always["label"], here, "{case}");
                assert!(always.get("grant").is_none(), "{case}");
                assert!(always.get("local_label").is_none(), "{case}");
            }
            // Such a tool never gets a lasting choice.
            None => assert_eq!(case, "the person calls the tools destructive"),
        }
        let card = rig.card_of(rig.mail(ANNA, "Hello"));
        let always = option(&card, ALWAYS_EXACT);
        assert_eq!(always.get("grant").is_some(), mail_is_signed, "{case}");
        if !mail_is_signed {
            assert_eq!(always["label"], mail_here, "{case}");
        }
    }

    // A person with this computer alone sees the card as it always was.
    let rig = CardRig::new("card-alone");
    rig.rig
        .key_book(|book| book["computers"].as_array_mut().unwrap().clear());
    let card = rig.card_of(rig.save("Milk"));
    assert_eq!(
        option(&card, ALWAYS_ACTION),
        &json!({"id": ALWAYS_ACTION, "label": "Always allow Cedar to use this tool",
                "effect": "grant"})
    );
    // An address is never cut, and neither are the words that say where the choice counts.
    let long = format!("{}@{}.example.com", "a".repeat(64), "b".repeat(60));
    let longer = format!(
        "{}@{}.{}.example.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(24)
    );
    let rig = CardRig::new("card-long");
    for (to, fits) in [(long, true), (longer, false)] {
        let card = rig.card_of(rig.mail(&to, "Hello"));
        let options = card["options"].as_array().unwrap();
        assert_eq!(options.len() == 3, fits, "{to}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_answer_counts_at_once_and_on_the_other_computers() {
    let rig = CardRig::new("card-signed");
    rig.desk
        .answers(|card| Answer::Signed(ALWAYS_ACTION, vec![sign_option(card, ALWAYS_ACTION)]));
    rig.save("Milk").unwrap();
    assert_eq!(
        rig.allows(),
        (1, 0, 0),
        "no rule of this computer beside it"
    );
    rig.desk
        .answers(|card| Answer::Signed(ALWAYS_EXACT, vec![sign_option(card, ALWAYS_EXACT)]));
    rig.mail(ANNA, "Hello").unwrap();
    assert_eq!(rig.allows(), (2, 0, 0));
    assert_eq!(rig.sent(), 2);

    assert!(rig.runs(|| rig.save("Bread")));
    assert!(rig.runs(|| rig.mail(ANNA, "Again")));
    assert!(!rig.runs(|| rig.mail("ben@example.com", "Hello")));
    let page = shared_rows(&listed(&rig.rig, None).await);
    let kinds: Vec<_> = page.iter().map(|row| row["scope"].clone()).collect();
    assert_eq!(kinds, ["plugin_access", "action_rule", "email_send"]);
    // While this computer catches up, a removal can be missing.
    super::always::restore(&rig.rig);
    let sent = rig.sent();
    assert!(
        rig.save("Jam").is_err(),
        "the plugin itself was signed, too"
    );
    assert_eq!(rig.sent(), sent);
    let store = rig.rig.state.store();
    let installs = store.catalog_plugin_installs().unwrap();
    let mail = installs.iter().find(|row| row.package == MAIL).unwrap();
    store
        .grant_catalog_plugin_access(CEDAR, MAIL, &mail.manifest_sha256, "request")
        .unwrap();
    assert!(!rig.runs(|| rig.save("Jam")));
    assert!(!rig.runs(|| rig.mail(ANNA, "Meanwhile")));
    super::always::catch_up(&rig.rig);
    assert!(rig.runs(|| rig.save("Honey")));
    // The same record that comes from Connected Devices later changes nothing.
    let card = rig.desk.filed.lock().unwrap()[0].clone();
    rig.rig.deliver(&sign_option(&card, ALWAYS_ACTION));
    assert_eq!(rig.allows(), (2, 0, 0));
}

/// Without a signature the choice is for this computer, as the app then says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_without_a_record_leaves_a_rule_of_this_computer() {
    let rig = CardRig::new("card-unsigned");
    rig.desk.answers(|_| Answer::Choice(ALWAYS_ACTION));
    rig.save("Milk").unwrap();
    assert_eq!(rig.allows(), (0, 1, 0));
    rig.desk.answers(|_| Answer::Choice(ALWAYS_EXACT));
    rig.mail(ANNA, "Hello").unwrap();
    assert_eq!(rig.allows(), (0, 1, 1));
    assert!(rig.runs(|| rig.save("Bread")));
    assert_eq!(rig.rig.records_held(), 1, "only the access to the plugin");
}

/// Catches trust in the answer's id or in the choice alone: only what was signed says what the
/// person allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_about_something_else_allows_the_one_call_and_nothing_more() {
    let signed = |row: RowInput| GrantSpec::new(50, vec![row], now() - 1_000).sign();
    let save = |agent, tool: &str| always_tool(agent, MAIL, tool, &tool_digest(tool));
    let of_card = |card: &Value| sign_option(card, ALWAYS_ACTION);
    type Containers = Box<dyn Fn(&Value) -> Vec<Vec<u8>> + Send>;
    let cases: Vec<(&str, &'static str, Containers)> = vec![
        (
            "another tool",
            ALWAYS_ACTION,
            Box::new(move |_| vec![signed(save(CEDAR, "send_message"))]),
        ),
        (
            "another Fonso",
            ALWAYS_ACTION,
            Box::new(move |_| vec![signed(save(BIRCH, "save_note"))]),
        ),
        (
            "more than one",
            ALWAYS_ACTION,
            Box::new(move |card| vec![of_card(card), of_card(card)]),
        ),
        (
            "no record at all",
            ALWAYS_ACTION,
            Box::new(|_| vec![b"{}".to_vec()]),
        ),
        // The person took the choice for one call, whatever else the reply holds.
        (
            "beside \"Allow once\"",
            "approve",
            Box::new(move |card| vec![of_card(card)]),
        ),
    ];
    for (case, choice, containers) in cases {
        let rig = CardRig::new("card-other");
        rig.desk
            .answers(move |card| Answer::Signed(choice, containers(card)));
        rig.save("Milk").unwrap();
        assert_eq!(rig.sent(), 1, "{case}");
        assert_eq!(rig.allows(), (0, 0, 0), "{case}");
        assert_eq!(rig.rig.records_held(), 1, "{case}");
        assert!(!rig.runs(|| rig.save("Bread")), "{case}");
    }

    // Another id under the same content is another filing of the same card.
    let rig = CardRig::new("card-other-id");
    rig.desk
        .answers(move |_| Answer::Signed(ALWAYS_ACTION, vec![signed(save(CEDAR, "save_note"))]));
    rig.save("Milk").unwrap();
    assert_eq!(rig.allows(), (1, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_cant_be_checked_yet_waits_and_the_call_runs() {
    let rig = CardRig::new("card-waiting");
    let by_stranger = |card: &Value| {
        let part = |name: &str| {
            let text = option(card, ALWAYS_EXACT)["grant"][name].as_str().unwrap();
            URL_SAFE_NO_PAD.decode(text).unwrap()
        };
        sign_drawn(&part("record_b64url"), &part("payload_b64url"), &stranger())
    };
    rig.desk
        .answers(move |card| Answer::Signed(ALWAYS_EXACT, vec![by_stranger(card)]));
    // The Fonso hears of a saved rule only when the email itself didn't go out.
    rig.sent
        .set_response(plexus_core::MockResponse::VendorError {
            code: "example".into(),
            message: "example".into(),
        });
    let outcome = rig.mail(ANNA, "Hello").unwrap();
    assert_eq!(outcome.saved_email_rule_note(), None);
    assert_eq!(rig.sent(), 1);
    assert_eq!(rig.allows(), (0, 0, 0));
    rig.rig.meet_the_stranger();
    assert_eq!(rig.allows(), (1, 0, 0));
    rig.desk
        .answers(|card| Answer::Signed(ALWAYS_EXACT, vec![sign_option(card, ALWAYS_EXACT)]));
    let outcome = rig.mail("ben@example.com", "Hello").unwrap();
    assert!(outcome
        .saved_email_rule_note()
        .is_some_and(|note| note.contains("ben@example.com")));
}

/// Catches a call that is refused because the setting became stricter while its card was open, and
/// a permission that counts all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_on_a_card_counts_by_the_setting_of_that_moment() {
    for stricter in [false, true] {
        let rig = CardRig::new("card-tapped");
        rig.rig.know_second_key();
        rig.desk.checks_all.store(false, Ordering::Relaxed);
        let desk = Arc::clone(&rig.desk);
        rig.desk.answers(move |card| {
            desk.checks_all.store(stricter, Ordering::Relaxed);
            let signed = sign_option_with(card, ALWAYS_ACTION, &phone_after_a_tap());
            Answer::Signed(ALWAYS_ACTION, vec![signed])
        });
        rig.save("Milk").unwrap();
        assert_eq!(rig.sent(), 1);
        assert_eq!(rig.runs(|| rig.save("Bread")), !stricter);
        call_step(&rig.rig.state);
        let rows = shared_rows(&listed(&rig.rig, None).await);
        let row = rows.iter().find(|row| row["scope"] == "action_rule");
        assert_eq!(row.unwrap().get("waiting").is_some(), stricter);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_address_without_the_persons_check_is_refused_as_before() {
    let rig = CardRig::new("card-unverified");
    rig.desk.verifies.store(false, Ordering::Relaxed);
    rig.desk
        .answers(|card| Answer::Signed(ALWAYS_EXACT, vec![sign_option(card, ALWAYS_EXACT)]));
    let refused = rig.mail(ANNA, "Hello").unwrap_err();
    assert_eq!(refused.reason_code(), "consent_unavailable");
    assert_eq!((rig.sent(), rig.allows()), (0, (0, 0, 0)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dont_allow_that_arrives_while_the_card_is_open_wins() {
    for signed in [true, false] {
        let rig = CardRig::new("card-denied");
        let state = Arc::clone(&rig.rig.state);
        rig.desk.answers(move |card| {
            let place = Some((ResourceKind::Email, "domain:example.com"));
            let no = may_not(None, MAIL, ("email.send", "Send email"), place);
            let no = deny(60, vec![no], now() - 1_000);
            assert_eq!(call(&state, RECORD_DELIVER, container(&no)), done());
            if signed {
                Answer::Signed(ALWAYS_EXACT, vec![sign_option(card, ALWAYS_EXACT)])
            } else {
                Answer::Choice(ALWAYS_EXACT)
            }
        });
        let refused = rig.mail(ANNA, "Hello").unwrap_err();
        assert_eq!(refused.reason_code(), "target_denied");
        assert_eq!((rig.sent(), rig.allows()), (0, (0, 0, 0)));
    }
}

/// Catches a second record for the same question. The person may have the first one open on
/// another device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_that_is_filed_again_keeps_its_record_until_approvals_cant_take_it() {
    let rig = CardRig::new("card-again");
    let first = rig.card_of(rig.save("Milk"));
    let grant = |card: &Value| option(card, ALWAYS_ACTION).get("grant").cloned();
    // Asking again for the same call finds the request that is held already.
    let file_again = || {
        let request = AuthorizationRequest::new(
            "reserved:basal",
            CONNECTION,
            "save_note",
            json!({"note": "Milk"}),
        )
        .with_scope(cedar())
        .with_attributed_agent(CEDAR);
        let denial = rig.rig.state.runtime.engine.authorize(request).unwrap_err();
        assert!(matches!(denial, Denial::ActionRequestCreated { .. }));
        rig.desk.card()
    };
    let second = file_again();
    assert_eq!(rig.desk.filed.lock().unwrap().len(), 2);
    assert_eq!(second["requester_ref"], first["requester_ref"]);
    assert!(grant(&first).is_some());
    assert_eq!(grant(&second), grant(&first));

    rig.desk.takes_grants.store(false, Ordering::Relaxed);
    let third = file_again();
    assert_eq!(third["requester_ref"], first["requester_ref"]);
    assert_eq!(grant(&third), None);
    assert_eq!(
        option(&third, ALWAYS_ACTION)["label"],
        "Always allow Cedar to use this tool on this computer"
    );
}
