use super::*;
use crate::consent_card::{
    ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_DETACH, CONSENT_GET,
    CONSENT_REPORT_EXECUTION, CONSENT_REQUEST, CONSENT_WITHDRAW, CONTROL_RPC_TIMEOUT,
    OPTION_APPROVE,
};
use crate::scope::{ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use crate::storage::catalog_plugins::PLUGIN_CARRIER;
use crate::storage::held_calls::LateRow;
use crate::withdraw::{WithdrawAnswer, WithdrawCall};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const OWN_CARDS: &str = "consent-own-cards/v1";
const PLUGIN: &str = "@cortexkit/plugin-mock";
const TAKE_OVER: &str = "consent-take-over/v1";
const CEDAR: &str = "agent-a";
const BIRCH: &str = "agent-b";

#[derive(Clone)]
struct Card {
    scope_ref: String,
    filed: Value,
    state: &'static str,
    choice: Option<&'static str>,
    answered_at: i64,
    detached: bool,
    /// Detached because its session has ended, so that another one can have it.
    left_over: bool,
    execution: Option<String>,
}

/// Approvals with the rules that these tests are about: a card belongs to the session that filed
/// it, and nobody reaches a session that is over.
#[derive(Default)]
struct Desk {
    declares: BTreeSet<&'static str>,
    cards: Mutex<Vec<Card>>,
    over: Mutex<BTreeSet<String>>,
    away: AtomicBool,
}

impl Desk {
    fn answer(&self, id: &str, choice: &'static str) {
        self.with(id, |card| {
            card.state = "answered";
            card.choice = Some(choice);
            card.answered_at = crate::storage::now_ms();
        });
    }

    fn with<R>(&self, id: &str, work: impl FnOnce(&mut Card) -> R) -> R {
        let index = id.strip_prefix("card-").unwrap().parse::<usize>().unwrap();
        work(&mut self.cards.lock().unwrap()[index])
    }

    fn card(&self, id: &str) -> Card {
        self.with(id, |card| card.clone())
    }

    fn count(&self) -> usize {
        self.cards.lock().unwrap().len()
    }

    fn file(&self, scope: &CallScope, filed: Value) -> Value {
        let mut cards = self.cards.lock().unwrap();
        let open = cards.iter().position(|card| {
            card.state == "pending"
                && card.filed["dedup_key"] == filed["dedup_key"]
                && (card.scope_ref == scope.scope_ref
                    || card.left_over && self.declares.contains(TAKE_OVER))
        });
        let card = Card {
            scope_ref: scope.scope_ref.clone(),
            filed,
            state: "pending",
            choice: None,
            answered_at: 0,
            detached: false,
            left_over: false,
            execution: None,
        };
        let index = open.unwrap_or(cards.len());
        if index == cards.len() {
            cards.push(card);
        } else {
            cards[index] = card;
        }
        json!({"elicitation_id": format!("card-{index}")})
    }

    fn serve(&self, operation: &str, params: &Value) -> Value {
        // An older Approvals doesn't know the member.
        assert!(params.get("session_ended").is_none() || self.declares.contains(TAKE_OVER));
        let id = params["elicitation_id"].as_str().unwrap();
        self.with(id, |card| {
            match operation {
                CONSENT_AWAIT | CONSENT_GET => {}
                CONSENT_DETACH if card.state == "pending" => {
                    card.detached = true;
                    card.left_over |= params["session_ended"] == true;
                }
                CONSENT_DETACH => {}
                CONSENT_WITHDRAW if card.state == "pending" => card.state = "withdrawn",
                CONSENT_WITHDRAW => {}
                CONSENT_REPORT_EXECUTION => {
                    card.execution = Some(params["execution"].as_str().unwrap().to_owned());
                }
                other => panic!("unexpected call {other}"),
            }
            let mut record = json!({"elicitation_id": id, "kind": "consent",
                "args_digest": card.filed["args_digest"], "state": card.state});
            if let Some(preview) = card.filed.get("transient_preview") {
                let shown = json!({"label": preview["label"], "text": preview["text"]});
                let bytes = jcs::canonicalize(&shown).unwrap();
                record["preview_digest"] = json!(jcs::sha256_hex(&bytes));
            }
            if let Some(choice) = card.choice {
                record["answered_choice_id"] = json!(choice);
                record["answered_at_ms"] = json!(card.answered_at);
            }
            if let Some(execution) = &card.execution {
                record["execution"] = json!(execution);
            }
            record
        })
    }

    fn reachable(&self) -> Result<(), ElicitationCallError> {
        if self.away.load(Ordering::SeqCst) {
            return Err(ElicitationCallError::NotSent);
        }
        Ok(())
    }
}

fn refused(code: &str) -> ElicitationCallError {
    ElicitationCallError::Refused {
        code: code.into(),
        message: "refused by the test".into(),
    }
}

impl ElicitationRoute for Desk {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn module_provides(&self, _: &str, capability: &str) -> bool {
        self.declares.contains(capability)
    }

    fn call_unscoped(
        &self,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        self.reachable()?;
        assert!(self.declares.contains(OWN_CARDS), "{operation}");
        assert_ne!(operation, CONSENT_REQUEST);
        if self.card(params["elicitation_id"].as_str().unwrap()).state == "forgotten" {
            return Err(refused("elicitation_not_found"));
        }
        Ok(self.serve(operation, &params))
    }

    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        self.reachable()?;
        if self.over.lock().unwrap().contains(&scope.scope_ref) {
            return Err(refused("scope_not_live"));
        }
        if operation == CONSENT_REQUEST {
            return Ok(self.file(scope, params));
        }
        let card = self.card(params["elicitation_id"].as_str().unwrap());
        if card.scope_ref != scope.scope_ref || card.state == "forgotten" {
            return Err(refused("elicitation_not_owner"));
        }
        Ok(self.serve(operation, &params))
    }
}

struct Daemon(Arc<Desk>);

impl ScopeReader for Daemon {
    fn describe(&self, _: &str, scope_ref: &str) -> Result<ScopeDescription, ScopeReadError> {
        let is_over = self.0.over.lock().unwrap().contains(scope_ref);
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: if is_over {
                ScopeStatus::Ended
            } else {
                ScopeStatus::Live
            },
            owner_synced: true,
            owner_configured: true,
            live: (!is_over).then(|| session(scope_ref)),
        })
    }

    fn describe_plugin_run(
        &self,
        owner: &str,
        scope_ref: &str,
    ) -> Result<(ScopeDescription, Option<String>), ScopeReadError> {
        let scope = self.describe(owner, scope_ref)?;
        Ok((scope, Some(format!("run-of-{scope_ref}"))))
    }
}

/// A session of Cedar: a chat, or a program when its name says so.
fn session(scope_ref: &str) -> CallScope {
    let is_program = scope_ref.starts_with("program");
    CallScope {
        scope_ref: scope_ref.into(),
        kind: Some(if is_program { "ephemeral" } else { "head" }.into()),
        ..agent_scope(CEDAR, !is_program)
    }
}

struct Rig {
    engine: Engine,
    desk: Arc<Desk>,
}

fn rig(declares: &[&'static str]) -> Rig {
    let desk = Arc::new(Desk {
        declares: declares.iter().copied().collect(),
        ..Default::default()
    });
    let engine = fixture(false, "ask_first")
        .with_scope_reader(Arc::new(Daemon(desk.clone())))
        .with_consent_cards(Arc::new(ConsentCards::new(desk.clone())));
    // A program only calls plugins, so the connection is one that both Fonsos may use.
    let grants = [
        ("plugin", PLUGIN_CARRIER, None),
        ("cedar", "direct", Some(CEDAR)),
        ("cedars-plugin", PLUGIN_CARRIER, Some(CEDAR)),
        ("birch", "direct", Some(BIRCH)),
        ("birchs-plugin", PLUGIN_CARRIER, Some(BIRCH)),
    ];
    for (grant_id, grantee, _) in grants {
        engine
            .store()
            .insert_grant(&GrantInput {
                grant_id: grant_id.into(),
                principal: "direct".into(),
                connection_id: "connection".into(),
                grantee_principal: grantee.into(),
                risk_ceiling: "write".into(),
                action_selectors: vec!["write_item".into()],
                authority_kind: AUTHORITY_INVOKE.into(),
                expires_at: None,
            })
            .unwrap();
    }
    engine.store().sql_for_test(|conn| {
        for (grant_id, _, agent) in grants {
            conn.execute(
                "UPDATE grants SET agent_id=?1 WHERE grant_id=?2",
                (agent, grant_id),
            )?;
        }
        conn.execute(
            "UPDATE app_manifests SET plugin_package=?1 WHERE key='mock'",
            [PLUGIN],
        )?;
        conn.execute(
            "INSERT INTO catalog_plugin_installs (package,version,manifest_sha256,archive_sha256,
                key,connection_id,generation_id) VALUES (?1,'1','m','a','mock','connection','g')",
            [PLUGIN],
        )
    });
    Rig { engine, desk }
}

fn soon() -> Instant {
    // Without time to wait at Approvals, a call leaves its question at once.
    Instant::now() + CONTROL_RPC_TIMEOUT
}

impl Rig {
    /// A program's call, whose carrier reads late results.
    fn program(&self, name: &str, key: &str, what: &str) -> Result<DispatchOutcome, Denial> {
        let request = call(&[what])
            .with_plugin_run_scope(session(name), format!("run-of-{name}"))
            .with_call_key(key)
            .held_for_program("mail_write");
        self.engine.invoke_held(request, soon())
    }

    fn chat(&self, name: &str, what: &str) -> Result<DispatchOutcome, Denial> {
        let request = call(&[what]).with_scope(session(name));
        self.engine.invoke_held(request, soon())
    }

    /// Look at every open question once, as the module's task does.
    fn look(&self) -> Vec<SettledCall> {
        let open = self.engine.store().open_questions().unwrap();
        open.iter()
            .flat_map(|question| self.engine.follow_question(question))
            .collect()
    }

    fn sent(&self) -> usize {
        self.engine.transport().requests().len()
    }

    fn rows(&self) -> Vec<ActionRequestRecord> {
        self.engine.store().list_action_requests("direct").unwrap()
    }

    fn late(&self) -> Vec<LateRow> {
        let page = self.engine.store().late_results("direct", 0, 100, 1 << 20);
        page.unwrap().rows
    }

    fn withdraw(&self, name: &str, key: &str) -> WithdrawAnswer {
        self.engine
            .withdraw_call(&WithdrawCall {
                caller: "direct",
                call_key: key,
                carrier: None,
                scope: Some(&session(name)),
                person_stopped: false,
            })
            .unwrap()
    }

    fn close_cards(&self) {
        self.engine.close_cards_of_ended_requests(&|| false);
    }
}

/// The card that a call waits for.
fn pending(result: Result<DispatchOutcome, Denial>) -> String {
    match result {
        Err(Denial::AccessPending { elicitation_id, .. }) => elicitation_id,
        other => panic!("the call doesn't wait: {other:?}"),
    }
}

fn was_sent(result: &Result<DispatchOutcome, Denial>) -> bool {
    matches!(result, Ok(outcome) if outcome.transmission == TransmissionState::Sent)
}

fn reason(result: &Result<DispatchOutcome, Denial>) -> &str {
    result.as_ref().unwrap_err().reason_code()
}

fn later(rig: &Rig, sql: &str) {
    rig.engine
        .store()
        .sql_for_test(|conn| conn.execute_batch(sql));
}

#[test]
fn a_kept_call_is_sent_once_with_the_yes() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    let filed = rig.desk.card(&card).filed;
    assert!((86_300_000..=86_400_000).contains(&filed["expires_in_ms"].as_i64().unwrap()));
    assert!(rig.look().is_empty());
    assert_eq!(rig.sent(), 0);

    // The same call again under its own key changes nothing.
    assert_eq!(pending(rig.program("program", "k1", "Milk")), card);
    assert_eq!(rig.desk.count(), 1);

    rig.desk.answer(&card, OPTION_APPROVE);
    let settled = rig.look();
    let [one] = settled.as_slice() else {
        panic!("one call ends, not {}", settled.len());
    };
    assert_eq!(one.call.key.call_key, "k1");
    assert_eq!(one.call.tool, "mail_write");
    assert!(was_sent(&one.result), "{:?}", one.result);
    assert_eq!(
        rig.desk.card(&card).execution.as_deref(),
        Some("executed"),
        "the card says what was done"
    );
    assert!(rig.look().is_empty());
    assert_eq!(rig.sent(), 1);
}

#[test]
fn a_program_waits_only_minutes_while_approvals_cant_reach_its_card_later() {
    let rig = rig(&[]);
    let card = pending(rig.program("program", "k1", "Milk"));
    let program = rig.desk.card(&card).filed["expires_in_ms"]
        .as_i64()
        .unwrap();
    assert!((1..=APPROVAL_TTL_MS).contains(&program), "{program}");
    let card = pending(rig.chat("chat", "Bread"));
    let chat = rig.desk.card(&card).filed["expires_in_ms"]
        .as_i64()
        .unwrap();
    assert!(chat > APPROVAL_TTL_MS, "{chat}");
}

/// An older Approvals shows a card only to the session that filed it. Catches a
/// Fonso whose same call is refused for a day, because the chat that asked first
/// is over.
#[test]
fn a_new_session_asks_anew_when_the_old_ones_card_is_out_of_reach() {
    for (first, second) in [("chat", "chat-two"), ("program", "program-two")] {
        let rig = rig(&[]);
        let ask = |name: &str, key: &str| match name.starts_with("program") {
            true => rig.program(name, key, "Milk"),
            false => rig.chat(name, "Milk"),
        };
        let old = pending(ask(first, "k1"));
        rig.desk.over.lock().unwrap().insert(first.into());

        let new = pending(ask(second, "k3"));
        assert_ne!(new, old);
        assert_eq!(
            pending(ask(second, "k4")),
            new,
            "one more card, not one a call"
        );
        assert_eq!(rig.desk.count(), 2);

        rig.desk.answer(&new, OPTION_APPROVE);
        assert!(was_sent(&ask(second, "k5")));
        assert_eq!(rig.sent(), 1);
    }
}

#[test]
fn a_no_and_an_expiry_end_the_kept_call_unsent() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    rig.desk.answer(&card, crate::consent_card::OPTION_DENY);
    assert!(rig.look().is_empty());
    pending(rig.program("program", "k2", "Bread"));
    // The question runs out here, before Approvals says so.
    later(
        &rig,
        "UPDATE action_requests SET expires_at=1 WHERE status='pending'",
    );
    let now = crate::storage::now_ms();
    rig.engine.store().end_overdue_questions(now).unwrap();

    let ends: Vec<_> = rig
        .late()
        .into_iter()
        .map(|row| (row.kind, row.call_key, row.reason.unwrap()))
        .collect();
    let end = |key: &str, why: &str| ("not_started".to_owned(), key.to_owned(), why.to_owned());
    assert_eq!(ends, [end("k1", "denied"), end("k2", "expired")]);
    assert_eq!(
        rig.withdraw("program", "k1"),
        WithdrawAnswer::Refused { reason: "denied" }
    );
    assert_eq!(rig.sent(), 0);
}

/// One request, one card and one yes, however many programs ask.
#[test]
fn the_same_call_shares_one_question_and_one_yes() {
    for (second, key) in [("program", "k2"), ("program-two", "k2")] {
        let rig = rig(&[OWN_CARDS]);
        let card = pending(rig.program("program", "k1", "Milk"));
        assert_eq!(pending(rig.program(second, key, "Milk")), card);
        assert_eq!((rig.desk.count(), rig.rows().len()), (1, 1));
        // The first program's carrier lost the reply and asks again.
        assert_eq!(pending(rig.program("program", "k1", "Milk")), card);
        assert_eq!((rig.desk.count(), rig.rows().len()), (1, 1));

        rig.desk.answer(&card, OPTION_APPROVE);
        let settled = rig.look();
        assert_eq!(settled.len(), 2, "{second}");
        assert_eq!(settled[0].call.key.call_key, "k2", "the newest gets it");
        assert!(was_sent(&settled[0].result), "{:?}", settled[0].result);
        assert_eq!(reason(&settled[1].result), "approval_consumed");
        assert_eq!(rig.sent(), 1, "{second}");
    }
}

#[test]
fn a_restored_program_does_not_send_a_used_card_again() {
    for execution in ["executed", "outcome_unknown"] {
        let rig = rig(&[OWN_CARDS]);
        let card = pending(rig.program("program", "k1", "Milk"));
        rig.desk.answer(&card, OPTION_APPROVE);
        rig.desk
            .with(&card, |card| card.execution = Some(execution.into()));

        let result = rig.look();
        assert_eq!(result.len(), 1);
        assert_eq!(reason(&result[0].result), "approval_consumed");
        assert_eq!(rig.rows()[0].status, "consumed");
        assert_eq!(rig.sent(), 0);
        assert_eq!(rig.desk.card(&card).execution.as_deref(), Some(execution));
    }
}

#[test]
fn retrying_a_waiting_approval_requires_reading_its_card() {
    for execution in [Some("executed"), None] {
        let rig = rig(&[OWN_CARDS]);
        let card = pending(rig.chat("chat", "Milk"));
        rig.desk.answer(&card, OPTION_APPROVE);
        rig.look();
        assert_eq!(rig.rows()[0].status, "approved");
        later(
            &rig,
            "UPDATE action_requests SET scope_outcome='approved_waiting'",
        );
        rig.desk
            .with(&card, |card| card.execution = execution.map(str::to_owned));

        rig.desk.away.store(true, Ordering::SeqCst);
        assert_eq!(rig.engine.retry_waiting_approvals(10), 1);
        assert_eq!(rig.rows()[0].status, "approved");
        assert_eq!(rig.sent(), 0);

        rig.desk.away.store(false, Ordering::SeqCst);
        later(&rig, "UPDATE action_requests SET scope_checked_at_ms=0");
        assert_eq!(rig.engine.retry_waiting_approvals(10), 1);
        assert_eq!(rig.rows()[0].status, "consumed");
        assert_eq!(rig.sent(), usize::from(execution.is_none()));
        assert_eq!(rig.desk.card(&card).execution.as_deref(), Some("executed"));
    }
}

/// The program is over and takes its call back. The person's later yes is still worth something
/// to the Fonso, once.
#[test]
fn a_yes_after_the_withdrawal_waits_for_the_fonsos_next_call() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    for _ in 0..2 {
        assert_eq!(rig.withdraw("program", "k1"), WithdrawAnswer::Withdrawn);
    }
    assert!(rig.look().is_empty());
    assert!(rig.desk.card(&card).detached, "Approvals tells the Fonso");
    assert_eq!(rig.desk.card(&card).state, "pending");

    rig.desk.over.lock().unwrap().insert("program".into());
    rig.desk.answer(&card, OPTION_APPROVE);
    assert!(rig.look().is_empty());
    assert_eq!(rig.sent(), 0, "nothing is sent by itself");
    let row = rig.rows().remove(0);
    assert_eq!(row.status, "approved");
    let left = row.expires_at - crate::storage::now_ms();
    assert!((1..=600_000).contains(&left), "{left}");

    let done = rig.chat("chat", "Milk");
    assert!(was_sent(&done), "{done:?}");
    assert_eq!((rig.sent(), rig.desk.count()), (1, 1));
    assert_eq!(rig.desk.card(&card).execution.as_deref(), Some("executed"));
    let again = rig.chat("chat", "Milk");
    assert_eq!(reason(&again), "approval_consumed");
    assert_eq!(rig.sent(), 1);
}

#[test]
fn a_yes_that_nobody_used_in_time_runs_out() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.chat("chat", "Milk"));
    // Answered eleven minutes ago, while this computer slept.
    rig.desk.answer(&card, OPTION_APPROVE);
    rig.desk
        .with(&card, |card| card.answered_at -= 11 * 60 * 1000);
    rig.look();
    assert_eq!(rig.rows()[0].status, "expired");
    assert_eq!(rig.sent(), 0);
}

/// Both happen at the same moment: the approval was read and authorized, and the program takes
/// its call back before the claim.
#[test]
fn a_withdrawal_just_before_the_claim_stops_the_send() {
    let Rig { engine, desk } = rig(&[OWN_CARDS]);
    let before = Rig {
        engine: engine.clone(),
        desk: desk.clone(),
    };
    let card = pending(before.program("program", "k1", "Milk"));
    desk.answer(&card, OPTION_APPROVE);
    let guards = Arc::new(AtomicUsize::new(0));
    let (seen, store) = (guards.clone(), engine.store().clone());
    let engine = engine.with_dispatch_guard(Arc::new(move |_| {
        // The first is the authorization, the second stands before the claim.
        if seen.fetch_add(1, Ordering::SeqCst) == 1 {
            store
                .withdraw_held_call("direct", "k1", false, |_| true)
                .unwrap()
                .unwrap();
        }
        None
    }));
    let rig = Rig { engine, desk };
    assert!(rig.look().is_empty());
    assert!(guards.load(Ordering::SeqCst) >= 2, "the race happened");
    assert_eq!(rig.sent(), 0);
    assert_eq!(rig.withdraw("program", "k1"), WithdrawAnswer::Withdrawn);
    assert_eq!(rig.rows()[0].status, "approved", "the yes stays");
}

#[test]
fn a_withdrawal_after_the_claim_says_that_it_started() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    rig.desk.answer(&card, OPTION_APPROVE);
    let settled = rig.look().remove(0);
    let started = |outcome: &str| WithdrawAnswer::AlreadyStarted {
        outcome: outcome.into(),
    };
    assert_eq!(rig.withdraw("program", "k1"), started("unknown"));
    let store = rig.engine.store();
    assert!(store.finish_held_call(&settled.call, "{}", "ok").unwrap());
    assert!(!store.finish_held_call(&settled.call, "{}", "ok").unwrap());
    assert_eq!(rig.withdraw("program", "k1"), started("ok"));
    assert_eq!(rig.late().len(), 1);
}

/// Plexus stops after the send, before the reply is stored.
#[test]
fn a_call_that_was_sent_before_a_restart_is_never_sent_again() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    rig.desk.answer(&card, OPTION_APPROVE);
    assert_eq!(rig.look().len(), 1);
    rig.engine.store().recover_held_calls().unwrap();
    let late = rig.late();
    assert_eq!((late.len(), late[0].kind.as_str()), (1, "result"));
    assert_eq!(late[0].result, None, "the reply is lost, not guessed");
    assert_eq!(late[0].outcome, "completed");
    assert!(rig.look().is_empty());
    assert_eq!(rig.sent(), 1);
}

/// Plexus stops before the send: the call still waits, and the yes sends it.
#[test]
fn a_call_that_waited_before_a_restart_goes_on_waiting() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    let left = pending(rig.chat("chat", "Bread"));
    later(&rig, "UPDATE action_requests SET card_caller='waits'");
    rig.engine.store().recover_held_calls().unwrap();
    rig.look();
    assert!(!rig.desk.card(&card).detached);
    assert!(
        rig.desk.card(&left).detached,
        "no call waits there any more"
    );
    rig.desk.answer(&card, OPTION_APPROVE);
    assert!(was_sent(&rig.look()[0].result));
}

#[test]
fn a_program_that_is_over_leaves_its_question_to_the_fonso() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    rig.desk.over.lock().unwrap().insert("program".into());
    assert!(rig.look().is_empty());
    let late = rig.late();
    assert_eq!(late[0].kind, "not_started");
    assert_eq!(late[0].reason.as_deref(), Some("scope_ended"));
    rig.look();
    assert!(rig.desk.card(&card).detached);
    assert_eq!(rig.rows()[0].status, "pending");
}

/// The next program of the Fonso asks the same while the question is open.
#[test]
fn a_later_program_joins_the_open_question() {
    for (declares, cards) in [(&[OWN_CARDS, TAKE_OVER][..], 1), (&[OWN_CARDS][..], 2)] {
        let rig = rig(declares);
        let first = pending(rig.program("program", "k1", "Milk"));
        rig.withdraw("program", "k1");
        rig.look();
        rig.desk.over.lock().unwrap().insert("program".into());

        let second = pending(rig.program("program-two", "k2", "Milk"));
        assert_eq!(rig.desk.count(), cards);
        assert_eq!(first == second, cards == 1);
        if cards == 2 {
            assert_eq!(rig.desk.card(&first).state, "withdrawn");
        }
        let filed = rig.desk.card(&second);
        assert!(!filed.detached);
        assert_eq!(filed.scope_ref, "program-two");
        assert_eq!(rig.rows().len(), 1);

        rig.desk.answer(&second, OPTION_APPROVE);
        let settled = rig.look();
        assert_eq!(settled.len(), 1);
        assert!(was_sent(&settled[0].result), "{:?}", settled[0].result);
    }
}

/// The chat goes on and hears of the answer itself, so its card isn't given away.
#[test]
fn a_program_doesnt_take_over_the_card_of_a_chat() {
    let rig = rig(&[OWN_CARDS, TAKE_OVER]);
    let chat = pending(rig.chat("chat", "Milk"));
    rig.look();
    assert!(!rig.desk.card(&chat).left_over);
    let program = pending(rig.program("program", "k1", "Milk"));
    assert_ne!(chat, program);
    assert_eq!(rig.desk.card(&chat).state, "withdrawn");
    assert_eq!(rig.rows().len(), 1);
}

/// Another Fonso's question is another question.
#[test]
fn the_same_call_of_another_fonso_gets_its_own_card() {
    let rig = rig(&[OWN_CARDS]);
    let cedar = pending(rig.chat("chat", "Milk"));
    let birch = CallScope {
        agent_id: Some(BIRCH.into()),
        ..session("chat-of-birch")
    };
    let request = call(&["Milk"]).with_scope(birch);
    let birch = pending(rig.engine.invoke_held(request, soon()));
    assert_ne!(cedar, birch);
    assert_ne!(
        rig.desk.card(&cedar).filed["dedup_key"],
        rig.desk.card(&birch).filed["dedup_key"]
    );
}

/// Forty calls at once, and one "always": nobody answers the other 39.
#[test]
fn always_answers_the_whole_row_and_closes_its_cards() {
    let rig = rig(&[OWN_CARDS]);
    let cards: Vec<_> = (0..40)
        .map(|index| pending(rig.program("program", &format!("k{index}"), &format!("n{index}"))))
        .collect();
    assert_eq!(rig.desk.count(), 40);
    rig.desk
        .answer(&cards[7], crate::storage::target_rules::ALWAYS_ACTION);
    let mut settled = rig.look();
    settled.extend(rig.look());
    assert_eq!(settled.len(), 40);
    assert!(settled.iter().all(|one| was_sent(&one.result)));
    assert_eq!(rig.sent(), 40);
    let keys: BTreeSet<_> = settled.iter().map(|one| &one.call.key.call_key).collect();
    assert_eq!(keys.len(), 40, "each call once");

    rig.close_cards();
    for (index, card) in cards.iter().enumerate() {
        let state = if index == 7 { "answered" } else { "withdrawn" };
        assert_eq!(rig.desk.card(card).state, state);
    }
}

#[test]
fn a_block_ends_the_question_and_its_card_closes_even_later() {
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    set_policy(&rig.engine, "block");
    assert_eq!(rig.rows()[0].status, "cancelled");
    let late = rig.late();
    assert_eq!(late[0].reason.as_deref(), Some("withdrawn"));

    // Approvals is restarting. The card is closed when it's back.
    rig.desk.away.store(true, Ordering::SeqCst);
    rig.close_cards();
    assert_eq!(rig.desk.card(&card).state, "pending");
    rig.desk.away.store(false, Ordering::SeqCst);
    later(&rig, "UPDATE cards_to_close SET try_at_ms=0");
    rig.close_cards();
    assert_eq!(rig.desk.card(&card).state, "withdrawn");

    // A yes that was faster than the closing sends nothing either.
    rig.desk.answer(&card, OPTION_APPROVE);
    assert!(rig.look().is_empty());
    assert_eq!(rig.sent(), 0);
}

#[test]
fn a_question_ends_with_its_connection_but_not_with_its_sign_in() {
    let rig = rig(&[OWN_CARDS]);
    pending(rig.program("program", "k1", "Milk"));
    later(
        &rig,
        "UPDATE connections SET status='degraded' WHERE connection_id='connection'",
    );
    let now = crate::storage::now_ms();
    rig.engine.store().end_overdue_questions(now).unwrap();
    assert_eq!(rig.rows()[0].status, "pending");
    rig.engine
        .store()
        .revoke_connection("direct", "connection")
        .unwrap();
    assert_eq!(rig.rows()[0].status, "cancelled");
    assert_eq!(rig.late().len(), 1);
}

/// A Fonso that is archived or lives on another computer now.
#[test]
fn the_questions_of_a_fonso_that_is_gone_end() {
    let rig = rig(&[OWN_CARDS]);
    pending(rig.program("program", "k1", "Milk"));
    let store = rig.engine.store();
    store.end_questions_of_agent("agent-b").unwrap();
    assert_eq!(rig.rows()[0].status, "pending");
    store.end_questions_of_agent(CEDAR).unwrap();
    assert_eq!(rig.rows()[0].status, "cancelled");
    assert_eq!(rig.late()[0].reason.as_deref(), Some("withdrawn"));
}

#[test]
fn a_forgotten_card_is_filed_again_only_for_a_program_that_waits() {
    let rig = rig(&[OWN_CARDS]);
    let held = pending(rig.program("program", "k1", "Milk"));
    let left = pending(rig.chat("chat", "Bread"));
    let request_of = |card: &str| {
        let mut rows = rig.rows().into_iter();
        rows.find(|row| row.elicitation_id.as_deref() == Some(card))
            .unwrap()
            .request_id
    };
    let (held_request, left_request) = (request_of(&held), request_of(&left));
    for card in [&held, &left] {
        rig.desk.with(card, |card| card.state = "forgotten");
    }
    rig.look();
    assert_eq!(rig.desk.count(), 3);
    let row = |id: &str| {
        let store = rig.engine.store();
        store.action_request("direct", id).unwrap().unwrap()
    };
    assert_eq!(row(&left_request).status, "cancelled");
    let again = row(&held_request).elicitation_id.unwrap();
    assert_ne!(again, held);
    rig.desk.answer(&again, OPTION_APPROVE);
    assert!(was_sent(&rig.look()[0].result));
}

/// An end that is further away than the thing may live was written with a wrong clock.
#[test]
fn an_end_from_a_wrong_clock_counts_as_over() {
    let a_day = crate::storage::AUDIT_MILLIS_PER_DAY;
    let rig = rig(&[OWN_CARDS]);
    let card = pending(rig.program("program", "k1", "Milk"));
    later(
        &rig,
        &format!("UPDATE action_requests SET expires_at=expires_at+{a_day}"),
    );
    rig.desk.answer(&card, OPTION_APPROVE);
    assert!(rig.look().is_empty());
    assert_eq!((rig.sent(), rig.rows()[0].status.as_str()), (0, "expired"));

    // The same for a yes, also one that waits for its session.
    let card = pending(rig.chat("chat", "Bread"));
    rig.desk.answer(&card, OPTION_APPROVE);
    rig.look();
    for outcome in ["NULL", "'approved_waiting'"] {
        later(
            &rig,
            &format!(
                "UPDATE action_requests SET expires_at=expires_at+{a_day}, scope_outcome={outcome},
                        scope_checked_at_ms=expires_at+{a_day}
                 WHERE status='approved'"
            ),
        );
        rig.engine.retry_waiting_approvals(10);
        assert_eq!(rig.sent(), 0);
    }
    assert_ne!(rig.rows()[1].status, "approved");
}
