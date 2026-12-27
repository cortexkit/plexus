//! A service that answers a call by asking the person for a confirmation: the
//! held call files our own card once, answers the service on the strength of
//! it, and refuses as before wherever no card can be shown.

use super::*;
use crate::consent_card::{
    CONSENT_AWAIT, CONSENT_DETACH, CONSENT_GET, CONSENT_REPORT_EXECUTION, OPTION_APPROVE,
    OPTION_DENY,
};
use crate::credentials::ResolvedCredential;
use crate::storage::target_rules::ALWAYS_ACTION;
use crate::transport::{
    DispatchConsent, Transport, TransportRequest, TransportResponse, VendorApprovalEvent,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const REFUSED: &str = "server_input_required_unsupported";

#[derive(Clone, Copy, PartialEq)]
enum Asks {
    /// Asks with the form the connector may answer, whenever nobody consented.
    Declared,
    /// Asks something the connector may not answer.
    Other,
    /// Asks again after the answer.
    Twice,
}

/// Reports what the remote MCP transport reports for each kind of question.
struct Service {
    asks: Asks,
    seen: Mutex<Vec<DispatchConsent>>,
    /// Runs while the first call is at the service.
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Transport for Service {
    fn dispatch(&self, request: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
        self.seen.lock().unwrap().push(request.consent);
        let during = self.during.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        let event = match (self.asks, request.consent.is_given()) {
            (Asks::Declared, true) => VendorApprovalEvent::Answered,
            (Asks::Declared | Asks::Twice, false) => VendorApprovalEvent::NeedsConsent,
            (Asks::Other, _) | (Asks::Twice, true) => VendorApprovalEvent::Refused,
        };
        request.vendor_approval.record(event);
        if event == VendorApprovalEvent::Answered {
            TransportResponse::success(json!({"messages":["m1"]}))
        } else {
            TransportResponse::vendor_error(REFUSED).not_sent()
        }
    }
}

/// Keeps every filed card; a pending one is answered with `answer` when a call
/// waits for it.
struct Approvals {
    answer: Mutex<&'static str>,
    filed: Mutex<Vec<Value>>,
    records: Mutex<BTreeMap<String, Value>>,
}

impl Approvals {
    fn set(&self, answer: &'static str) {
        *self.answer.lock().unwrap() = answer;
    }

    fn filed(&self) -> Vec<Value> {
        self.filed.lock().unwrap().clone()
    }

    /// How many cards the person sees: one filed again under its key is the same one.
    fn cards(&self) -> usize {
        let filed = self.filed();
        let keys = filed.iter().map(|card| card["dedup_key"].as_str().unwrap());
        keys.collect::<BTreeSet<_>>().len()
    }
}

impl ElicitationRoute for Approvals {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        let mut records = self.records.lock().unwrap();
        if operation == CONSENT_REQUEST {
            self.filed.lock().unwrap().push(params.clone());
            let id = format!("card-{}", records.len() + 1);
            let shown = jcs::canonicalize(&params["transient_preview"]).unwrap();
            let record = json!({"elicitation_id":id, "kind":"consent", "state":"pending",
                "args_digest":params["args_digest"], "preview_digest":jcs::sha256_hex(&shown)});
            records.insert(id.clone(), record);
            return Ok(json!({"elicitation_id":id}));
        }
        let record = records
            .get_mut(params["elicitation_id"].as_str().unwrap())
            .expect("a filed card");
        let answer = *self.answer.lock().unwrap();
        match operation {
            CONSENT_AWAIT if answer == "pending" => return Err(ElicitationCallError::NotSent),
            CONSENT_AWAIT => {
                record["state"] = json!("answered");
                record["answered_choice_id"] = json!(answer);
            }
            CONSENT_GET | CONSENT_DETACH | CONSENT_REPORT_EXECUTION => {}
            other => panic!("unexpected card operation {other}"),
        }
        Ok(record.clone())
    }
}

struct Rig {
    engine: GovernanceEngine<StubCredentialSource, Service>,
    cards: Arc<Approvals>,
}

/// A targetless action of `risk` under `policy`, at a service that `asks`.
fn rig(asks: Asks, risk: &str, policy: &str, answer: &'static str) -> Rig {
    let base = fixture(false, policy);
    base.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE catalog_actions SET risk=?1 WHERE name='write_item'",
            [risk],
        )
    });
    let cards = Arc::new(Approvals {
        answer: Mutex::new(answer),
        filed: Mutex::default(),
        records: Mutex::default(),
    });
    let engine = GovernanceEngine::new(
        base.store().clone(),
        base.credential_source().clone(),
        Arc::new(Service {
            asks,
            seen: Mutex::default(),
            during: Mutex::default(),
        }),
    )
    .with_scope_reader(Arc::new(LiveScope))
    .with_consent_cards(Arc::new(ConsentCards::new(cards.clone())));
    Rig { engine, cards }
}

impl Rig {
    fn call(&self, request: AuthorizationRequest) -> Result<DispatchOutcome, Denial> {
        self.engine
            .invoke_held(request, Instant::now() + Duration::from_secs(20))
    }

    fn seen(&self) -> Vec<DispatchConsent> {
        self.engine.transport().seen.lock().unwrap().clone()
    }

    fn during_first_call(&self, run: impl FnOnce() + Send + 'static) {
        *self.engine.transport().during.lock().unwrap() = Some(Box::new(run));
    }

    fn sql(&self, sql: &str) {
        self.engine
            .store()
            .sql_for_test(|conn| conn.execute_batch(sql));
    }
}

fn assert_done(result: Result<DispatchOutcome, Denial>) {
    let outcome = result.unwrap();
    assert_eq!(
        outcome.outcome,
        TransportOutcome::Completed {
            response: Some(json!({"messages":["m1"]}))
        }
    );
}

/// The refusal a caller read before cards could answer the service.
fn assert_unsupported(result: Result<DispatchOutcome, Denial>, case: &str) {
    let outcome = result.unwrap();
    assert_eq!(outcome.transmission, TransmissionState::NotSent, "{case}");
    assert!(
        matches!(&outcome.outcome, TransportOutcome::NotSent { code, .. } if code == REFUSED),
        "{case}: {outcome:?}"
    );
}

fn code(result: Result<DispatchOutcome, Denial>) -> String {
    result.unwrap_err().reason_code().to_owned()
}

/// The ordinary prompt of a read, then why this card comes.
const PROMPT: &str = "Allow Write item to run once on Mail fixture with what is shown here? \
     This tool reads data from Mail fixture and changes nothing. \
     Mail fixture asks for your confirmation before it answers this.";

#[test]
fn an_allowed_read_gets_one_card_and_then_one_answer() {
    let rig = rig(Asks::Declared, "read", "allow", OPTION_APPROVE);
    let request = agent_call(&[]);
    let first_id = request.request_id.clone();
    assert_done(rig.call(request));
    assert_eq!(
        rig.seen(),
        [DispatchConsent::None, DispatchConsent::ApprovedCard]
    );

    let filed = rig.cards.filed();
    assert_eq!(filed.len(), 1);
    assert_eq!(
        option_ids(&filed[0]),
        [OPTION_APPROVE, ALWAYS_ACTION, OPTION_DENY]
    );
    assert_eq!(filed[0]["prompt"], PROMPT);
    assert_eq!(filed[0]["facts"].as_array().unwrap().len(), 2);

    // The first attempt was allowed, was not sent, and says why. The row that
    // files the card carries its id, so the two can be read together.
    let rows: Vec<(String, String, Option<String>, String)> =
        rig.engine.store().sql_for_test(|conn| {
            conn.prepare(
                "SELECT request_id, reason_code, outcome, args_redaction_summary
                 FROM audit_journal WHERE principal='direct' AND action='write_item'
                 ORDER BY journal_id",
            )?
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect()
        });
    let codes: Vec<_> = rows.iter().map(|row| row.1.as_str()).collect();
    assert_eq!(
        codes,
        [
            "credential_resolved",
            "dispatched",
            "action_request_created",
            "credential_resolved",
            "dispatched"
        ]
    );
    assert_eq!(rows[0].0, first_id);
    assert_eq!(rows[1].0, first_id);
    assert_eq!(rows[1].2.as_deref(), Some("not_sent"));
    assert!(rows[1]
        .3
        .ends_with(" vendor_approval:needs_consent consent:none"));
    assert_eq!(rows[2].0, format!("confirm_{first_id}"));
    assert_eq!(rows[4].2.as_deref(), Some("completed"));
    assert!(rows[4]
        .3
        .ends_with(" vendor_approval:answered consent:approved_card"));
}

#[test]
fn a_declined_card_answers_nothing_and_stays_declined() {
    let rig = rig(Asks::Declared, "read", "allow", OPTION_DENY);
    assert_eq!(code(rig.call(agent_call(&[]))), "consent_denied");
    rig.cards.set(OPTION_APPROVE);
    assert_eq!(
        code(rig.call(agent_call(&[]).with_call_key("later"))),
        "consent_denied"
    );
    assert_eq!(rig.seen(), [DispatchConsent::None]);
    assert_eq!(rig.cards.filed().len(), 1);
}

#[test]
fn always_allow_answers_the_next_calls_at_the_first_try() {
    let rig = rig(Asks::Declared, "read", "allow", ALWAYS_ACTION);
    assert_done(rig.call(agent_call(&[])));
    // The very same read, and one with other arguments.
    assert_done(rig.call(agent_call(&[])));
    assert_done(rig.call(agent_call(&["other"])));
    assert_eq!(
        rig.seen(),
        [
            DispatchConsent::None,
            DispatchConsent::ApprovedCard,
            DispatchConsent::AllowRule,
            DispatchConsent::AllowRule
        ]
    );
    assert_eq!(rig.cards.filed().len(), 1);
}

#[test]
fn the_setting_that_skips_cards_does_not_skip_this_one() {
    let rig = rig(Asks::Declared, "write", "ask_first", OPTION_APPROVE);
    rig.engine
        .safety_settings()
        .apply(crate::safety_settings::SafetyChoices {
            allow_ask_first_writes: true,
            ..Default::default()
        });
    assert_done(rig.call(agent_call(&[])));
    assert_eq!(
        rig.seen(),
        [DispatchConsent::None, DispatchConsent::ApprovedCard]
    );
    assert_eq!(rig.cards.filed().len(), 1);
}

#[test]
fn an_ask_first_call_has_its_card_before_the_service_can_ask() {
    let rig = rig(Asks::Declared, "write", "ask_first", OPTION_APPROVE);
    assert_done(rig.call(agent_call(&[])));
    assert_eq!(rig.seen(), [DispatchConsent::ApprovedCard]);
    let filed = rig.cards.filed();
    assert_eq!(filed.len(), 1);
    let prompt = filed[0]["prompt"].as_str().unwrap();
    assert!(!prompt.contains("asks for your confirmation"), "{prompt}");
}

#[test]
fn a_stricter_gate_wins_over_the_service_question() {
    // Each narrowing lands while the first call is at the service, so the
    // second authorization is the one that has to respect it.
    type Narrowing = (&'static str, fn(&PlexusStore));
    let narrowings: [Narrowing; 4] = [
        ("policy_blocked", |store| {
            store
                .set_policy("direct", "connection", "*", "block", None)
                .unwrap();
        }),
        ("target_denied", |store| {
            store
                .add_target_rule(
                    "direct",
                    "connection",
                    &NewTargetRule {
                        holder: RuleHolder::AnyLocal,
                        action: "write_item".into(),
                        target: RuleTarget::Action,
                        effect: RuleEffect::Deny,
                        made_by: RuleOrigin::App,
                    },
                )
                .unwrap();
        }),
        ("catalog_action_disabled", |store| {
            store.sql_for_test(|conn| {
                conn.execute_batch("UPDATE catalog_actions SET status='disabled'")
            });
        }),
        ("needs_decision_plane", |store| {
            store.sql_for_test(|conn| {
                conn.execute_batch("UPDATE catalog_actions SET severity='S4', risk='destructive'; UPDATE grants SET risk_ceiling='destructive'")
            });
        }),
    ];
    for (expected, narrow) in narrowings {
        let rig = rig(Asks::Declared, "read", "allow", OPTION_APPROVE);
        let store = rig.engine.store().clone();
        rig.during_first_call(move || narrow(&store));
        let result = rig.call(agent_call(&[]));
        assert!(
            matches!(&result, Err(denial) if denial.reason_code() == expected),
            "{expected}: {result:?}"
        );
        assert_eq!(rig.seen(), [DispatchConsent::None], "{expected}");
        assert!(rig.cards.filed().is_empty(), "{expected}");
    }
}

#[test]
fn a_rule_made_while_the_service_asked_answers_without_a_card() {
    let rig = rig(Asks::Declared, "read", "allow", OPTION_APPROVE);
    let store = rig.engine.store().clone();
    rig.during_first_call(move || {
        store
            .add_target_rule(
                "direct",
                "connection",
                &NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "write_item".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
    });
    assert_done(rig.call(agent_call(&[])));
    assert_eq!(
        rig.seen(),
        [DispatchConsent::None, DispatchConsent::AllowRule]
    );
    assert!(rig.cards.filed().is_empty());
}

#[test]
fn a_caller_that_can_show_no_card_keeps_the_refusal() {
    let mut flow = agent_scope("agent-a", true);
    flow.flow_id = Some("flow".into());
    let mut run = agent_scope("agent-a", true);
    run.kind = Some("run".into());
    for (case, request) in [
        ("flow", call(&[]).with_scope_attribution_only(flow)),
        ("no session", call(&[])),
        ("a run", call(&[]).with_scope_attribution_only(run)),
        (
            "a tool that cannot wait",
            agent_call(&[]).without_per_call_approval(),
        ),
    ] {
        let rig = rig(Asks::Declared, "read", "allow", OPTION_APPROVE);
        assert_unsupported(rig.call(request), case);
        assert_eq!(rig.seen(), [DispatchConsent::None], "{case}");
        assert!(rig.cards.filed().is_empty(), "{case}");
    }

    let rig = rig(Asks::Declared, "read", "allow", OPTION_APPROVE);
    let cardless = GovernanceEngine::new(
        rig.engine.store().clone(),
        rig.engine.credential_source().clone(),
        rig.engine.transport().clone(),
    );
    assert_unsupported(
        cardless.invoke_held(agent_call(&[]), Instant::now() + Duration::from_secs(20)),
        "no Approvals",
    );
    assert_eq!(rig.seen(), [DispatchConsent::None]);
}

#[test]
fn another_question_or_a_second_one_ends_the_call() {
    let other = rig(Asks::Other, "read", "allow", OPTION_APPROVE);
    assert_unsupported(other.call(agent_call(&[])), "another question");
    assert_eq!(other.seen(), [DispatchConsent::None]);
    assert!(other.cards.filed().is_empty());

    let twice = rig(Asks::Twice, "read", "allow", OPTION_APPROVE);
    assert_unsupported(twice.call(agent_call(&[])), "a second question");
    assert_eq!(
        twice.seen(),
        [DispatchConsent::None, DispatchConsent::ApprovedCard]
    );
    assert_eq!(twice.cards.filed().len(), 1);
}

#[test]
fn a_retry_joins_the_open_card_without_asking_the_service_again() {
    let rig = rig(Asks::Declared, "read", "allow", "pending");
    for key in ["first", "retry"] {
        assert_eq!(
            code(rig.call(agent_call(&[]).with_call_key(key))),
            "access_pending"
        );
        assert_eq!(rig.seen(), [DispatchConsent::None], "{key}");
        assert_eq!(rig.cards.cards(), 1, "{key}");
    }
    rig.cards.set(OPTION_APPROVE);
    assert_done(rig.call(agent_call(&[]).with_call_key("last")));
    assert_eq!(
        rig.seen(),
        [DispatchConsent::None, DispatchConsent::ApprovedCard]
    );
    assert_eq!(rig.cards.cards(), 1);
}

#[test]
fn an_identical_call_during_the_question_shares_one_card() {
    let rig = Arc::new(rig(Asks::Declared, "read", "allow", "pending"));
    let other = rig.clone();
    rig.during_first_call(move || {
        let reply = other.call(agent_call(&[]).with_call_key("inner"));
        assert_eq!(code(reply), "access_pending");
    });
    let reply = rig.call(agent_call(&[]).with_call_key("outer"));
    assert_eq!(code(reply), "access_pending");
    assert_eq!(rig.cards.cards(), 1);
}

#[test]
fn an_approval_after_a_restart_still_answers_the_service() {
    let rig = rig(Asks::Declared, "read", "allow", "pending");
    rig.engine
        .store()
        .insert_grant(&GrantInput {
            grant_id: "admin".into(),
            principal: "direct".into(),
            connection_id: "connection".into(),
            grantee_principal: "operator".into(),
            risk_ceiling: "write".into(),
            action_selectors: vec!["write_item".into()],
            authority_kind: "connection_admin".into(),
            expires_at: None,
        })
        .unwrap();
    assert_eq!(code(rig.call(agent_call(&[]))), "access_pending");
    let id: String = rig.engine.store().sql_for_test(|conn| {
        conn.query_row("SELECT request_id FROM action_requests", [], |row| {
            row.get(0)
        })
    });
    // A new engine over the same store knows only what the row holds.
    let restarted = GovernanceEngine::new(
        rig.engine.store().clone(),
        rig.engine.credential_source().clone(),
        rig.engine.transport().clone(),
    )
    .with_scope_reader(Arc::new(LiveScope));
    assert_done(restarted.approve_request("direct", &id, "operator"));
    assert_eq!(
        rig.seen(),
        [DispatchConsent::None, DispatchConsent::ApprovedCard]
    );
}

#[test]
fn a_card_filed_again_still_says_why_it_came() {
    let rig = rig(Asks::Declared, "read", "allow", "pending");
    assert_eq!(code(rig.call(agent_call(&[]))), "access_pending");
    let store = rig.engine.store();
    let id: String = store.sql_for_test(|conn| {
        conn.query_row("SELECT request_id FROM action_requests", [], |row| {
            row.get(0)
        })
    });
    let connection = store.connection("direct", "connection").unwrap().unwrap();
    let action = store
        .catalog_action("direct", "connection", "write_item")
        .unwrap()
        .unwrap();
    rig.engine
        .file_consent_card(
            &connection,
            &action,
            Some(&agent_scope("agent-a", true)),
            &id,
        )
        .unwrap();
    let filed = rig.cards.filed();
    assert_eq!(filed.len(), 2);
    assert_eq!(filed[1]["prompt"], filed[0]["prompt"]);
    assert_eq!(filed[1]["prompt"], PROMPT);
}

#[test]
fn a_used_card_does_not_block_the_same_read_again() {
    // Whether the card came from the policy or from the service.
    for policy in ["allow", "ask_first"] {
        let rig = rig(Asks::Declared, "read", policy, OPTION_APPROVE);
        assert_done(rig.call(agent_call(&[]).with_call_key("first")));
        let sent = rig.seen().len();
        // The same key names the same call, which has had its answer.
        assert_eq!(
            code(rig.call(agent_call(&[]).with_call_key("first"))),
            "approval_consumed",
            "{policy}"
        );
        assert_eq!(rig.seen().len(), sent, "{policy}");
        assert_eq!(rig.cards.filed().len(), 1, "{policy}");
        // "Allow once" covered one run, so a new call asks again.
        assert_done(rig.call(agent_call(&[]).with_call_key("second")));
        assert_done(rig.call(agent_call(&[])));
        assert_eq!(rig.seen().len(), 3 * sent, "{policy}");
        assert_eq!(rig.cards.filed().len(), 3, "{policy}");
    }

    // A write keeps its protection against running twice.
    let rig = rig(Asks::Declared, "write", "ask_first", OPTION_APPROVE);
    assert_done(rig.call(agent_call(&[]).with_call_key("first")));
    assert_eq!(
        code(rig.call(agent_call(&[]).with_call_key("second"))),
        "approval_consumed"
    );
    assert_eq!(rig.seen().len(), 1);

    // "Always allow" lets other writes run, but not the one that used the card.
    rig.cards.set(ALWAYS_ACTION);
    assert_done(rig.call(agent_call(&["other"]).with_call_key("third")));
    assert_eq!(
        code(rig.call(agent_call(&["other"]).with_call_key("fourth"))),
        "approval_consumed"
    );
    assert_done(rig.call(agent_call(&["another"]).with_call_key("fifth")));
    assert_eq!(rig.cards.filed().len(), 2);
}

#[test]
fn a_lapsed_card_does_not_block_the_same_read_again() {
    for status in ["pending", "approved", "expired"] {
        let rig = rig(Asks::Declared, "read", "allow", "pending");
        assert_eq!(code(rig.call(agent_call(&[]))), "access_pending");
        rig.sql(&format!(
            "UPDATE action_requests SET expires_at=1, status='{status}'"
        ));
        rig.cards.set(OPTION_APPROVE);
        assert_done(rig.call(agent_call(&[])));
        assert_eq!(rig.cards.filed().len(), 2, "{status}");
    }

    // The person said no after the call stopped waiting, so only the card
    // knows it. The lapsed row does not turn that into a new question.
    let rig = rig(Asks::Declared, "read", "allow", "pending");
    assert_eq!(code(rig.call(agent_call(&[]))), "access_pending");
    rig.sql("UPDATE action_requests SET expires_at=1");
    {
        let mut records = rig.cards.records.lock().unwrap();
        let record = records.values_mut().next().unwrap();
        record["state"] = json!("answered");
        record["answered_choice_id"] = json!(OPTION_DENY);
    }
    for expected in ["approval_expired", "consent_denied"] {
        assert_eq!(code(rig.call(agent_call(&[]))), expected);
    }
    assert_eq!(rig.seen(), [DispatchConsent::None]);
    assert_eq!(rig.cards.filed().len(), 1);
}
