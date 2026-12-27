//! The option on a send card that saves a lasting email rule for its one
//! recipient, when Approvals can ask for "Verify it's you" on one option alone.

use super::*;

const OTHER: &str = "sam@example.com";

/// A fixture whose card may offer the option and whose person passes the
/// check Approvals asks for when they pick it.
fn offering(choice: &'static str) -> Fixture {
    able_to_offer(Fixture::new(true, choice))
}

fn able_to_offer(f: Fixture) -> Fixture {
    f.cards
        .option_presence_reads
        .store(usize::MAX, Ordering::Relaxed);
    *f.cards.presence.lock().unwrap() = Some("verified");
    f
}

fn mail(to: &str, subject: &str) -> Value {
    json!({"to":[to], "subject":subject, "body":"Hello."})
}

pub(super) fn paired_request(args: Value) -> AuthorizationRequest {
    let attributes = subc_protocol::scope::FederatedAttributes::new(
        subc_protocol::scope::FederatedPeerClass::Computer,
        "a".repeat(32),
        "pairing".into(),
        "Peer".into(),
    );
    AuthorizationRequest::new("reserved:callosum", CONNECTION, ACTION, args)
        .with_scope(CallScope {
            owner: "reserved:callosum".into(),
            scope_ref: "fed-claim:route-one".into(),
            kind: Some("federated".into()),
            agent_id: None,
            delegates: false,
            owner_authorized: false,
            ..scope()
        })
        .with_federated_caller(
            plexus_core::federated::FederatedCaller::from_attributes(attributes).unwrap(),
        )
        .with_federated_held_reply(true)
}

/// The card filed for `args`, with the values that differ on every filing fixed.
fn filed_card(f: &Fixture, args: Value) -> Value {
    let denial = f.authorize(args).unwrap_err();
    assert!(
        matches!(denial, Denial::ActionRequestCreated { .. }),
        "{denial:?}"
    );
    fixed_card(f)
}

fn fixed_card(f: &Fixture) -> Value {
    let mut card = f.cards.filed.lock().unwrap().last().unwrap().clone();
    assert!(card["expires_in_ms"].as_i64().unwrap() > 0);
    card["expires_in_ms"] = json!(60_000);
    card["dedup_key"] = json!("req_mail_fixture");
    card["requester_ref"] = json!("req_mail_fixture");
    card
}

fn send(f: &Fixture, args: Value) -> Result<plexus_core::DispatchOutcome, Denial> {
    f.engine().invoke_held(
        request(ACTION, args),
        Instant::now() + Duration::from_secs(8),
    )
}

fn sql(f: &Fixture, statement: &str) {
    rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

/// The state of the only request: its status and why it did not run.
fn request_state(f: &Fixture) -> (String, Option<String>) {
    rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .query_row(
            "SELECT status, scope_outcome FROM action_requests",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn assert_no_send_and_no_allow(f: &Fixture, case: &str) {
    assert!(f.transport.requests().is_empty(), "{case}");
    assert!(
        f.store()
            .list_email_rules(OWNER, None)
            .unwrap()
            .iter()
            .all(|rule| rule.effect == RuleEffect::Deny),
        "{case}"
    );
    assert_eq!(f.count("target_rules WHERE effect='allow'"), 0, "{case}");
}

#[test]
fn a_card_with_one_recipient_offers_the_always_option_between_send_and_dont_send() {
    // The label names the address in the form the rule stores.
    let args = || mail("Zoe@Example.com", "Status");
    let mut card = filed_card(&offering("pending"), args());
    assert_eq!(
        card["options"],
        json!([
            {"id":"approve","label":"Send","effect":"grant","once":true},
            {"id":"always_exact","label":"Always allow this Fonso to email zoe@example.com","effect":"grant","require_presence":true},
            {"id":"deny","label":"Don't send","effect":"decline"}
        ])
    );
    assert!(card.get("require_presence").is_none());
    assert_eq!(card["everyday"], true);
    // Nothing else on the card changes.
    let plain = filed_card(&Fixture::new(true, "pending"), args());
    card["options"] = plain["options"].clone();
    assert_eq!(card, plain);
}

#[test]
fn a_card_that_misses_one_condition_is_the_card_without_the_option() {
    type Change = fn(&Fixture);
    let unchanged: Change = |_| {};
    let long = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(61),
        "d".repeat(62)
    );
    let one = || mail(TO, "Status");
    let with = |field: &str, value: Value| {
        let mut args = one();
        args[field] = value;
        args
    };
    for (case, args, change) in [
        ("two recipients", with("to", json!([TO, OTHER])), unchanged),
        ("the address twice", with("to", json!([TO, TO])), unchanged),
        ("a copy", with("cc", json!([OTHER])), unchanged),
        (
            "the same address as a copy",
            with("cc", json!([TO])),
            unchanged,
        ),
        ("a blind copy", with("bcc", json!([OTHER])), unchanged),
        (
            "an address too long for the label",
            mail(&long, "Status"),
            unchanged,
        ),
        ("Approvals can't check one option", one(), |f| {
            f.cards.option_presence_reads.store(0, Ordering::Relaxed);
        }),
        (
            "Approvals loses that between offer and filing",
            one(),
            |f| {
                f.cards.option_presence_reads.store(1, Ordering::Relaxed);
            },
        ),
        ("saving the rule would be refused", one(), |f| {
            // The sign-in changes after the card's sender was read.
            let vault = Arc::clone(&f.vault);
            *f.cards.on_option_presence_read.lock().unwrap() =
                Some(Box::new(move || vault.change_account("another-subject")));
        }),
    ] {
        let f = offering("pending");
        change(&f);
        let plain = Fixture::new(true, "pending");
        assert_eq!(
            filed_card(&f, args.clone()),
            filed_card(&plain, args),
            "{case}"
        );
        assert_eq!(
            f.count("action_requests WHERE offered_rules_json LIKE '%always_exact%'"),
            0,
            "{case}: the stored offer must match the card"
        );
    }
    assert_eq!(
        filed_card(
            &able_to_offer(Fixture::new_with_computer(true, "pending", None)),
            one()
        ),
        filed_card(&Fixture::new_with_computer(true, "pending", None), one()),
        "a computer without an id"
    );
    // A rule belongs to one Fonso (agent), so a call without an agent id
    // can't offer one.
    let nobody = |f: &Fixture| {
        let call = AuthorizationRequest::new(OWNER, CONNECTION, ACTION, one())
            .with_scope_attribution_only(CallScope {
                agent_id: None,
                kind: Some("worker".into()),
                parent: Some("reserved:prefrontal/head@1".into()),
                ..scope()
            });
        assert!(matches!(
            f.engine().authorize(call),
            Err(Denial::ActionRequestCreated { .. })
        ));
        fixed_card(f)
    };
    assert_eq!(
        nobody(&offering("pending")),
        nobody(&Fixture::new(true, "pending"))
    );
}

#[test]
fn a_paired_callers_card_keeps_two_options() {
    let f = offering("approve");
    let outcome = f
        .engine()
        .invoke_held(
            paired_request(mail(TO, "Status")),
            Instant::now() + Duration::from_secs(8),
        )
        .unwrap();
    assert_eq!(outcome.transmission, plexus_core::TransmissionState::Sent);
    let filed = f.cards.filed.lock().unwrap();
    assert_eq!(filed.len(), 1);
    assert_eq!(
        filed[0]["options"],
        json!([
            {"id":"approve","label":"Send","effect":"grant","once":true},
            {"id":"deny","label":"Don't send","effect":"decline"}
        ])
    );
    assert_eq!(f.count("email_rules"), 0);
}

#[test]
fn the_always_answer_saves_one_rule_sends_once_and_covers_only_that_address() {
    let f = offering("always_exact");
    let sent = send(&f, mail(TO, "First")).unwrap();
    assert_eq!(sent.transmission, plexus_core::TransmissionState::Sent);
    let requests = f.transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].consent,
        plexus_core::transport::DispatchConsent::ApprovedCard
    );
    let rules = f.store().list_email_rules(OWNER, None).unwrap();
    assert_eq!(rules.len(), 1);
    // Saving the same rule as the Permissions page does finds this very row.
    assert_eq!(
        f.add(&Recipients::Exact(TO.into()), RuleEffect::Allow),
        rules[0]
    );
    assert_eq!(rules[0].actions, [ACTION]);
    assert_eq!(f.count("target_rules"), 0);
    let audited: (String, String, String) = rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .query_row(
            "SELECT actor, agent_id, connection_id FROM audit_journal
             WHERE action='rule_add' AND reason_code='applied' AND rule_id=?1",
            [&rules[0].rule_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        audited,
        ("direct".into(), AGENT.into(), CONNECTION.to_string())
    );

    // The answered card can't be used again for the same call.
    let again = send(&f, mail(TO, "First")).unwrap_err();
    assert_eq!(again.reason_code(), "approval_consumed");
    assert_eq!(f.transport.requests().len(), 1);

    let next = send(&f, mail(TO, "Second")).unwrap();
    assert_eq!(next.transmission, plexus_core::TransmissionState::Sent);
    assert_eq!(f.transport.requests().len(), 2);
    assert_eq!(f.cards.filed.lock().unwrap().len(), 1);
    assert_eq!(f.count("email_rules"), 1);

    let mut copied = mail(TO, "Third");
    copied["cc"] = json!([OTHER]);
    for args in [mail(OTHER, "Third"), copied] {
        assert!(matches!(
            f.authorize(args),
            Err(Denial::ActionRequestCreated { .. })
        ));
    }
    assert_eq!(f.cards.filed.lock().unwrap().len(), 3);
}

/// The person can already save an email rule for a send tool its service calls
/// destructive, so the card offers the same rule.
#[test]
fn a_destructive_label_does_not_take_the_email_rule_away() {
    let f = offering("always_exact");
    sql(
        &f,
        "UPDATE catalog_actions SET tool_label='destructive' WHERE name='send_message'",
    );
    let sent = send(&f, mail(TO, "Status")).unwrap();
    assert_eq!(sent.transmission, plexus_core::TransmissionState::Sent);
    assert_eq!(f.count("email_rules"), 1);
}

#[test]
fn a_change_between_card_and_answer_saves_nothing_and_sends_nothing() {
    struct Between {
        store: Arc<PlexusStore>,
        vault: Arc<Vault>,
        database: std::path::PathBuf,
    }
    impl Between {
        fn deny(&self, target: RuleTarget) {
            self.store
                .add_target_rule(
                    OWNER,
                    CONNECTION,
                    &NewTargetRule {
                        holder: RuleHolder::Agent(AGENT.into()),
                        action: "*".into(),
                        target,
                        effect: RuleEffect::Deny,
                        made_by: RuleOrigin::App,
                    },
                )
                .unwrap();
        }
        fn sql(&self, statement: &str) {
            rusqlite::Connection::open(&self.database)
                .unwrap()
                .execute_batch(statement)
                .unwrap();
        }
    }
    type Change = fn(Between);
    // A "Don't allow" ends the question in its own transaction. The other changes,
    // and an email rule of an older version, are found when the answer comes.
    let cases: [(&str, &str, Change); 7] = [
        ("target_denied", "consumed", |b| {
            let to = Recipients::Exact(TO.into());
            b.store
                .put_email_rule(CONNECTION, &sender(), AGENT, &to, RuleEffect::Deny)
                .unwrap();
        }),
        ("target_denied", "cancelled", |b| b.deny(RuleTarget::Action)),
        ("email_sender_unverified", "consumed", |b| {
            b.vault.change_account("another-google-subject");
        }),
        ("email_sender_unverified", "consumed", |b| {
            b.vault.edit_row(CREDENTIAL, |row| {
                row.insert("email".into(), json!("renamed@example.test"));
            });
        }),
        ("target_declaration_changed", "consumed", |b| {
            b.sql(
                "UPDATE app_manifests SET manifest_json=
                 replace(manifest_json,'sends email','mails someone') WHERE key='gmail'",
            );
        }),
        ("catalog_action_disabled", "consumed", |b| {
            b.sql("UPDATE catalog_actions SET status='disabled' WHERE name='send_message'");
        }),
        ("connection_not_found", "consumed", |b| {
            b.sql("UPDATE app_manifests SET status='retired' WHERE key='gmail'");
        }),
    ];
    for (code, status, change) in cases {
        let f = offering("always_exact");
        let between = Between {
            store: Arc::clone(f.rig.state.store()),
            vault: Arc::clone(&f.vault),
            database: f.scratch.path().to_owned(),
        };
        *f.cards.on_await.lock().unwrap() = Some(Box::new(move || change(between)));
        let refusal = send(&f, mail(TO, "Status")).unwrap_err();
        assert_eq!(refusal.reason_code(), code);
        assert_eq!(f.cards.filed.lock().unwrap().len(), 1, "{code}");
        assert_no_send_and_no_allow(&f, code);
        assert_eq!(
            request_state(&f),
            (status.into(), Some(format!("not_run:{code}")))
        );
    }
}

/// The rule outlives a send that fails after it was saved, so the reply names
/// both. Everything but the message is the reply "Send" gets.
#[test]
fn a_failed_send_after_the_always_answer_says_that_the_rule_is_saved() {
    let saved = "The rule that always allows emails to zoe@example.com is saved, but";
    let reply = |choice, response: MockResponse| {
        let f = offering(choice);
        f.transport.set_response(response);
        let mut reply = crate::replies::dispatch_response(send(&f, mail(TO, "Status")).unwrap());
        assert_eq!(f.count("email_rules"), i64::from(choice == "always_exact"));
        reply["result"]["reservation_id"].take();
        if let Some(id) = reply.pointer_mut("/result/reconciliation/request_id") {
            id.take();
        }
        reply
    };
    for (response, result) in [
        (
            MockResponse::VendorError {
                code: "400".into(),
                message: "Gmail refused the message".into(),
            },
            "this email was not sent",
        ),
        (
            MockResponse::OutcomeUnknown,
            "it is unknown whether this email was sent",
        ),
    ] {
        let mut expected = reply("approve", response.clone());
        let reason = expected["result"]["message"].as_str().unwrap().to_owned();
        expected["result"]["message"] = json!(format!("{saved} {result}: {reason}"));
        assert_eq!(reply("always_exact", response), expected);
    }

    // A block that arrives with the answer stops the send after the rule is saved.
    let blocked = |choice| {
        let f = offering(choice);
        let store = Arc::clone(f.rig.state.store());
        *f.cards.on_await.lock().unwrap() = Some(Box::new(move || {
            store
                .insert_policy(&plexus_core::storage::PolicyInput {
                    policy_id: "block-mail".into(),
                    principal: OWNER.into(),
                    connection_id: CONNECTION.into(),
                    action_selector: ACTION.into(),
                    effect: "block".into(),
                    expires_at: None,
                })
                .unwrap();
        }));
        let denial = send(&f, mail(TO, "Status")).unwrap_err();
        assert_eq!(denial.reason_code(), "policy_blocked");
        assert!(f.transport.requests().is_empty());
        crate::replies::denial_response(&denial)
    };
    let mut expected = blocked("approve");
    let reason = expected["error"]["message"].as_str().unwrap().to_owned();
    expected["error"]["message"] = json!(format!("{saved} this email was not sent: {reason}"));
    assert_eq!(blocked("always_exact"), expected);
}

#[test]
fn the_always_answer_needs_the_persons_verified_presence() {
    for presence in [None, Some("unverified")] {
        let f = offering("always_exact");
        *f.cards.presence.lock().unwrap() = presence;
        let refusal = send(&f, mail(TO, "Status")).unwrap_err();
        assert_eq!(refusal.reason_code(), "consent_unavailable");
        assert_no_send_and_no_allow(&f, "presence");
        assert_eq!(
            request_state(&f),
            (
                "consumed".into(),
                Some("not_run:consent_unavailable".into())
            )
        );
    }
    // "Send" stays one press.
    let f = offering("approve");
    *f.cards.presence.lock().unwrap() = None;
    let sent = send(&f, mail(TO, "Status")).unwrap();
    assert_eq!(sent.transmission, plexus_core::TransmissionState::Sent);
    assert_eq!(f.count("email_rules"), 0);
}

#[test]
fn the_always_answer_to_a_card_that_did_not_offer_it_is_refused() {
    let f = Fixture::new(true, "always_exact");
    *f.cards.presence.lock().unwrap() = Some("verified");
    let refusal = send(&f, mail(TO, "Status")).unwrap_err();
    assert_eq!(refusal.reason_code(), "consent_unavailable");
    assert_no_send_and_no_allow(&f, "not offered");
}

/// The rule and the approval are stored before the send. When Plexus stops in
/// between, the next start sends the approved mail once and adds no second rule.
#[test]
fn a_restart_between_the_answer_and_the_send_sends_once_and_keeps_one_rule() {
    use plexus_core::scope::{ScopeDescription, ScopeReadError, ScopeReader};
    struct Daemon {
        answers: AtomicBool,
        live: Arc<dyn ScopeReader>,
    }
    impl ScopeReader for Daemon {
        fn describe(&self, owner: &str, scope: &str) -> Result<ScopeDescription, ScopeReadError> {
            if self.answers.load(Ordering::Relaxed) {
                self.live.describe(owner, scope)
            } else {
                Err(ScopeReadError("the daemon is restarting".into()))
            }
        }
    }
    let mut f = offering("always_exact");
    let daemon = Arc::new(Daemon {
        answers: false.into(),
        live: crate::consent_test_support::live_reader(scope()),
    });
    let engine = &mut Arc::get_mut(&mut f.rig.state).unwrap().runtime.engine;
    *engine = engine.clone().with_scope_reader(daemon.clone());

    let held = send(&f, mail(TO, "Status")).unwrap();
    assert_eq!(held.transmission, plexus_core::TransmissionState::NotSent);
    assert_eq!(request_state(&f).0, "approved");
    let saved = f.store().list_email_rules(OWNER, None).unwrap();
    assert_eq!(saved.len(), 1);
    assert!(f.transport.requests().is_empty());

    daemon.answers.store(true, Ordering::Relaxed);
    let restarted = GovernanceEngine::new(
        Arc::clone(f.rig.state.store()),
        Arc::clone(f.engine().credential_source()),
        f.transport.clone() as Arc<dyn plexus_core::Transport>,
    )
    .with_scope_reader(daemon)
    .with_consent_cards(Arc::new(ConsentCards::new(f.cards.clone())));
    assert_eq!(restarted.retry_waiting_approvals(10), 1);
    assert_eq!(f.transport.requests().len(), 1);
    assert_eq!(restarted.retry_waiting_approvals(10), 0);
    assert_eq!(f.transport.requests().len(), 1);
    assert_eq!(f.store().list_email_rules(OWNER, None).unwrap(), saved);
}

#[test]
fn an_always_answer_stays_open_until_the_vault_can_verify_its_sender() {
    let f = offering("always_exact");
    let vault = f.vault.clone();
    *f.cards.on_await.lock().unwrap() = Some(Box::new(move || {
        vault.list_unavailable.store(true, Ordering::Relaxed);
    }));
    let refusal = send(&f, mail(TO, "Status")).unwrap_err();
    assert_eq!(refusal.reason_code(), "credential_vault_locked");
    assert_eq!(
        refusal.retryability(),
        plexus_core::Retryability::AutoRetryable
    );
    assert_eq!(request_state(&f).0, "pending");
    assert_eq!(f.count("email_rules"), 0);
    assert!(f.transport.requests().is_empty());

    let question = f.store().open_questions().unwrap().pop().unwrap();
    assert!(f.engine().follow_question(&question).is_empty());
    assert_eq!(request_state(&f).0, "pending");
    f.vault.list_unavailable.store(false, Ordering::Relaxed);
    assert!(f.engine().follow_question(&question).is_empty());
    assert_eq!(request_state(&f).0, "approved");
    assert_eq!(f.count("email_rules"), 1);
    assert!(
        f.transport.requests().is_empty(),
        "nobody is waiting to send"
    );
}

/// The filed card with three options, the two members of the answer that
/// Plexus requires, and the saved rule as the Permissions page lists it.
pub(super) async fn recording() -> Value {
    let mut f = offering("always_exact");
    f.rig.bind(Some("alfonso-desktop")).await;
    let args = json!({"to":[TO], "subject":"Status", "body":"First line.\nSecond line."});
    let sent = send(&f, args).unwrap();
    assert_eq!(sent.transmission, plexus_core::TransmissionState::Sent);
    let params = json!({"agent_id":AGENT});
    let listed = body(&f.rig.call("permissions.list", params.clone()).await);
    let mut rows: Vec<Value> = listed["result"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row.get("email_scope").is_some())
        .cloned()
        .collect();
    assert_eq!(rows.len(), 1);
    normalize_rule(&mut rows[0], "always_exact");
    assert_permissions_contract(&rows[0], "exact");
    json!({
        "consent_request": {"method":"consent.request","params":fixed_card(&f)},
        "answer": {"answered_choice_id":"always_exact","presence":"verified"},
        "permissions_list": {
            "request":{"method":"permissions.list","params":params},
            "reply":{"result":{"grants":rows}}
        }
    })
}
