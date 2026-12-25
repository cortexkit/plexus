use super::*;
use crate::federated::card::CallerIdentity;
use crate::manifest::TargetKind;
use crate::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use crate::targets::TargetScope;

fn manifest(store: &PlexusStore, words: &str, pointer: &str) {
    let manifest = crate::ingest_value(json!({
        "schema_version":1, "key":"mock", "name":"Mail fixture",
        "description":"Test connector with email targets",
        "reuse_path":"mcp_direct", "reuse_rationale":"test fixture", "tier":"S1",
        "transport":{"kind":"mcp_remote","url":"https://example.invalid/mcp"},
        "auth":{"mode":"none"}, "credential_bindings":[],
        "resource_filters":{"required":[],"optional":[],"write_enabling":["repo"]},
        "actions_baseline":[{"name":"write_item", "risk":"write",
            "input_schema":{"type":"object","properties":{"repo":{"type":"array","items":{"type":"string"}}, "other":{"type":"string"}},"required":["repo","other"]},
            "targets":[{"pointer":pointer,"kind":"email"}],
            "words":{"to":words,"does":"sends"}}],
        "defaults":{"ask_first_risk":["write"],"rate_limit":{"calls_per_min":60}},
        "availability":"ga"
    })).unwrap();
    store
        .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
}

fn targeted(policy: &str) -> (Engine, rusqlite::Connection, Arc<Requester>, Arc<Reader>) {
    let (engine, db, requester, reader) = setup();
    manifest(engine.store(), "send to", "/repo");
    db.execute_batch(r#"UPDATE catalog_actions SET risk='write',schema_json='{"type":"object","properties":{"repo":{"type":"array","items":{"type":"string"}},"other":{"type":"string"}},"required":["repo","other"]}'; UPDATE connections SET resource_filters='{"write_enabling":["repo"]}';"#).unwrap();
    engine
        .store()
        .set_policy("direct", "connection", "*", policy, None)
        .unwrap();
    (engine, db, requester, reader)
}

fn claim(agent: &str) -> Value {
    json!({"kind":"agent","agent_id":agent})
}

fn mail(agent: &str, recipients: &[&str]) -> AuthorizationRequest {
    let mut request = req(Some(claim(agent)));
    request.args = json!({"repo":recipients});
    request
}

fn rule(
    engine: &Engine,
    agent: &str,
    value: &str,
    scope: TargetScope,
    effect: RuleEffect,
) -> String {
    let caller = req(Some(claim(agent))).federated_caller.unwrap();
    let result = engine
        .store()
        .add_target_rule(
            "direct",
            "connection",
            &NewTargetRule {
                holder: RuleHolder::Paired {
                    caller: CallerIdentity::from(&caller),
                    selector: "exact_claim".into(),
                },
                action: "write_item".into(),
                target: RuleTarget::Target {
                    kind: TargetKind::Email,
                    scope,
                    value: value.into(),
                },
                effect,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
    let AddRuleOutcome::Applied(id) = result else {
        panic!("{result:?}")
    };
    id
}

const TO: &str = "bob@example.com";

#[test]
fn rules_cover_every_target_under_both_policies_with_or_without_a_row() {
    for policy in ["allow", "ask_first"] {
        for with_row in [false, true] {
            let (engine, db, requester, _) = targeted(policy);
            if with_row {
                seed(&db, Some(claim("a")), "write", "allow");
            }
            rule(
                &engine,
                "a",
                "example.com",
                TargetScope::Domain,
                RuleEffect::Allow,
            );
            sent(&engine, mail("a", &[TO, "joe@example.com"]));
            assert!(requester.cards.lock().unwrap().is_empty());
            pending(&engine, mail("b", &[TO]));
            pending(&engine, mail("a", &[TO, "joe@else.example"]));
            assert_eq!(requester.cards.lock().unwrap().len(), 2);
            assert_eq!(engine.transport().requests().len(), 1);
        }
    }
}

#[test]
fn block_then_row_deny_then_winning_target_deny() {
    for (policy, row, rule_effect, expected) in [
        ("block", "deny", RuleEffect::Deny, "policy_blocked"),
        ("allow", "deny", RuleEffect::Allow, "consent_denied"),
        ("allow", "allow", RuleEffect::Deny, "target_denied"),
    ] {
        let (engine, db, requester, _) = targeted(policy);
        seed(&db, Some(claim("a")), "write", row);
        rule(&engine, "a", TO, TargetScope::Exact, rule_effect);
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            expected
        );
        assert!(requester.cards.lock().unwrap().is_empty());
        assert!(engine.transport().requests().is_empty());
    }
}

#[test]
fn target_authority_needs_liveness_even_without_a_row_and_before_answer_commit() {
    for (status, expected) in [
        (ScopeStatus::Ended, "federated_pairing_ended"),
        (ScopeStatus::NotLive, "federated_liveness_unavailable"),
    ] {
        let (engine, db, requester, reader) = targeted("allow");
        pending(&engine, mail("a", &[TO]));
        requester.answer(0, "answered", Some("always_exact"));
        *reader.status.lock().unwrap() = status;
        reader.unsynced.store(true, Ordering::SeqCst);
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            expected
        );
        assert_eq!(count(&db, "target_rules"), 0);
        assert_eq!(count(&db, "federated_processed_cards"), 0);
        rule(&engine, "a", TO, TargetScope::Exact, RuleEffect::Allow);
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            expected
        );
        assert_eq!(requester.cards.lock().unwrap().len(), 1);
        assert!(engine.transport().requests().is_empty());
    }
}

#[test]
fn exact_offer_replays_only_uncovered_targets_and_once_part_covers_the_whole_call() {
    use crate::storage::federated_store::{
        cards::read_on_conn,
        commit::{Answer, CommitInput, CommitOutcome},
    };

    let (engine, mut db, requester, reader) = targeted("allow");
    let covered = rule(
        &engine,
        "a",
        "joe@example.com",
        TargetScope::Exact,
        RuleEffect::Allow,
    );
    let call = || mail("a", &[TO, "joe@example.com"]);
    pending(&engine, call());
    let options = requester.cards.lock().unwrap()[0]["options"].clone();
    assert_eq!(
        options,
        json!([
            {"id":"allow_once","label":"Allow this time","effect":"grant"},
            {"id":"deny_once","label":"Don't allow","effect":"decline"},
            {"id":"deny_always","label":"Don't allow, and don't ask again","effect":"decline"},
            {"id":"always_exact","label":"Always allow Peer to send to bob@example.com","effect":"grant"},
            {"id":"always_scope","label":"Always allow Peer to send to anyone at example.com","effect":"grant"}
        ])
    );
    let offer: String = db
        .query_row(
            "SELECT offered_rules_json FROM federated_card_records",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(offer.contains("always_exact") && offer.contains("declaration_hash"));
    let filed = {
        let id = requester.cards.lock().unwrap()[0]["requester_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let tx = db.transaction().unwrap();
        read_on_conn(&tx, &id).unwrap().unwrap()
    };
    engine
        .store()
        .revoke_target_rule("direct", &covered)
        .unwrap();
    requester.answer(0, "answered", Some("always_exact"));
    let mut request = call();
    request.federated_deadline = Some(Instant::now());
    let reservation = engine.authorize(request.clone()).unwrap();
    let replay = engine
        .store()
        .commit_federated_standing_answer(
            Some(reader.as_ref()),
            &CommitInput {
                caller: request.federated_caller.as_ref().unwrap(),
                record: &filed,
                answer: Answer::AlwaysExact,
                standing_choices_offered: true,
                now_ms: engine.now_ms(),
                invoke_grant: None,
            },
        )
        .unwrap();
    assert_eq!(replay, CommitOutcome::Reask);
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::Sent
    );
    let live = engine
        .store()
        .list_target_rules("direct", Some("connection"))
        .unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(
        live[0].rule.target,
        RuleTarget::Target {
            kind: TargetKind::Email,
            scope: TargetScope::Exact,
            value: TO.into()
        }
    );
    assert_eq!(live[0].rule.made_by, RuleOrigin::Card("el_0".into()));
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
    assert_eq!(engine.transport().requests().len(), 1);
    assert_eq!(count(&db, "federated_rows"), 0);
    pending(&engine, call());
    assert_eq!(engine.transport().requests().len(), 1);
    requester.answer(1, "answered", Some("always_scope"));
    sent(&engine, call());
    sent(&engine, mail("a", &["jane@example.com"]));
    assert_eq!(requester.cards.lock().unwrap().len(), 2);
    assert_eq!(engine.transport().requests().len(), 3);
}

#[test]
fn targetless_write_without_a_row_holds_even_under_allow() {
    let (engine, db, requester, _) = setup();
    db.execute_batch(r#"UPDATE catalog_actions SET risk='write'; UPDATE connections SET resource_filters='{"write_enabling":["repo"]}';"#).unwrap();
    engine
        .store()
        .set_policy("direct", "connection", "*", "allow", None)
        .unwrap();
    pending(&engine, req(None));
    let cards = requester.cards.lock().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(
        cards[0]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|option| option["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["allow_once", "allow_always", "deny_once", "deny_always"]
    );
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn per_call_only_rejects_target_choices_and_never_renders_them() {
    let (engine, db, requester, _) = targeted("allow");
    seed(&db, Some(claim("a")), "write", "allow");
    pending(&engine, mail("a", &[TO]));
    let options = requester.cards.lock().unwrap()[0]["options"].clone();
    assert_eq!(
        options,
        json!([
            {"id":"allow_once","label":"Allow this time","effect":"grant"},
            {"id":"deny_once","label":"Don't allow","effect":"decline"}
        ])
    );
    for choice in ["always_exact", "always_scope"] {
        requester.answer(0, "answered", Some(choice));
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            "consent_unavailable"
        );
    }
    requester.answer(0, "answered", Some("allow_once"));
    sent(&engine, mail("a", &[TO]));
    assert_eq!(count(&db, "target_rules"), 0);
}

#[test]
fn changed_declaration_refuses_grants_but_not_declines() {
    for (choice, expected, rows) in [
        ("always_exact", "target_declaration_changed", 0),
        ("allow_once", "target_declaration_changed", 0),
        // A standing allow never covers a destination, so it isn't offered.
        ("allow_always", "consent_unavailable", 0),
        ("deny_once", "consent_denied", 0),
        ("deny_always", "consent_denied", 1),
    ] {
        let (engine, db, requester, _) = targeted("allow");
        pending(&engine, mail("a", &[TO]));
        requester.answer(0, "answered", Some(choice));
        let store = engine.store().clone();
        *requester.before_read.lock().unwrap() =
            Some(Box::new(move || manifest(&store, "email", "/repo")));
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            expected,
            "{choice}"
        );
        assert_eq!(count(&db, "federated_rows"), rows, "{choice}");
        assert_eq!(count(&db, "target_rules"), 0);
        assert!(engine.transport().requests().is_empty());
        if expected == "target_declaration_changed" {
            pending(&engine, mail("a", &[TO]));
            assert_eq!(requester.cards.lock().unwrap().len(), 2);
        }
    }
}

#[test]
fn stale_declaration_that_reads_a_missing_argument_still_settles_the_answer() {
    for (choice, expected, rows) in [
        ("always_exact", "target_declaration_changed", 0),
        ("deny_always", "consent_denied", 1),
    ] {
        let (engine, db, requester, _) = targeted("allow");
        pending(&engine, mail("a", &[TO]));
        requester.answer(0, "answered", Some(choice));
        let store = engine.store().clone();
        *requester.before_read.lock().unwrap() =
            Some(Box::new(move || manifest(&store, "send to", "/other")));
        assert_eq!(
            run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
            expected,
            "{choice}"
        );
        assert_eq!(count(&db, "federated_rows"), rows);
        assert_eq!(count(&db, "target_rules"), 0);
        assert!(engine.transport().requests().is_empty());
    }
}

#[test]
fn pending_answer_cannot_outrank_a_new_deny_or_send_when_it_is_removed() {
    let (engine, db, requester, _) = targeted("allow");
    pending(&engine, mail("a", &[TO]));
    requester.answer(0, "answered", Some("always_exact"));
    let deny = rule(
        &engine,
        "a",
        "example.com",
        TargetScope::Domain,
        RuleEffect::Deny,
    );
    assert_eq!(
        run(&engine, mail("a", &[TO])).unwrap_err().reason_code(),
        "target_denied"
    );
    assert_eq!(count(&db, "target_rules"), 1);
    engine.store().revoke_target_rule("direct", &deny).unwrap();
    pending(&engine, mail("a", &[TO]));
    assert_eq!(requester.cards.lock().unwrap().len(), 2);
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn broader_live_deny_at_claim_is_final_and_unsent() {
    let (engine, _, requester, _) = targeted("allow");
    rule(&engine, "a", TO, TargetScope::Exact, RuleEffect::Allow);
    let reservation = engine.authorize(mail("a", &[TO])).unwrap();
    // A broader prohibition added after authorization must still stop the send.
    let deny = rule(
        &engine,
        "a",
        "example.com",
        TargetScope::Domain,
        RuleEffect::Deny,
    );
    let outcome = engine.revalidate_and_dispatch(&reservation);
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert!(
        matches!(outcome.outcome, TransportOutcome::NotSent { code, message } if code == "target_denied" && message == crate::governance::TARGET_DENIED_MESSAGE)
    );
    let audited: String = engine.store().sql_for_test(|conn| {
        conn.query_row(
        "SELECT rule_id FROM audit_journal WHERE reason_code='target_denied' AND gate='dispatch'",
        [], |row| row.get(0),
    )
    });
    assert_eq!(audited, deny);
    assert!(requester.cards.lock().unwrap().is_empty());
    assert!(engine.transport().requests().is_empty());
    engine.store().revoke_target_rule("direct", &deny).unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::NotSent
    );
}

mod shared_denies {
    use super::*;
    use crate::storage::fleet_denies::tests::{deliver, GMAIL};
    use crate::storage::fleet_guard::samples::{deny, lift, may_not};
    use cortexkit_fleet_guard::cingulate_grant::ResourceKind;

    /// Let the fixture's connection belong to a signed plugin.
    ///
    /// The first check refuses every paired call to a plugin, whatever the rules say. These
    /// tests therefore do this after it, and look at what the claim of the call decides.
    fn as_plugin(db: &rusqlite::Connection) {
        db.execute(
            "INSERT INTO catalog_plugin_installs (package,version,manifest_sha256,archive_sha256,
                key,connection_id,generation_id) VALUES (?1,'1','m','a','mock','connection','g')",
            [GMAIL],
        )
        .unwrap();
    }

    fn no(engine: &Engine, number: u64, place: Option<(ResourceKind, &str)>) -> Vec<u8> {
        let row = may_not(Some("a"), GMAIL, ("tool:write_item", "Write items"), place);
        let record = deny(number, vec![row], engine.now_ms() as u64 - 1_000);
        deliver(engine.store(), &record);
        record
    }

    fn worker_of(agent: &str) -> Value {
        json!({"kind":"worker","owner_module_id":"core","worker_ref":"b".repeat(64),
               "on_behalf_of":agent})
    }

    fn stopped_at_the_claim(engine: &Engine, reservation: &Reservation) {
        let outcome = engine.revalidate_and_dispatch(reservation);
        assert!(
            matches!(&outcome.outcome, TransportOutcome::NotSent { code, .. }
                if code == "target_denied"),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_paired_fonso_and_its_worker_are_stopped_without_a_destination() {
        let (engine, db, _, _) = setup();
        for claim in [claim("a"), worker_of("a"), claim("b")] {
            seed(&db, Some(claim), "read", "allow");
        }
        let [fonso, worker, other] = [claim("a"), worker_of("a"), claim("b")]
            .map(|claim| engine.authorize(req(Some(claim))).unwrap());
        as_plugin(&db);
        no(&engine, 1, None);
        for reservation in [&fonso, &worker] {
            stopped_at_the_claim(&engine, reservation);
        }
        assert!(engine.transport().requests().is_empty());
        assert_eq!(
            engine.revalidate_and_dispatch(&other).transmission,
            TransmissionState::Sent
        );
    }

    #[test]
    fn the_setting_for_reads_from_paired_computers_does_not_win_against_it() {
        let (engine, db, _, _) = setup();
        engine
            .safety_settings()
            .apply(crate::safety_settings::SafetyChoices {
                allow_remote_reads: true,
                ..Default::default()
            });
        let reservation = engine.authorize(req(Some(claim("a")))).unwrap();
        as_plugin(&db);
        no(&engine, 1, None);
        stopped_at_the_claim(&engine, &reservation);
    }

    #[test]
    fn a_rule_that_allows_an_address_does_not_win_against_it() {
        let (engine, db, _, _) = targeted("allow");
        rule(&engine, "a", TO, TargetScope::Exact, RuleEffect::Allow);
        let authorize = || engine.authorize(mail("a", &[TO])).unwrap();
        let [stopped, lifted] = [authorize(), authorize()];
        as_plugin(&db);
        let record = no(
            &engine,
            1,
            Some((ResourceKind::Email, "domain:example.com")),
        );
        stopped_at_the_claim(&engine, &stopped);
        deliver(engine.store(), &lift(2, &record, engine.now_ms() as u64));
        assert_eq!(
            engine.revalidate_and_dispatch(&lifted).transmission,
            TransmissionState::Sent
        );
    }
}
