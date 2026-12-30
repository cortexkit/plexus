use super::*;
use crate::manifest::TargetKind;
use crate::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use crate::targets::TargetScope;
use serde_json::json;

#[path = "connection_wait_tests.rs"]
mod connection_wait_tests;
#[path = "local_card_tests.rs"]
mod local_card_tests;
#[path = "open_questions_tests.rs"]
mod open_questions_tests;
#[path = "transient_preview_tests.rs"]
mod transient_preview_tests;
#[path = "vendor_approval_tests.rs"]
mod vendor_approval_tests;

type Engine = GovernanceEngine<StubCredentialSource, MockTransport>;

fn manifest(store: &PlexusStore, targeted: bool) {
    manifest_with(store, targeted, "Mail fixture", |_| {});
}

fn manifest_with(
    store: &PlexusStore,
    targeted: bool,
    name: &str,
    customize: impl FnOnce(&mut Value),
) {
    let schema = json!({"type":"object", "properties":{
        "repo":{"type":"array","items":{"type":"string"}}, "agent_id":{"type":"string"}
    },"required":["repo", "agent_id"]});
    let mut baseline = json!({
        "name":"write_item", "risk":"write",
        "input_schema":schema,
    });
    if targeted {
        baseline["targets"] = json!([{"pointer":"/repo","kind":"email"}]);
        baseline["words"] = json!({"to":"send to","does":"sends"});
    }
    customize(&mut baseline);
    let manifest = crate::ingest_value(json!({
        "schema_version":1, "key":"mock", "name":name,
        "description":"A test-only connector with email targets",
        "reuse_path":"mcp_direct", "reuse_rationale":"test fixture", "tier":"S1",
        "transport":{"kind":"mcp_remote","url":"https://example.invalid/mcp"},
        "auth":{"mode":"none"}, "credential_bindings":[],
        "resource_filters":{"required":[],"optional":[],"write_enabling":["repo"]},
        "actions_baseline":[baseline],
        "defaults":{"ask_first_risk":["write"],"rate_limit":{"calls_per_min":60}},
        "availability":"ga"
    }))
    .unwrap();
    store
        .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    let schema = manifest.manifest.actions_baseline[0]
        .input_schema
        .as_ref()
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE catalog_actions SET schema_json=?1, schema_hash=?2 WHERE name='write_item' AND connection_id='connection'",
            (schema.to_string(), jcs::jcs_sha256(schema).unwrap()),
        )?;
        Ok(())
    });
}

fn fixture(targeted: bool, policy: &str) -> Engine {
    let engine = hash_test_engine();
    manifest(engine.store(), targeted);
    set_policy(&engine, policy);
    engine
        .transport()
        .set_response(crate::MockResponse::Success(json!({"id":"sent"})));
    engine
}

fn set_policy(engine: &Engine, policy: &str) {
    engine
        .store()
        .set_policy("direct", "connection", "*", policy, None)
        .unwrap();
}

fn call(addrs: &[&str]) -> AuthorizationRequest {
    AuthorizationRequest::new(
        "direct",
        "connection",
        "write_item",
        json!({"repo":addrs,"agent_id":"agent-a"}),
    )
}

fn agent_scope(agent: &str, delegates: bool) -> CallScope {
    CallScope {
        owner: "daemon-owner".into(),
        scope_ref: "session".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(agent.into()),
        delegates,
        owner_authorized: true,
        flow_id: None,
    }
}

fn email(scope: TargetScope, value: &str) -> RuleTarget {
    RuleTarget::Target {
        kind: TargetKind::Email,
        scope,
        value: value.into(),
    }
}

fn add(engine: &Engine, holder: RuleHolder, effect: RuleEffect, target: RuleTarget) -> String {
    let result = engine
        .store()
        .add_target_rule(
            "direct",
            "connection",
            &NewTargetRule {
                holder,
                action: "write_item".into(),
                target,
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

fn held(engine: &Engine, request: AuthorizationRequest) -> String {
    let result = engine.authorize(request);
    let Err(Denial::ActionRequestCreated { request_id }) = result else {
        panic!("{result:?}")
    };
    request_id
}

/// The digest that Approvals has for the card of `row`, as if it had been filed
/// just now.
fn preview_digest(engine: &Engine, row: &ActionRequestRecord) -> String {
    let label = row.rule_offer.as_ref().unwrap().filed_label();
    engine
        .call_preview("mock", &row.action, &row.args_snapshot, label)
        .unwrap()
        .digest()
        .unwrap()
}

fn reopen_for_cutover(engine: Engine, path: &str) -> Engine {
    let credentials = engine.credential_source().clone();
    let transport = engine.transport().clone();
    drop(engine);
    let store = PlexusStore::open(&crate::storage::plexus_store_descriptor(path)).unwrap();
    GovernanceEngine::new(Arc::new(store), credentials, transport)
}

#[test]
fn destructive_server_tool_has_no_lasting_allow_even_after_relabel() {
    let engine = fixture(false, "allow");
    let store = engine.store();
    let rule = NewTargetRule {
        holder: RuleHolder::AnyLocal,
        action: "write_item".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    assert!(matches!(
        store
            .add_target_rule("direct", "connection", &rule)
            .unwrap(),
        AddRuleOutcome::Applied(_)
    ));
    store.sql_for_test(|conn| conn.execute_batch("UPDATE connections SET resource_filters='{}'"));
    assert!(matches!(
        engine.authorize(call(&["a@example.test"])),
        Err(Denial::ResourceFilter(ResourceDenial::WriteFiltersAbsent))
    ));
    store.sql_for_test(|conn| conn.execute_batch("UPDATE catalog_actions SET tool_label='destructive', ask_first=1 WHERE name='write_item'"));
    assert_eq!(
        store
            .add_target_rule("direct", "connection", &rule)
            .unwrap(),
        AddRuleOutcome::DestructiveToolAllowForbidden
    );
    let request =
        call(&["a@example.test"]).with_scope_attribution_only(agent_scope("agent-a", true));
    let held = held(&engine, request.clone());
    let card = store.action_request("direct", &held).unwrap().unwrap();
    let offer = card.rule_offer.as_ref().unwrap();
    assert!(
        offer.holder.agent_id().is_some(),
        "an attributed call would ordinarily get Always allow"
    );
    assert_eq!(
        offer.choices.keys().collect::<Vec<_>>(),
        vec![
            crate::consent_card::OPTION_APPROVE,
            crate::consent_card::OPTION_DENY
        ]
    );
    let action = store
        .catalog_action("direct", "connection", "write_item")
        .unwrap()
        .unwrap();
    let mut connection = store.connection("direct", "connection").unwrap().unwrap();
    assert_eq!(resource_denial(&connection, &action, &json!({})), None);
    connection.resource_filters = json!({"write_enabling":["space"]});
    assert_eq!(
        resource_denial(&connection, &action, &json!({})),
        Some(ResourceDenial::MissingRequiredFilter("space".into()))
    );
    let deny = NewTargetRule {
        effect: RuleEffect::Deny,
        ..rule
    };
    assert!(matches!(
        store
            .add_target_rule("direct", "connection", &deny)
            .unwrap(),
        AddRuleOutcome::Applied(_)
    ));
    assert!(matches!(
        engine.authorize(request),
        Err(Denial::Policy(PolicyDenial::TargetDenied))
    ));
}

#[test]
fn allowlist_upgrade_rules_apply_by_holder_and_owner_under_both_policies() {
    let scratch = crate::test_scratch::Scratch::database("cutover-rules");
    let path = scratch.to_str().unwrap();
    let engine = hash_test_engine_for_descriptor(&crate::storage::plexus_store_descriptor(path));
    manifest(engine.store(), true);
    set_policy(&engine, "allow");
    engine
        .transport()
        .set_response(crate::MockResponse::Success(json!({"id":"sent"})));
    engine
        .store()
        .insert_agent_grant_for_test(
            &GrantInput {
                grant_id: "agent-grant".into(),
                principal: "direct".into(),
                connection_id: "connection".into(),
                grantee_principal: "direct".into(),
                risk_ceiling: "write".into(),
                action_selectors: vec!["write_item".into()],
                authority_kind: AUTHORITY_INVOKE.into(),
                expires_at: None,
            },
            "agent-a",
        )
        .unwrap();
    engine.store().sql_for_test(|conn| {
        conn.execute_batch(crate::storage::allowlist_upgrade::LEGACY_TABLE_FOR_TEST)?;
        // Keep the other owner's transport disabled so transport registration
        // does not prevent the rule isolation check on the shared id.
        conn.execute_batch("INSERT INTO connections (connection_id,principal,app_key,status,resource_filters,created_at_ms,updated_at_ms)
              VALUES ('connection','other-owner','mock','disabled','{}',1,1);
            INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES
              ('direct','connection',NULL,'Alice <ALICE@bücher.example>'),
              ('direct','connection','agent-a','agent@example.com'),
              ('other-owner','connection',NULL,'foreign@example.com'),
              ('other-owner','connection','agent-a','foreign@example.com');")
    });
    let engine = reopen_for_cutover(engine, path);
    let module_call = call(&["alice@xn--bcher-kva.example"]);
    for request in [
        module_call.clone(),
        call(&["agent@example.com"]).with_scope(agent_scope("agent-a", true)),
    ] {
        let intent = engine.authorize(request).unwrap();
        assert_eq!(
            engine.revalidate_and_dispatch(&intent).transmission,
            TransmissionState::Sent
        );
    }
    assert!(engine
        .store()
        .list_action_requests("direct")
        .unwrap()
        .is_empty());
    held(&engine, call(&["foreign@example.com"]));
    set_policy(&engine, "ask_first");
    let intent = engine.authorize(module_call.clone()).unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&intent).transmission,
        TransmissionState::Sent
    );
    held(
        &engine,
        module_call.with_scope_attribution_only(agent_scope("agent-a", true)),
    );
    assert_eq!(engine.transport().requests().len(), 3);
}

#[test]
fn allowlist_upgrade_withdraws_cards_once_and_old_keys_cannot_be_reused() {
    use crate::consent_card::{
        ElicitationCallError, ElicitationRoute, CONSENT_REPORT_EXECUTION, CONSENT_REQUEST,
        CONSENT_WITHDRAW,
    };
    use std::{sync::Mutex, time::Duration};
    #[derive(Default)]
    struct Cards(Mutex<Vec<(String, Value)>>);
    impl ElicitationRoute for Cards {
        fn supports_transient_preview(&self) -> bool {
            true
        }

        fn call_scoped(
            &self,
            _: &CallScope,
            method: &str,
            body: Value,
            _: Duration,
        ) -> Result<Value, ElicitationCallError> {
            let mut calls = self.0.lock().unwrap();
            calls.push((method.into(), body));
            match method {
                CONSENT_REQUEST => Ok(json!({"elicitation_id":format!("card-{}", calls.len())})),
                CONSENT_WITHDRAW | CONSENT_REPORT_EXECUTION => Ok(json!({})),
                other => panic!("unexpected method: {other}"),
            }
        }
    }
    let scratch = crate::test_scratch::Scratch::database("cutover-cards");
    let path = scratch.to_str().unwrap();
    let route = Arc::new(Cards::default());
    let cards = Arc::new(ConsentCards::new(route.clone()));
    let engine = hash_test_engine_for_descriptor(&crate::storage::plexus_store_descriptor(path))
        .with_consent_cards(cards.clone());
    manifest(engine.store(), true);
    let scope = agent_scope("agent-a", true);
    let request = call(&["unknown@example.com"]).with_scope_attribution_only(scope.clone());
    let pending = held(&engine, request.clone().with_call_key("old-key"));
    let approved = held(&engine, request.clone().with_call_key("approved-key"));
    approve(&engine, &approved);
    engine.store().sql_for_test(|conn| {
        conn.execute_batch(crate::storage::allowlist_upgrade::LEGACY_TABLE_FOR_TEST)
    });
    let engine = reopen_for_cutover(engine, path).with_consent_cards(cards.clone());
    {
        let calls = route.0.lock().unwrap();
        let mut withdrawn = calls
            .iter()
            .filter(|(method, _)| method == CONSENT_WITHDRAW)
            .map(|(_, body)| body["elicitation_id"].as_str().unwrap())
            .collect::<Vec<_>>();
        withdrawn.sort_unstable();
        assert_eq!(withdrawn, ["card-1", "card-2"]);
    }
    let engine = engine.with_consent_cards(cards);
    assert_eq!(route.0.lock().unwrap().len(), 4);
    engine.store().sql_for_test(|conn| {
        assert_eq!(
            conn.query_row("SELECT count(*) FROM upgrade_card_withdrawals", [], |r| r
                .get::<_, i64>(
                0
            ))?,
            0
        );
        Ok(())
    });
    for id in [&pending, &approved] {
        let record = engine.store().action_request_by_id(id).unwrap().unwrap();
        let answer = json!({"elicitation_id":record.elicitation_id,"kind":"consent","args_digest":record.args_hash,
            "state":"answered","answered_choice_id":"approve"});
        assert!(matches!(
            engine.finish_consent(record, &scope, answer),
            Err(Denial::Policy(PolicyDenial::ApprovalExpired))
        ));
    }
    assert!(matches!(
        engine.authorize(request.clone().with_call_key("old-key")),
        Err(Denial::Policy(PolicyDenial::CallKeyReused))
    ));
    let new_id = held(&engine, request.with_call_key("new-key"));
    assert_ne!(new_id, pending);
    assert_ne!(new_id, approved);
    assert_eq!(
        route
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| method == CONSENT_REQUEST)
            .count(),
        3
    );
    assert!(engine.transport().requests().is_empty());
    engine.store().sql_for_test(|conn| {
        assert_eq!(
            conn.query_row("SELECT count(*) FROM target_rules", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    });
}

#[test]
fn audit_keeps_two_target_winners_but_pins_only_the_first_winning_rule() {
    use crate::invoke_audit::{InvokeAuditFilter, InvokeAuditNames};

    let engine = fixture(true, "allow");
    let addresses = ["a@example.org", "z@example.org"];
    let allow = addresses.map(|address| {
        add(
            &engine,
            RuleHolder::Module,
            RuleEffect::Allow,
            email(TargetScope::Exact, address),
        )
    });
    let reservation = engine
        .authorize(call(&[addresses[1], addresses[0]]))
        .unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::Sent
    );
    let dispatch: (Option<String>, String) = engine.store().sql_for_test(|conn| conn.query_row(
        "SELECT rule_id,args_redaction_summary FROM audit_journal WHERE principal='direct' AND gate='dispatch'", [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ));
    assert!(dispatch.0.is_none());
    assert!(dispatch.1.ends_with(&format!(
        " targets:{}",
        json!([
            {"kind":"email","value":addresses[0],"rule_id":null},
            {"kind":"email","value":addresses[1],"rule_id":null},
        ])
    )));

    let deny = addresses.map(|address| {
        add(
            &engine,
            RuleHolder::Module,
            RuleEffect::Deny,
            email(TargetScope::Exact, address),
        )
    });
    assert_eq!(
        engine
            .authorize(call(&[addresses[1], addresses[0]]))
            .unwrap_err()
            .reason_code(),
        "target_denied"
    );
    set_policy(&engine, "block");
    assert_eq!(
        engine
            .authorize(call(&addresses))
            .unwrap_err()
            .reason_code(),
        "policy_blocked"
    );

    let rows = engine
        .store()
        .invoke_audit_rows("direct", InvokeAuditFilter::default())
        .unwrap()
        .render(&InvokeAuditNames::default())
        .entries;
    let [blocked, denied, allowed] = rows.as_slice() else {
        panic!("expected three decisions: {rows:?}")
    };
    assert!(blocked.rule_id.is_none());
    assert_eq!(blocked.targets.len(), 2);
    assert!(blocked
        .targets
        .iter()
        .all(|target| target.rule_id.is_none()));
    for (row, ids) in [(denied, deny), (allowed, allow)] {
        assert_eq!(row.rule_id.as_deref(), Some(ids[0].as_str()));
        assert_eq!(
            row.targets
                .iter()
                .map(|t| t.value.as_str())
                .collect::<Vec<_>>(),
            addresses
        );
        assert_eq!(
            row.targets
                .iter()
                .map(|t| t.rule_id.as_deref().unwrap())
                .collect::<Vec<_>>(),
            ids
        );
    }
    assert_eq!(allowed.outcome, "completed");
}

#[test]
fn audit_does_not_collect_targets_after_an_earlier_gate_refuses() {
    use crate::invoke_audit::{InvokeAuditFilter, InvokeAuditNames};

    let engine = fixture(true, "allow");
    let request = call(&["a@example.org"]).with_schema_hash("stale-schema");
    assert_eq!(
        engine.authorize(request).unwrap_err().reason_code(),
        "catalog_schema_mismatch"
    );
    let rows = engine
        .store()
        .invoke_audit_rows("direct", InvokeAuditFilter::default())
        .unwrap()
        .render(&InvokeAuditNames::default())
        .entries;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].targets.is_empty());
}

#[test]
fn audit_shows_a_distinct_claim_outcome_on_both_attempts_that_held_the_call() {
    use crate::invoke_audit::{InvokeAuditFilter, InvokeAuditNames};

    let engine = fixture(true, "ask_first");
    let mut first = call(&["a@example.org"]);
    first.request_id = "first-attempt".into();
    let id = held(&engine, first.clone());
    first.request_id = "second-attempt".into();
    assert_eq!(held(&engine, first), id);
    approve(&engine, &id);
    let mut claim = call(&["a@example.org"]).approved_from(&id);
    claim.request_id = "claim-attempt".into();
    let reservation = engine.authorize(claim).unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::Sent
    );

    let attempts: Vec<(String, Option<String>)> = engine.store().sql_for_test(|conn| conn.prepare(
        "SELECT request_id,held_request_id FROM audit_journal WHERE principal='direct' AND gate IN ('policy','credential') ORDER BY journal_id",
    )?.query_map([], |row| Ok((row.get(0)?,row.get(1)?)))?.collect());
    assert_eq!(
        attempts,
        [
            ("first-attempt".into(), Some(id.clone())),
            ("second-attempt".into(), Some(id.clone())),
            ("claim-attempt".into(), None)
        ]
    );
    let rows = engine
        .store()
        .invoke_audit_rows("direct", InvokeAuditFilter::default())
        .unwrap()
        .render(&InvokeAuditNames::default())
        .entries;
    // The sending has no row of its own: the rows of both attempts say how it ended.
    let [second, first] = rows.as_slice() else {
        panic!("expected the two attempts: {rows:?}")
    };
    for row in [first, second] {
        assert_eq!(row.request_id.as_deref(), Some(id.as_str()));
        assert_eq!(row.verdict_code, "allowed");
        assert_eq!(row.outcome, "completed");
        assert!(row.rule_id.is_none());
    }
}

#[test]
fn exact_deny_beats_domain_allow_and_block_beats_both() {
    for policy in ["allow", "ask_first"] {
        let engine = fixture(true, policy);
        let allow = add(
            &engine,
            RuleHolder::Module,
            RuleEffect::Allow,
            email(TargetScope::Domain, "example.org"),
        );
        let deny = add(
            &engine,
            RuleHolder::Module,
            RuleEffect::Deny,
            email(TargetScope::Exact, "ceo@example.org"),
        );
        let refused = engine
            .authorize(call(&["bob@example.org", "ceo@example.org"]))
            .unwrap_err();
        assert_eq!(refused.reason_code(), "target_denied");
        assert!(refused.terminal());
        assert!(engine.transport().requests().is_empty());
        let reserved = engine.authorize(call(&["bob@example.org"])).unwrap();
        assert_eq!(
            engine.revalidate_and_dispatch(&reserved).transmission,
            TransmissionState::Sent
        );
        let rows: Vec<(Option<String>, String)> = engine.store().sql_for_test(|conn| {
            conn.prepare("SELECT rule_id, args_redaction_summary FROM audit_journal WHERE principal='direct' AND reason_code IN ('target_denied','credential_resolved') ORDER BY journal_id")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?.collect()
        });
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0.as_deref(), Some(deny.as_str()));
        assert!(rows[0].1.contains(&format!(
            "targets:{}",
            json!([
                {"kind":"email","value":"bob@example.org","rule_id":allow},
                {"kind":"email","value":"ceo@example.org","rule_id":deny}
            ])
        )));
        assert_eq!(rows[1].0.as_deref(), Some(allow.as_str()));
        assert!(engine
            .store()
            .list_action_requests("direct")
            .unwrap()
            .is_empty());
        held(&engine, call(&["x@eng.example.org"]));
        set_policy(&engine, "block");
        for addr in ["ceo@example.org", "bob@example.org"] {
            assert_eq!(
                engine.authorize(call(&[addr])),
                Err(Denial::Policy(PolicyDenial::Blocked))
            );
        }
    }
}

#[test]
fn agents_use_daemon_stamps_but_rules_do_not_supply_grants() {
    let engine = fixture(true, "allow");
    let a = call(&["bob@example.org"]).with_scope_attribution_only(agent_scope("agent-a", true));
    let b = call(&["bob@example.org"]).with_scope_attribution_only(agent_scope("agent-b", true));
    add(
        &engine,
        RuleHolder::Agent("agent-a".into()),
        RuleEffect::Allow,
        email(TargetScope::Exact, "bob@example.org"),
    );
    assert!(engine.authorize(a.clone()).is_ok());
    held(&engine, b.clone());
    assert!(
        matches!(engine.authorize(call(&["bob@example.org"]).with_scope(agent_scope("agent-a", true))), Err(Denial::GrantRefusal(refusal)) if refusal.detail().layer == crate::grant_refusal::Layer::Agent)
    );
    add(
        &engine,
        RuleHolder::AnyLocal,
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.org"),
    );
    assert!(engine.authorize(a).is_ok());
    assert!(engine.authorize(b).is_ok());
    held(&engine, call(&["bob@example.org"]));
    engine
        .store()
        .sql_for_test(|conn| conn.execute("DELETE FROM grants WHERE grant_id='grant'", []));
    assert_eq!(
        engine.authorize(
            call(&["bob@example.org"]).with_scope_attribution_only(agent_scope("agent-a", true))
        ),
        Err(Denial::Grant(GrantDenial::Missing))
    );
}

#[test]
fn a_denial_for_any_fonso_also_stops_a_call_without_one() {
    let engine = fixture(false, "allow");
    let direct = || call(&["bob@example.org"]);
    let earlier = engine.authorize(direct()).unwrap();
    add(
        &engine,
        RuleHolder::AnyLocal,
        RuleEffect::Deny,
        RuleTarget::Action,
    );
    for request in [
        direct(),
        direct().with_scope_attribution_only(agent_scope("cedar", true)),
    ] {
        assert_eq!(
            engine.authorize(request),
            Err(Denial::Policy(PolicyDenial::TargetDenied))
        );
    }
    // It also reaches a call that was let through before it.
    assert_eq!(
        engine.revalidate_and_dispatch(&earlier).transmission,
        TransmissionState::NotSent
    );
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn an_allow_for_any_fonso_doesnt_reach_a_call_without_one() {
    let engine = fixture(false, "ask_first");
    add(
        &engine,
        RuleHolder::AnyLocal,
        RuleEffect::Allow,
        RuleTarget::Action,
    );
    let fonso = call(&["bob@example.org"]).with_scope_attribution_only(agent_scope("cedar", true));
    assert!(engine.authorize(fonso).is_ok());
    held(&engine, call(&["bob@example.org"]));
}

/// Plexus reads for a watch by itself, so no program gets around the denial this way.
#[test]
fn a_denial_for_any_fonso_leaves_the_watches_alone() {
    let engine = fixture(false, "allow");
    engine
        .store()
        .insert_grant(&GrantInput {
            grant_id: "poll".into(),
            principal: "direct".into(),
            connection_id: "connection".into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "write".into(),
            action_selectors: vec!["*".into()],
            authority_kind: AUTHORITY_POLL.into(),
            expires_at: None,
        })
        .unwrap();
    add(
        &engine,
        RuleHolder::AnyLocal,
        RuleEffect::Deny,
        RuleTarget::Action,
    );
    let reservation = engine
        .authorize(call(&["bob@example.org"]).for_poll("subscription"))
        .unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::Sent
    );
}

#[test]
fn delegating_and_facade_calls_keep_their_distinct_agent_grants() {
    let engine = fixture(true, "allow");
    let request = call(&["bob@example.org"])
        .with_scope(agent_scope("agent-b", true))
        .with_attributed_agent("agent-a");
    engine
        .store()
        .insert_agent_grant_for_test(
            &GrantInput {
                grant_id: "agent-grant".into(),
                principal: "direct".into(),
                connection_id: "connection".into(),
                grantee_principal: "direct".into(),
                risk_ceiling: "write".into(),
                action_selectors: vec!["write_item".into()],
                authority_kind: AUTHORITY_INVOKE.into(),
                expires_at: None,
            },
            "agent-b",
        )
        .unwrap();
    add(
        &engine,
        RuleHolder::Agent("agent-b".into()),
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.org"),
    );
    let reserved = engine.authorize(request).unwrap();
    assert_eq!(reserved.agent_grant.unwrap().grant_id, "agent-grant");
    assert_eq!(reserved.attributed_agent_id.as_deref(), Some("agent-b"));

    let (engine, seams) = facade_test_engine();
    manifest(engine.store(), true);
    let request = facade_origin::request(
        call(&["bob@example.org"])
            .with_scope(agent_scope("agent-b", true))
            .with_bound_agent("agent-a", "handle-a"),
        None,
    );
    add(
        &engine,
        RuleHolder::Agent("agent-b".into()),
        RuleEffect::Deny,
        email(TargetScope::Domain, "example.org"),
    );
    add(
        &engine,
        RuleHolder::Agent("agent-a".into()),
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.org"),
    );
    assert_eq!(
        engine
            .authorize(request.clone())
            .unwrap()
            .attributed_agent_id
            .as_deref(),
        Some("agent-a")
    );
    seams.0.lock().unwrap().agent = false;
    assert_eq!(
        engine.authorize(request),
        Err(Denial::Grant(GrantDenial::Missing))
    );
}

#[test]
fn targetless_action_deny_has_an_empty_target_list_and_the_rule_id() {
    let engine = fixture(false, "allow");
    assert!(engine.authorize(call(&[])).is_ok());
    let deny = add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Deny,
        RuleTarget::Action,
    );
    assert_eq!(
        engine.authorize(call(&[])).unwrap_err().reason_code(),
        "target_denied"
    );
    let row: (String, String) = engine.store().sql_for_test(|conn| conn.query_row(
        "SELECT rule_id, args_redaction_summary FROM audit_journal WHERE reason_code='target_denied'", [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ));
    assert_eq!(row.0, deny);
    assert!(row.1.ends_with(" targets:[]"), "{row:?}");
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn ask_first_respects_targetless_rules_and_does_not_skip_uncovered_targets() {
    let engine = fixture(false, "ask_first");
    held(&engine, call(&[]));
    engine
        .safety_settings()
        .apply(crate::safety_settings::SafetyChoices {
            allow_ask_first_writes: true,
            ..Default::default()
        });
    engine.authorize(call(&[])).unwrap();
    engine.safety_settings().apply(Default::default());
    add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        RuleTarget::Action,
    );
    engine.authorize(call(&[])).unwrap();

    let engine = fixture(true, "ask_first");
    add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.org"),
    );
    for skip in [false, true] {
        engine
            .safety_settings()
            .apply(crate::safety_settings::SafetyChoices {
                allow_ask_first_writes: skip,
                ..Default::default()
            });
        assert!(engine.authorize(call(&["bob@example.org"])).is_ok());
        held(&engine, call(&["bob@example.org", "alice@other.com"]));
        assert_eq!(
            engine.authorize(call(&["alice@other.com"]).without_per_call_approval()),
            Err(Denial::Policy(PolicyDenial::AskFirst))
        );
        let mut flow = agent_scope("agent-a", false);
        flow.flow_id = Some("flow".into());
        assert!(matches!(
            engine.authorize(call(&["alice@other.com"]).with_scope_attribution_only(flow)),
            Err(Denial::ConsentUnavailable { .. })
        ));
    }
}

fn approve(engine: &Engine, id: &str) {
    assert!(engine
        .store()
        .decide_action_request("direct", id, true, "operator")
        .unwrap());
}

/// Undo the end of the question `asked`, with its card and its arguments, which
/// the end has cleared.
pub(super) fn reopen(engine: &Engine, asked: &ActionRequestRecord) {
    engine.store().sql_for_test(|conn| {
        conn.execute("DELETE FROM cards_to_close", [])?;
        conn.execute(
            "UPDATE action_requests SET status='pending', scope_outcome=NULL, args_snapshot=?2
             WHERE request_id=?1 AND status='cancelled'",
            (&asked.request_id, asked.args_snapshot.to_string()),
        )
    });
}

fn assert_retired(engine: &Engine, id: &str) {
    let row = engine
        .store()
        .action_request("direct", id)
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "consumed");
    assert_eq!(row.scope_outcome.as_deref(), Some("not_run:target_denied"));
    assert_eq!(engine.retry_waiting_approvals(10), 0);
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn a_deny_added_to_a_pending_call_refuses_the_approval_permanently() {
    let engine = fixture(true, "allow");
    engine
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
    let id = held(&engine, call(&["bob@example.org"]));
    let deny = add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Deny,
        email(TargetScope::Domain, "example.org"),
    );
    assert_eq!(
        engine
            .approve_request("direct", &id, "operator")
            .unwrap_err()
            .reason_code(),
        "target_denied"
    );
    engine.store().revoke_target_rule("direct", &deny).unwrap();
    assert_retired(&engine, &id);
    assert_eq!(
        engine.authorize(call(&["bob@example.org"]).approved_from(&id)),
        Err(Denial::Policy(PolicyDenial::ApprovalConsumed))
    );
}

#[test]
fn answering_a_card_rechecks_the_filed_holder_not_the_decider() {
    use crate::consent_card::{ElicitationCallError, ElicitationRoute};
    struct ExecutionReport;
    impl ElicitationRoute for ExecutionReport {
        fn call_scoped(
            &self,
            _: &CallScope,
            _: &str,
            params: Value,
            _: std::time::Duration,
        ) -> Result<Value, ElicitationCallError> {
            assert_eq!(
                params,
                json!({"elicitation_id":"card", "execution":"approved_not_executed"})
            );
            Ok(Value::Null)
        }
    }

    let engine = fixture(true, "ask_first");
    let scope = agent_scope("agent-a", true);
    let request = call(&["bob@example.org"]).with_scope_attribution_only(scope.clone());
    let id = held(&engine, request.clone());
    assert_eq!(held(&engine, request), id);
    let held_audit: Vec<String> = engine.store().sql_for_test(|conn| conn.prepare(
        "SELECT held_request_id FROM audit_journal WHERE reason_code='action_request_created' AND agent_id='agent-a'"
    )?.query_map([], |row| row.get(0))?.collect());
    assert_eq!(held_audit, vec![id.clone(), id.clone()]);
    engine
        .store()
        .set_action_request_elicitation_id("direct", &id, "card")
        .unwrap();
    let row = engine
        .store()
        .action_request("direct", &id)
        .unwrap()
        .unwrap();
    let answer = json!({"elicitation_id":"card","kind":"consent","args_digest":row.args_hash,
        "preview_digest":preview_digest(&engine, &row),"state":"answered","answered_choice_id":"approve"});
    let deny = add(
        &engine,
        RuleHolder::Agent("agent-a".into()),
        RuleEffect::Deny,
        email(TargetScope::Domain, "example.org"),
    );
    // The rule has ended the question. Open it again: the answer is judged by
    // itself as well.
    reopen(&engine, &row);
    let engine = engine.with_consent_cards(Arc::new(ConsentCards::new(Arc::new(ExecutionReport))));
    assert_eq!(
        engine
            .finish_consent(row, &scope, answer)
            .unwrap_err()
            .reason_code(),
        "target_denied"
    );
    engine.store().revoke_target_rule("direct", &deny).unwrap();
    assert_retired(&engine, &id);
}

#[test]
fn claim_refuses_a_late_deny_without_queueing_the_approval() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let engine = fixture(true, "allow");
    let id = held(&engine, call(&["bob@example.org"]));
    approve(&engine, &id);
    let request = engine
        .store()
        .action_request("direct", &id)
        .unwrap()
        .unwrap();
    let calls = AtomicUsize::new(0);
    let mutation_engine = engine.clone();
    let rule = Arc::new(std::sync::Mutex::new(None));
    let saved_rule = rule.clone();
    let engine = engine.with_dispatch_guard(Arc::new(move |_| {
        // The second guard call is the first dispatch fence, after the
        // approval passed authorization and acquired a reservation.
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            *saved_rule.lock().unwrap() = Some(add(
                &mutation_engine,
                RuleHolder::Module,
                RuleEffect::Deny,
                email(TargetScope::Exact, "bob@example.org"),
            ));
        }
        None
    }));
    let outcome = engine
        .dispatch_approved(request, "operator")
        .result
        .unwrap();
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert_eq!(outcome.retryability, Retryability::Terminal);
    assert!(
        matches!(outcome.outcome, TransportOutcome::NotSent { code, .. } if code == "target_denied")
    );
    engine
        .store()
        .revoke_target_rule("direct", rule.lock().unwrap().as_ref().unwrap())
        .unwrap();
    assert_retired(&engine, &id);
}

#[test]
fn revoked_allow_stops_reserved_dispatch_and_the_next_call_asks() {
    let engine = fixture(true, "allow");
    let rule = add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.org"),
    );
    let reservation = engine.authorize(call(&["bob@example.org"])).unwrap();
    engine.store().revoke_target_rule("direct", &rule).unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::NotSent
    );
    held(&engine, call(&["bob@example.org"]));
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn rule_journal_restore_fences_a_reserved_allow_before_claim() {
    let live = crate::test_scratch::Scratch::database("rule-journal-live");
    let backup = crate::test_scratch::Scratch::database("rule-journal-backup");
    let descriptor = crate::storage::plexus_store_descriptor(live.to_str().unwrap());
    let engine = hash_test_engine_for_descriptor(&descriptor);
    manifest(engine.store(), true);
    set_policy(&engine, "allow");
    engine
        .transport()
        .set_response(crate::MockResponse::Success(json!({"id":"sent"})));
    let rule = add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        email(TargetScope::Exact, "bob@example.org"),
    );
    let reservation = engine.authorize(call(&["bob@example.org"])).unwrap();
    let store = engine.store();
    store
        .insert_connection("other-owner", "connection", "mock", "disabled", &json!({}))
        .unwrap();
    store.sql_for_test(|conn| conn.execute(
        "INSERT INTO reservations (reservation_id, principal, connection_id, action, snapshot_generations, approved_args_hash, schema_hash, expires_at, status, created_at_ms)
         SELECT 'other-reservation', 'other-owner', connection_id, action, snapshot_generations, approved_args_hash, schema_hash, expires_at, status, created_at_ms
         FROM reservations WHERE reservation_id=?1", [&reservation.reservation_id],
    ));
    let generation = |store: &PlexusStore, owner| {
        store
            .connection(owner, "connection")
            .unwrap()
            .unwrap()
            .generation
    };
    let before = generation(store, "direct");
    let other_before = generation(store, "other-owner");
    rusqlite::Connection::open(live.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    store.revoke_target_rule("direct", &rule).unwrap();
    let credentials = engine.credential_source().clone();
    let transport = engine.transport().clone();
    drop(engine);
    std::fs::copy(backup.path(), live.path()).unwrap();
    let restored = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(generation(&restored, "direct"), before + 1);
    assert_eq!(generation(&restored, "other-owner"), other_before);
    assert_eq!(
        restored
            .reservation("direct", &reservation.reservation_id)
            .unwrap()
            .unwrap()
            .status,
        "invalidated"
    );
    assert_eq!(
        restored
            .reservation("other-owner", "other-reservation")
            .unwrap()
            .unwrap()
            .status,
        "reserved"
    );
    let engine = GovernanceEngine::new(Arc::new(restored), credentials, transport);
    assert_eq!(
        engine.revalidate_and_dispatch(&reservation).transmission,
        TransmissionState::NotSent
    );
    assert!(engine.transport().requests().is_empty());
    held(&engine, call(&["bob@example.org"]));
    drop(engine);

    let reopened = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(generation(&reopened, "direct"), before + 1);
    let journal = std::fs::read_to_string(live.with_file_name("rule-revocations.jsonl")).unwrap();
    assert_eq!(
        journal.lines().count(),
        1,
        "replay must not append another revocation"
    );
}

#[test]
fn invalidation_preserves_once_approval_and_another_owners_reservation() {
    let engine = fixture(true, "allow");
    let store = engine.store();
    let id = held(&engine, call(&["bob@example.org"]));
    approve(&engine, &id);
    let approved = call(&["bob@example.org"]).approved_from(&id);
    let before = engine.authorize(approved.clone()).unwrap();
    store
        .insert_connection("other-owner", "connection", "mock", "disabled", &json!({}))
        .unwrap();
    store.sql_for_test(|conn| conn.execute(
        "INSERT INTO reservations (reservation_id, principal, connection_id, action, snapshot_generations, approved_args_hash, schema_hash, expires_at, status, created_at_ms)
         SELECT 'other-reservation', 'other-owner', connection_id, action, snapshot_generations, approved_args_hash, schema_hash, expires_at, status, created_at_ms
         FROM reservations WHERE reservation_id=?1", [&before.reservation_id],
    ));
    add(
        &engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        email(TargetScope::Exact, "other@example.org"),
    );
    assert_eq!(
        store
            .reservation("other-owner", "other-reservation")
            .unwrap()
            .unwrap()
            .status,
        "reserved"
    );
    assert_eq!(
        engine.revalidate_and_dispatch(&before).transmission,
        TransmissionState::NotSent
    );
    let after = engine.authorize(approved).unwrap();
    assert_eq!(
        engine.revalidate_and_dispatch(&after).transmission,
        TransmissionState::Sent
    );
    assert_eq!(store.list_action_requests("direct").unwrap().len(), 1);
    assert_eq!(engine.transport().requests().len(), 1);
}

#[test]
fn rule_read_failure_does_not_fall_back_to_policy_or_consent() {
    let engine = fixture(false, "allow");
    engine.store().sql_for_test(|conn| {
        conn.execute("ALTER TABLE target_rules RENAME TO inaccessible_rules", [])
    });
    assert_eq!(engine.authorize(call(&[])), Err(Denial::StoreFailure));
    set_policy(&engine, "block");
    assert_eq!(
        engine.authorize(call(&[])),
        Err(Denial::Policy(PolicyDenial::Blocked))
    );
    assert!(engine
        .store()
        .list_action_requests("direct")
        .unwrap()
        .is_empty());
}

#[test]
fn approval_rejects_a_different_holder_in_the_same_scope() {
    let engine = fixture(true, "allow");
    let id = held(
        &engine,
        call(&["bob@example.org"]).with_scope_attribution_only(agent_scope("agent-a", false)),
    );
    approve(&engine, &id);
    let other = call(&["bob@example.org"])
        .with_scope_attribution_only(agent_scope("agent-b", false))
        .approved_from(&id);
    assert_eq!(
        engine.authorize(other),
        Err(Denial::Policy(PolicyDenial::ApprovalShapeMismatch))
    );
    let envelope: String = engine.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT offered_rules_json FROM action_requests WHERE request_id=?1",
            [&id],
            |row| row.get(0),
        )
    });
    assert_eq!(
        serde_json::from_str::<Value>(&envelope).unwrap()["holder"],
        json!({"kind":"agent","agent_id":"agent-a"})
    );
}
