use super::*;
use crate::consent_card::{ElicitationCallError, ElicitationRoute, CONSENT_REQUEST};
use crate::scope::{ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use std::sync::Mutex;
use std::time::Duration;

#[path = "service_question_tests.rs"]
mod service_question_tests;

#[derive(Default)]
struct Cards(Mutex<Vec<Value>>);

struct LiveScope;

impl ScopeReader for LiveScope {
    fn describe(&self, _: &str, scope_ref: &str) -> Result<ScopeDescription, ScopeReadError> {
        let scope = agent_scope(
            if scope_ref == "second" {
                "agent-b"
            } else {
                "agent-a"
            },
            true,
        );
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(scope),
        })
    }
}

impl ElicitationRoute for Cards {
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
        if operation == CONSENT_REQUEST {
            let id = params["requester_ref"].as_str().unwrap().to_owned();
            self.0.lock().unwrap().push(params);
            Ok(json!({"elicitation_id":format!("card-{id}")}))
        } else {
            Ok(Value::Null)
        }
    }
}

fn setup(targeted: bool) -> (Engine, Arc<Cards>) {
    let cards = Arc::new(Cards::default());
    let engine = fixture(targeted, "ask_first")
        .with_scope_reader(Arc::new(LiveScope))
        .with_consent_cards(Arc::new(ConsentCards::new(cards.clone())));
    (engine, cards)
}

fn agent_call(targets: &[&str]) -> AuthorizationRequest {
    call(targets).with_scope_attribution_only(agent_scope("agent-a", true))
}

fn last_card(cards: &Cards) -> Value {
    cards.0.lock().unwrap().last().unwrap().clone()
}

fn option_ids(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect()
}

fn generation(engine: &Engine) -> i64 {
    engine
        .store()
        .connection("direct", "connection")
        .unwrap()
        .unwrap()
        .generation
}

fn request_row(engine: &Engine, id: &str) -> ActionRequestRecord {
    engine
        .store()
        .action_request("direct", id)
        .unwrap()
        .unwrap()
}

fn answer(
    engine: &Engine,
    row: ActionRequestRecord,
    choice: &str,
) -> Result<DispatchOutcome, Denial> {
    let answer = json!({"elicitation_id":row.elicitation_id,"kind":"consent",
        "args_digest":row.args_hash,"preview_digest":preview_digest(engine, &row),
        "state":"answered","answered_choice_id":choice});
    engine.finish_consent(row, &agent_scope("agent-a", false), answer)
}

fn rules(engine: &Engine) -> Vec<crate::storage::target_rules::TargetRule> {
    engine
        .store()
        .list_target_rules("direct", Some("connection"))
        .unwrap()
}

#[test]
fn target_schema_authorization_refuses_unreviewed_active_rows() {
    let (engine, cards) = setup(true);
    let store = engine.store();
    let call = agent_call(&["bob@example.com"]);
    let schemas = [
        (json!({"type":"object","additionalProperties":true}), false),
        (
            json!({"type":"object","properties":{"agent_id":{"type":"string"}}}),
            false,
        ),
        (
            json!({"type":"object","properties":{
            "repo":{"type":"array","items":{"type":"string"}}, "agent_id":{"type":"string"}
        },"required":["repo"]}),
            true,
        ),
    ];
    for (schema, valid) in schemas {
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_actions SET schema_json=?1, schema_hash=?2 WHERE name='write_item'",
                (schema.to_string(), jcs::jcs_sha256(&schema).unwrap()),
            )?;
            Ok(())
        });
        if valid {
            held(&engine, call.clone());
        } else {
            assert_eq!(
                engine.authorize(call.clone()),
                Err(Denial::Catalog(CatalogDenial::Quarantined)),
                "must reject unverified target schema {schema}"
            );
            assert!(cards.0.lock().unwrap().is_empty());
            assert_eq!(
                store
                    .catalog_action("direct", "connection", "write_item")
                    .unwrap()
                    .unwrap()
                    .status,
                "active"
            );
        }
    }
    assert_eq!(cards.0.lock().unwrap().len(), 1);
    assert!(engine.transport().requests().is_empty());
    let refused: i64 = store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM audit_journal WHERE reason_code='recipient_schema_requires_review'",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(refused, 2);
}

#[test]
fn card_option_ids_effects_labels_and_complete_preview() {
    let (engine, cards) = setup(true);
    let address = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(61),
        "d".repeat(62)
    );
    assert_eq!(address.len(), 254);
    held(&engine, agent_call(&[&address]));
    let body = last_card(&cards);
    assert_eq!(
        option_ids(&body),
        ["approve", "always_exact", "always_scope", "deny"]
    );
    assert_eq!(body["options"][0]["label"], "Allow once");
    assert_eq!(body["options"][3]["label"], "Don't allow");
    for option in &body["options"].as_array().unwrap()[..3] {
        assert_eq!(option["effect"], "grant");
        let label = option["label"].as_str().unwrap();
        assert!((1..=200).contains(&label.chars().count()));
        assert!(!label.chars().any(char::is_control));
    }
    assert!(body["options"][1]["label"].as_str().unwrap().ends_with('…'));
    assert!(body["transient_preview"]["text"]
        .as_str()
        .unwrap()
        .contains(&address));
    held(
        &engine,
        agent_call(&[
            "x@mail.yahoo.com",
            "X@mail.yahoo.com",
            "b@example.com",
            "c@bbc.com",
        ]),
    );
    let body = last_card(&cards);
    assert_eq!(option_ids(&body), ["approve", "always_exact", "deny"]);
    assert!(body["options"][1]["label"]
        .as_str()
        .unwrap()
        .ends_with("these 3 addresses"));
    held(&engine, agent_call(&["x@gmail.com"]));
    assert_eq!(
        option_ids(&last_card(&cards)),
        ["approve", "always_exact", "deny"]
    );

    let (engine, cards) = setup(false);
    held(&engine, agent_call(&[]));
    let body = last_card(&cards);
    assert_eq!(option_ids(&body), ["approve", "always_action", "deny"]);
    assert_eq!(
        body["options"][1]["label"],
        "Always allow this Fonso to use this tool"
    );
    let mut scope = agent_scope("agent-a", false);
    scope.owner = "reserved:prefrontal".into();
    scope.kind = Some("worker".into());
    scope.parent = Some("reserved:prefrontal/head@1".into());
    scope.agent_id = None;
    held(&engine, call(&[]).with_scope_attribution_only(scope));
    assert_eq!(option_ids(&last_card(&cards)), ["approve", "deny"]);
}

/// The service marks such a tool as destructive, and it still runs under write
/// risk. The person has to read what the label says, not "Changes data".
#[test]
fn a_card_says_what_the_label_of_a_tool_says() {
    let (engine, cards) = setup(false);
    for (label, prompt, effect) in [
        (
            "write",
            "This tool changes data in Mail fixture.",
            "Changes data",
        ),
        (
            "unclassified",
            "Mail fixture doesn't say whether this tool changes data.",
            "Not known",
        ),
        (
            "destructive",
            "This tool can delete or overwrite data in Mail fixture. That can't always be undone.",
            "Can delete data",
        ),
    ] {
        engine.store().sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_actions SET tool_label=?1, ask_first=1 WHERE name='write_item'",
                [label],
            )?;
            Ok(())
        });
        let id = held(&engine, agent_call(&[label]));
        let card = last_card(&cards);
        assert!(card["prompt"].as_str().unwrap().ends_with(prompt), "{card}");
        assert_eq!(card["facts"][1], json!({"label":"Effect","value":effect}));
        assert_eq!(card["material_damage"], true);
        // Only the words follow the label: grants and limits go by the risk.
        let action = engine
            .store()
            .catalog_action("direct", "connection", "write_item")
            .unwrap()
            .unwrap();
        assert_eq!(action.risk, "write");
        assert_eq!(request_row(&engine, &id).status, "pending");
    }
}

#[test]
fn scope_answer_commits_one_agent_rule_before_dispatch() {
    let (engine, cards) = setup(true);
    let id = held(&engine, agent_call(&["bob@example.com"]));
    let row = request_row(&engine, &id);
    assert_eq!(
        last_card(&cards)["options"][2]["label"],
        "Always allow this Fonso to send to anyone at example.com"
    );
    let before = generation(&engine);
    assert_eq!(
        answer(&engine, row.clone(), "always_scope")
            .unwrap()
            .transmission,
        TransmissionState::Sent
    );
    assert_eq!(generation(&engine), before + 1);
    assert_eq!(engine.transport().requests().len(), 1);
    let recorded = rules(&engine);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].rule.holder, RuleHolder::Agent("agent-a".into()));
    assert_eq!(
        recorded[0].rule.target,
        email(TargetScope::Domain, "example.com")
    );
    assert_eq!(
        recorded[0].rule.made_by,
        RuleOrigin::Card(row.elicitation_id.clone().unwrap())
    );
    assert!(answer(&engine, row, "always_scope").is_err());
    assert_eq!(rules(&engine).len(), 1);
    assert_eq!(generation(&engine), before + 1);
    assert_eq!(engine.transport().requests().len(), 1);
    let reservation = engine
        .authorize(agent_call(&["alice@example.com"]))
        .unwrap();
    engine.dispatch_checked(&reservation);
    assert_eq!(engine.transport().requests().len(), 2);
    assert_eq!(cards.0.lock().unwrap().len(), 1);
}

#[test]
fn refresh_replays_only_the_exact_targets_offered_at_filing() {
    let (engine, cards) = setup(true);
    let covered = add(
        &engine,
        RuleHolder::Agent("agent-a".into()),
        RuleEffect::Allow,
        email(TargetScope::Exact, "alice@example.com"),
    );
    let call = agent_call(&["alice@example.com", "bob@example.com", "carl@bbc.com"]);
    let id = held(&engine, call.clone());
    let filed = last_card(&cards)["options"].clone();
    assert!(filed[1]["label"]
        .as_str()
        .unwrap()
        .ends_with("these 2 addresses"));
    engine
        .store()
        .revoke_target_rule("direct", &covered)
        .unwrap();
    assert_eq!(held(&engine, call), id);
    assert_eq!(last_card(&cards)["options"], filed);
    answer(&engine, request_row(&engine, &id), "always_exact").unwrap();
    let values: std::collections::BTreeSet<_> = rules(&engine)
        .into_iter()
        .map(|rule| rule.rule.target)
        .map(|target| match target {
            RuleTarget::Target { value, .. } => value,
            _ => panic!("expected a target"),
        })
        .collect();
    assert_eq!(
        values,
        ["bob@example.com".to_owned(), "carl@bbc.com".to_owned()].into()
    );
    assert_eq!(engine.transport().requests().len(), 1);
}

#[test]
fn deny_fence_checks_live_rules_before_inserting_exact_allows() {
    let (engine, _) = setup(true);
    let id = held(&engine, agent_call(&["bob@example.com"]));
    let asked = request_row(&engine, &id);
    let rule_id = add(
        &engine,
        RuleHolder::Agent("agent-a".into()),
        RuleEffect::Deny,
        email(TargetScope::Domain, "example.com"),
    );
    // The rule has ended the question. Open it again, as if the answer had
    // been faster, because the fence has to hold by itself.
    assert_eq!(request_row(&engine, &id).status, "cancelled");
    reopen(&engine, &asked);
    let before = generation(&engine);
    let refusal = answer(&engine, request_row(&engine, &id), "always_exact").unwrap_err();
    assert_eq!(refusal.reason_code(), "target_denied");
    assert_eq!(generation(&engine), before);
    assert_eq!(rules(&engine).len(), 1);
    assert_retired(&engine, &id);
    let audited: (String, String) = engine.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT rule_id, held_request_id FROM audit_journal WHERE reason_code='target_denied'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    });
    assert_eq!(audited, (rule_id, id));
}

#[test]
fn stale_declaration_does_not_reuse_or_grant_but_can_be_declined() {
    let (engine, _) = setup(true);
    let keyed = agent_call(&["bob@example.com"]).with_call_key("original");
    let id = held(&engine, keyed.clone());
    let unkeyed = agent_call(&["bob@example.com"]);
    let other = held(&engine, unkeyed.clone());
    manifest(engine.store(), false);
    let before = generation(&engine);
    assert_ne!(held(&engine, unkeyed), other);
    assert!(matches!(
        engine.authorize(keyed),
        Err(Denial::Policy(PolicyDenial::CallKeyReused))
    ));
    let refusal = answer(&engine, request_row(&engine, &id), "approve").unwrap_err();
    assert_eq!(refusal.reason_code(), "target_declaration_changed");
    assert_eq!(request_row(&engine, &id).status, "consumed");
    assert!(engine.transport().requests().is_empty());
    let refusal = answer(&engine, request_row(&engine, &other), "deny").unwrap_err();
    assert_eq!(refusal.reason_code(), "consent_denied");
    assert_eq!(request_row(&engine, &other).status, "denied");
    assert_eq!(generation(&engine), before);
    assert!(rules(&engine).is_empty());
}

#[test]
fn unoffered_choice_cannot_settle_or_create_a_rule() {
    let (engine, _) = setup(true);
    let id = held(&engine, agent_call(&["bob@gmail.com"]));
    assert!(answer(&engine, request_row(&engine, &id), "always_scope").is_err());
    assert_eq!(request_row(&engine, &id).status, "pending");
    assert!(rules(&engine).is_empty());
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn mixed_kinds_have_no_scope_and_words_are_part_of_the_declaration() {
    let (engine, cards) = setup(true);
    let mixed = |baseline: &mut Value| {
        baseline["input_schema"]["properties"]["agent_id"] = json!({"type":"string"});
        baseline["targets"]
            .as_array_mut()
            .unwrap()
            .push(json!({"pointer":"/agent_id","kind":"web.host"}));
    };
    manifest_with(engine.store(), true, "Mail fixture", mixed);
    let mut call = agent_call(&["bob@example.com"]);
    call.args["agent_id"] = json!("https://www.example.com/path");
    let id = held(&engine, call);
    let body = last_card(&cards);
    assert_eq!(option_ids(&body), ["approve", "always_exact", "deny"]);
    assert!(body["options"][1]["label"]
        .as_str()
        .unwrap()
        .ends_with("these 2 destinations"));
    let filed = request_row(&engine, &id);
    let payload: Value = engine.store().sql_for_test(|conn| {
        let json: String = conn.query_row(
            "SELECT offered_rules_json FROM action_requests WHERE request_id=?1",
            [&id],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&json).unwrap())
    });
    assert!(payload["declaration_hash"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(
        payload["choices"]["always_exact"][0],
        json!({"owner":"direct","connection":"connection","action":"write_item",
        "holder":{"kind":"agent","agent_id":"agent-a"},"type":"target","kind":"email","scope":"exact","value":"bob@example.com"})
    );
    assert_eq!(
        payload["choices"]["always_exact"][1]["value"],
        "www.example.com"
    );
    manifest_with(engine.store(), true, "Mail fixture", |baseline| {
        mixed(baseline);
        baseline["words"]["does"] = json!("reaches destinations");
    });
    assert_eq!(
        answer(&engine, filed, "always_exact")
            .unwrap_err()
            .reason_code(),
        "target_declaration_changed"
    );
    assert!(rules(&engine).is_empty());
}

#[test]
fn targetless_fallback_quotes_and_cleans_the_vendor_name() {
    let (engine, cards) = setup(false);
    manifest_with(engine.store(), false, "Mail\nFixture\u{202e}", |_| {});
    held(&engine, agent_call(&[]));
    let card = last_card(&cards);
    assert_eq!(card["target"]["label"], "Mail Fixture");
    assert_eq!(
        card["facts"][0]["value"],
        "use “Mail Fixture” for Write item"
    );
    for label in [
        card["title"].as_str().unwrap(),
        card["facts"][0]["value"].as_str().unwrap(),
    ] {
        assert!(!label.contains(['\n', '\u{202e}']));
    }
}

#[test]
fn browser_host_scope_names_the_registered_domain_and_its_subdomains() {
    let (engine, cards) = setup(true);
    manifest_with(engine.store(), true, "Browser fixture", |baseline| {
        baseline["targets"][0]["kind"] = json!("web.host");
        baseline["words"] = json!({"to":"navigate to", "does":"navigates"});
    });
    held(&engine, agent_call(&["https://www.example.com/x"]));
    let body = last_card(&cards);
    assert_eq!(
        option_ids(&body),
        ["approve", "always_exact", "always_scope", "deny"]
    );
    assert_eq!(
        body["options"][2]["label"],
        "Always allow this Fonso to navigate to example.com and its subdomains"
    );
    held(&engine, agent_call(&["https://localhost/x"]));
    assert_eq!(
        option_ids(&last_card(&cards)),
        ["approve", "always_exact", "deny"]
    );
}

#[test]
fn fleet_name_is_cleaned_and_used_without_changing_the_holder() {
    let cards = Arc::new(Cards::default());
    let consent = ConsentCards::new(cards.clone()).with_fleet_labels(|ids| {
        assert_eq!(ids, ["agent-a"]);
        [("agent-a".into(), "ALF\nWriter\u{202e}".into())].into()
    });
    let engine = fixture(false, "ask_first")
        .with_scope_reader(Arc::new(LiveScope))
        .with_consent_cards(Arc::new(consent));
    let id = held(&engine, agent_call(&[]));
    let card = last_card(&cards);
    assert_eq!(
        card["options"][1]["label"],
        "Always allow ALF Writer to use this tool"
    );
    let send = answer(&engine, request_row(&engine, &id), "always_action").unwrap();
    assert_eq!(send.transmission, TransmissionState::Sent);
    let recorded = rules(&engine);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].rule.holder, RuleHolder::Agent("agent-a".into()));
    assert_eq!(recorded[0].rule.target, RuleTarget::Action);
    // A list has to say which Fonso it means, so only cards say "this Fonso".
    assert_eq!(
        RuleHolder::Agent("agent-a".into())
            .local_label(None)
            .as_deref(),
        Some("a Fonso (agent-a)")
    );
    assert_eq!(
        RuleHolder::AnyLocal.local_label(None).as_deref(),
        Some("any Fonso")
    );
    assert_eq!(
        RuleHolder::Module.local_label(None).as_deref(),
        Some("calls made without a Fonso")
    );
}

#[test]
fn new_public_mail_policy_stales_an_offer_but_not_an_existing_rule() {
    let (engine, _) = setup(true);
    let id = held(&engine, agent_call(&["bob@gmail.com"]));
    let rule_id = add(
        &engine,
        RuleHolder::Agent("agent-b".into()),
        RuleEffect::Allow,
        email(TargetScope::Domain, "example.com"),
    );
    // Simulate a public-mail list update by planting a gmail.com domain rule
    // and an offer that predates the domain's exclusion.
    engine.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE target_rules SET value='gmail.com' WHERE rule_id=?1",
            [&rule_id],
        )?;
        let saved: String = conn.query_row(
            "SELECT offered_rules_json FROM action_requests WHERE request_id=?1",
            [&id],
            |row| row.get(0),
        )?;
        let mut offer: Value = serde_json::from_str(&saved).unwrap();
        let mut old_scope = offer["choices"]["always_exact"][0].clone();
        old_scope["scope"] = json!("domain");
        old_scope["value"] = json!("gmail.com");
        offer["choices"]["always_scope"] = json!([old_scope]);
        conn.execute(
            "UPDATE action_requests SET offered_rules_json=?2 WHERE request_id=?1",
            (&id, offer.to_string()),
        )?;
        Ok(())
    });
    let before = generation(&engine);
    assert_eq!(
        answer(&engine, request_row(&engine, &id), "always_scope")
            .unwrap_err()
            .reason_code(),
        "target_declaration_changed"
    );
    assert_eq!(generation(&engine), before);
    assert_eq!(rules(&engine).len(), 1);
    assert!(engine.transport().requests().is_empty());
    let mut scope = agent_scope("agent-b", true);
    scope.scope_ref = "second".into();
    let reservation = engine
        .authorize(call(&["other@gmail.com"]).with_scope_attribution_only(scope))
        .unwrap();
    engine.dispatch_checked(&reservation);
    assert_eq!(engine.transport().requests().len(), 1);
}

#[test]
fn answers_do_not_write_rules_after_cancellation_expiry_or_shape_change() {
    for change in [
        "status='cancelled'",
        "expires_at=1",
        "schema_hash='sha256:replaced'",
        "args_hash='sha256:replaced'",
        "args_snapshot='{}'",
    ] {
        let (engine, _) = setup(true);
        let id = held(&engine, agent_call(&["bob@example.com"]));
        let filed = request_row(&engine, &id);
        engine.store().sql_for_test(|conn| {
            conn.execute(
                &format!("UPDATE action_requests SET {change} WHERE request_id=?1"),
                [&id],
            )
        });
        let before = generation(&engine);
        let refusal = answer(&engine, filed, "always_exact").unwrap_err();
        assert_eq!(
            refusal.reason_code(),
            match change {
                "status='cancelled'" => "approval_withdrawn",
                "expires_at=1" => "approval_expired",
                _ => "approval_shape_mismatch",
            }
        );
        assert_eq!(generation(&engine), before);
        assert!(rules(&engine).is_empty());
        assert!(engine.transport().requests().is_empty());
    }
}

#[test]
fn rule_audit_failure_rolls_back_the_grant_and_the_approval() {
    let (engine, _) = setup(true);
    let id = held(&engine, agent_call(&["bob@example.com"]));
    let filed = request_row(&engine, &id);
    engine.store().sql_for_test(|conn| conn.execute_batch(
        "CREATE TRIGGER refuse_rule_audit BEFORE INSERT ON audit_journal WHEN NEW.action='rule_add' AND NEW.gate='ceremony'
         BEGIN SELECT RAISE(ABORT,'rule audit unavailable'); END;",
    ));
    let before = generation(&engine);
    assert_eq!(
        answer(&engine, filed.clone(), "always_scope")
            .unwrap_err()
            .reason_code(),
        "store_failure"
    );
    assert_eq!(request_row(&engine, &id).status, "pending");
    assert!(rules(&engine).is_empty());
    assert_eq!(generation(&engine), before);
    assert!(engine.transport().requests().is_empty());
    engine
        .store()
        .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER refuse_rule_audit;"));
    assert_eq!(
        answer(&engine, filed, "always_scope").unwrap().transmission,
        TransmissionState::Sent
    );
}

#[test]
fn corrupt_offer_is_a_store_failure_on_refresh_and_answer() {
    let (engine, cards) = setup(true);
    let call = agent_call(&["bob@example.com"]);
    let id = held(&engine, call.clone());
    let filed = request_row(&engine, &id);
    engine.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE action_requests SET offered_rules_json='{' WHERE request_id=?1",
            [&id],
        )
    });
    assert_eq!(engine.authorize(call), Err(Denial::StoreFailure));
    assert_eq!(
        answer(&engine, filed, "always_scope")
            .unwrap_err()
            .reason_code(),
        "store_failure"
    );
    assert_eq!(cards.0.lock().unwrap().len(), 1);
    assert!(rules(&engine).is_empty());
    assert!(engine.transport().requests().is_empty());
}

/// Approvals that no longer knows a card: it takes every new one and refuses
/// each question about one with `0`.
struct Forgetful(&'static str, Cards);

impl ElicitationRoute for Forgetful {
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
        match operation {
            CONSENT_REQUEST => {
                let mut filed = self.1 .0.lock().unwrap();
                filed.push(params);
                Ok(json!({"elicitation_id": format!("card-{}", filed.len())}))
            }
            crate::consent_card::CONSENT_GET => Err(ElicitationCallError::Refused {
                code: self.0.into(),
                message: "test".into(),
            }),
            _ => Ok(
                json!({"elicitation_id": params["elicitation_id"], "kind": "consent",
                "args_digest": last_card(&self.1)["args_digest"], "state": "pending",
                "detached": true}),
            ),
        }
    }
}

/// After Approvals went back to an older database, it answers `not_owner` for a
/// card that it filed since. The same call then gets a new card instead of
/// failing until the old one would have run out.
#[test]
fn a_call_whose_card_approvals_has_forgotten_gets_a_new_one() {
    for (code, cards) in [
        ("elicitation_not_found", 2),
        ("elicitation_not_owner", 2),
        ("elicitation_storage_failed", 1),
    ] {
        let route = Arc::new(Forgetful(code, Cards::default()));
        let engine = fixture(false, "ask_first")
            .with_scope_reader(Arc::new(LiveScope))
            .with_consent_cards(Arc::new(ConsentCards::new(route.clone())));
        let send = || {
            engine
                .invoke_held(
                    agent_call(&[]),
                    std::time::Instant::now() + Duration::from_secs(2),
                )
                .unwrap_err()
        };
        assert!(matches!(send(), Denial::AccessPending { .. }), "{code}");
        let second = send();
        assert_eq!(
            matches!(second, Denial::AccessPending { .. }),
            cards == 2,
            "{code}: {second:?}"
        );
        assert_eq!(route.1 .0.lock().unwrap().len(), cards, "{code}");
    }
}
