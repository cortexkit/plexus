use super::*;
use plexus_core::federated::card::CallerIdentity;
use plexus_core::governance::{AuthorizationRequest, Denial};
use plexus_core::manifest::TargetKind;
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::targets::TargetScope;

pub(crate) const MAIL: &str = "test-mail";
pub(crate) const SEND: &str = "send";
pub(crate) const DRAFT: &str = "draft";
pub(crate) const DESTINATION: &str = "abc@example.com";

#[path = "permissions_rule_samples.rs"]
mod samples;

fn paired_holder() -> RuleHolder {
    RuleHolder::Paired {
        caller: CallerIdentity {
            peer_fingerprint: "test-peer".into(),
            pairing_id: "test-pairing".into(),
            peer_class: "computer".into(),
            claim_kind: "none".into(),
            canonical_claim_identity: "".into(),
        },
        selector: SEND.into(),
    }
}

pub(crate) fn seed_mail(store: &PlexusStore, owner: &str) {
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"test_mail", "name":"Test Mail", "description":"Test connector",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":"https://example.invalid/mcp"}, "auth":{"mode":"none"},
        "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":["to"]},
        "actions_baseline":[
            {"name":SEND, "risk":"write", "words":{"to":"send mail to","does":"sends mail"},
             "input_schema":{"type":"object","properties":{"to":{"type":"string"}}, "required":["to"]},
             "targets":[{"kind":"email","pointer":"/to"}]},
            {"name":DRAFT, "risk":"write", "input_schema":{"type":"object"}}
        ],
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga"
    })).unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    store
        .insert_connection(
            owner,
            MAIL,
            "test_mail",
            "active",
            &json!({"write_enabling":["to"]}),
        )
        .unwrap();
    store
        .seed_catalog_from_manifest(owner, MAIL, "test_mail")
        .unwrap();
}

fn email(scope: TargetScope, value: &str) -> RuleTarget {
    RuleTarget::Target {
        kind: TargetKind::Email,
        scope,
        value: value.into(),
    }
}

pub(crate) fn add(
    store: &PlexusStore,
    owner: &str,
    holder: RuleHolder,
    target: RuleTarget,
    effect: RuleEffect,
    made_by: RuleOrigin,
) -> String {
    let action = if target == RuleTarget::Action {
        DRAFT
    } else {
        SEND
    };
    match store
        .add_target_rule(
            owner,
            MAIL,
            &NewTargetRule {
                holder,
                action: action.into(),
                target,
                effect,
                made_by,
            },
        )
        .unwrap()
    {
        AddRuleOutcome::Applied(id) => id,
        result => panic!("expected a new rule: {result:?}"),
    }
}

pub(crate) fn exact_allow(store: &PlexusStore, owner: &str) -> String {
    add(
        store,
        owner,
        RuleHolder::Agent("agent-a".into()),
        email(TargetScope::Exact, DESTINATION),
        RuleEffect::Allow,
        RuleOrigin::Card("card-42".into()),
    )
}

fn rule_ids(rows: &Value) -> BTreeSet<&str> {
    rows.as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str().filter(|id| id.starts_with("plxr_")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_each_live_operator_rule_and_omits_foreign_and_revoked_rules() {
    let f = fixture();
    seed_mail(&f.store, "direct");
    seed_mail(&f.store, "reserved:cingulate");
    let agent = exact_allow(&f.store, "direct");
    let foreign = exact_allow(&f.store, "reserved:cingulate");
    let deleted = add(
        &f.store,
        "direct",
        RuleHolder::AnyLocal,
        email(TargetScope::Exact, "deleted@example.com"),
        RuleEffect::Deny,
        RuleOrigin::App,
    );
    f.store.revoke_target_rule("direct", &deleted).unwrap();
    let module = add(
        &f.store,
        "direct",
        RuleHolder::Module,
        email(TargetScope::Exact, "module@example.com"),
        RuleEffect::Allow,
        RuleOrigin::Migration,
    );
    let paired = add(
        &f.store,
        "direct",
        paired_holder(),
        email(TargetScope::Exact, "paired@example.com"),
        RuleEffect::Allow,
        RuleOrigin::Card("card-paired".into()),
    );
    let any = add(
        &f.store,
        "direct",
        RuleHolder::AnyLocal,
        email(TargetScope::Domain, "example.com"),
        RuleEffect::Deny,
        RuleOrigin::App,
    );

    let rows = list(&f.state, json!({})).await;
    assert_eq!(
        rule_ids(&rows),
        BTreeSet::from([
            agent.as_str(),
            module.as_str(),
            any.as_str(),
            paired.as_str()
        ])
    );
    let via_direct = route_call(
        &f.state,
        Principal::Direct,
        CallMode::Classic,
        json!({"method":"permissions.list"}),
    )
    .await;
    assert_eq!(rows, via_direct["result"]["grants"]);
    assert_eq!(
        revoke(&f.state, &foreign).await,
        json!({"result":{"outcome":"not_found"}})
    );
    assert_eq!(
        f.store
            .list_target_rules("reserved:cingulate", None)
            .unwrap()[0]
            .rule_id,
        foreign
    );
    for (id, kind, effect, card) in [
        (&agent, "agent", None, Some("card-42")),
        (&module, "module", None, None),
        (&any, "any", Some("deny"), None),
        (&paired, "federated", None, Some("card-paired")),
    ] {
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id.as_str())
            .unwrap();
        assert_eq!(row["module"], "plexus");
        assert_eq!(row["holder"]["kind"], kind);
        assert_eq!(row.get("effect"), effect.map(Value::from).as_ref());
        assert!(
            row.get("origin").is_none(),
            "origin is not a permissions/v1 field"
        );
        assert_eq!(row.get("card_ref").and_then(Value::as_str), card);
        assert!(row["granted_at_ms"].is_i64());
        assert_eq!(row["scope"], "target_rule");
        assert_eq!(row["subject_label"], "Test Mail: Send mail");
        if kind == "federated" {
            assert_eq!(row["holder"]["label"], "a paired computer");
            assert_eq!(row["holder"]["pairing_id"], "test-pairing");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_filter_keeps_only_the_requested_agent_and_any_alfonso() {
    let f = fixture();
    seed_mail(&f.store, "direct");
    let agent = exact_allow(&f.store, "direct");
    let other_agent = add(
        &f.store,
        "direct",
        RuleHolder::Agent("agent-b".into()),
        RuleTarget::Action,
        RuleEffect::Allow,
        RuleOrigin::App,
    );
    let any = add(
        &f.store,
        "direct",
        RuleHolder::AnyLocal,
        email(TargetScope::Domain, "example.com"),
        RuleEffect::Allow,
        RuleOrigin::App,
    );
    add(
        &f.store,
        "direct",
        RuleHolder::Module,
        RuleTarget::Action,
        RuleEffect::Deny,
        RuleOrigin::App,
    );
    add(
        &f.store,
        "direct",
        paired_holder(),
        email(TargetScope::Exact, "paired@example.com"),
        RuleEffect::Allow,
        RuleOrigin::App,
    );
    assert_eq!(
        rule_ids(&list(&f.state, json!({"agent_id":"agent-a"})).await),
        BTreeSet::from([agent.as_str(), any.as_str()])
    );
    assert_eq!(
        rule_ids(&list(&f.state, json!({"agent_id":"agent-b"})).await),
        BTreeSet::from([other_agent.as_str(), any.as_str()])
    );
    assert_eq!(
        rule_ids(&list(&f.state, json!({"agent_id":"agent-c"})).await),
        BTreeSet::from([any.as_str()])
    );
}

/// The page takes a plugin's logo from its full name in the Catalog. A connection that somebody
/// made by hand has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_row_about_a_plugin_names_it() {
    use crate::fleet_guard::tests::{install_version, plugin_at, PACKAGE};
    let f = fixture();
    seed_mail(&f.store, "direct");
    let by_hand = exact_allow(&f.store, "direct");
    let plugin = plugin_at("1.0.0", "https://notes.example.com/mcp");
    let digest = plugin.manifest_sha256.clone();
    install_version(&f.store, plugin);
    f.store
        .grant_catalog_plugin_access("agent-a", PACKAGE, &digest, "direct")
        .unwrap();
    let install = f.store.catalog_plugin_installs().unwrap().remove(0);
    let AddRuleOutcome::Applied(deny) = f
        .store
        .add_target_rule(
            "direct",
            &install.connection_id,
            &NewTargetRule {
                holder: RuleHolder::Agent("agent-a".into()),
                action: "*".into(),
                target: RuleTarget::Action,
                effect: RuleEffect::Deny,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap()
    else {
        panic!("expected a new rule")
    };
    let listed = list(&f.state, json!({"agent_id":"agent-a"})).await;
    let rows = listed.as_array().unwrap();
    let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
    let access = rows
        .iter()
        .find(|row| row["scope"] == "plugin_access")
        .unwrap();
    assert_eq!(access["plugin"]["id"], PACKAGE);
    assert_eq!(access["plugin"]["name"], access["subject_label"]);
    assert_eq!(row(&deny)["plugin"], access["plugin"]);
    assert!(row(&by_hand).get("plugin").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_revoke_is_idempotent_and_audits_the_calling_route() {
    let f = fixture();
    seed_mail(&f.store, "direct");
    let id = exact_allow(&f.store, "direct");
    let generation = || {
        f.store
            .connection("direct", MAIL)
            .unwrap()
            .unwrap()
            .generation
    };
    let initial = generation();
    let revoked = json!({"result":{"outcome":"revoked"}});
    assert_eq!(revoke(&f.state, &id).await, revoked);
    assert_eq!(generation(), initial + 1);
    assert_eq!(revoke(&f.state, &id).await, revoked);
    assert_eq!(
        generation(),
        initial + 1,
        "a retry must not bump generation twice"
    );
    assert_eq!(
        revoke(&f.state, "plxr_unknown").await,
        json!({"result":{"outcome":"not_found"}})
    );
    assert!(!rule_ids(&list(&f.state, json!({})).await).contains(id.as_str()));
    let audit = f.store.list_audit("direct").unwrap();
    let rows = audit
        .iter()
        .filter(|row| row.action.as_deref() == Some("rule_revoke"))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .map(|row| row.reason_code.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["applied", "unchanged"])
    );
    for row in rows {
        assert_eq!(row.acting_principal, "reserved:cingulate");
        assert_eq!(row.gate.as_deref(), Some("ceremony"));
    }
    let journal = f.scratch.path().with_file_name("rule-revocations.jsonl");
    let bytes = std::fs::read_to_string(journal).unwrap();
    assert_eq!(bytes.lines().count(), 1);
    let event: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(event["rule_id"], id);
}

#[tokio::test]
async fn direct_rule_revoke_confirms_once_and_retry_preserves_the_existing_reply() {
    let f = fixture();
    seed_mail(&f.store, "direct");
    let id = exact_allow(&f.store, "direct");
    for expect_prompt in [true, false] {
        let reply = route_call_with_confirmation(
            &f.state,
            Principal::Direct,
            CallMode::Classic,
            json!({"method":"permissions.revoke","params":{"id":id}}),
            expect_prompt,
        )
        .await;
        assert_eq!(reply, json!({"result":{"outcome":"revoked"}}));
        assert!(!rule_ids(&list(&f.state, json!({})).await).contains(id.as_str()));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_live_allow_invalidates_its_reservation_and_the_next_send_asks() {
    let f = fixture();
    seed_mail(&f.store, "direct");
    f.store
        .set_policy("direct", MAIL, SEND, "ask_first", None)
        .unwrap();
    assert!(f
        .store
        .set_connection_filters("direct", MAIL, &json!({"write_enabling":["to"]}))
        .unwrap());
    f.store
        .insert_grant(&GrantInput {
            grant_id: "local-send".into(),
            principal: "direct".into(),
            connection_id: MAIL.into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "write".into(),
            action_selectors: vec![SEND.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let id = exact_allow(&f.store, "direct");
    let request = AuthorizationRequest::new("direct", MAIL, SEND, json!({"to":DESTINATION}))
        .with_scope_attribution_only(CallScope {
            owner: "reserved:prefrontal".into(),
            scope_ref: "local-head".into(),
            scope_epoch: 1,
            kind: Some("head".into()),
            parent: None,
            parent_state: None,
            agent_id: Some("agent-a".into()),
            flow_id: None,
            delegates: false,
            owner_authorized: true,
        });
    let engine = &f.state.runtime.engine;
    let reservation = engine
        .authorize(request.clone())
        .expect("the live allow rule covers the send");
    let status = || {
        f.store
            .reservation("direct", &reservation.reservation_id)
            .unwrap()
            .unwrap()
            .status
    };
    assert_eq!(status(), "reserved");
    let _reply = revoke(&f.state, &id).await;
    let next = engine.authorize(request);
    assert!(
        matches!(next, Err(Denial::ActionRequestCreated { .. })),
        "the next send must ask: {next:?}"
    );
    assert_eq!(status(), "invalidated");
    engine.revalidate_and_dispatch(&reservation);
    assert!(
        f.transport.requests().is_empty(),
        "the invalidated reservation must not send"
    );
}
