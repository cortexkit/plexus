use super::*;
use plexus_core::manifest::TargetKind;
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::targets::TargetScope;

fn add_rule(
    store: &PlexusStore,
    owner: &str,
    connection: &str,
    action: &str,
    holder: RuleHolder,
    target: RuleTarget,
) -> String {
    match store
        .add_target_rule(
            owner,
            connection,
            &NewTargetRule {
                holder,
                action: action.into(),
                target,
                effect: RuleEffect::Deny,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap()
    {
        AddRuleOutcome::Applied(id) => id,
        outcome => panic!("expected a new rule: {outcome:?}"),
    }
}

fn email(value: &str) -> RuleTarget {
    RuleTarget::Target {
        kind: TargetKind::Email,
        scope: TargetScope::Exact,
        value: value.into(),
    }
}

#[tokio::test]
async fn policies_and_overview_follow_complete_coverage_when_a_deny_is_added_and_removed() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let store = rig.state.store().clone();
    seed_app(&store, "direct", SHARED);

    for (scope, value) in [("domain", "example.com"), ("exact", "bob@example.com")] {
        let allow = add_params(SEND, "email", scope, value, "allow");
        let (id, check, _) = begin_check(&mut rig, ADD, allow).await;
        assert_eq!(
            body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
            "added"
        );
    }
    let mut changes = store.subscribe_connections_overview();
    let before = body(&rig.call(crate::connections_app::OVERVIEW, json!({})).await);
    let deny = add_params(SEND, "email", "exact", "bob@example.com", "deny");
    let reply = body(&rig.call(ADD, deny).await);
    let deny_id = reply["rule_id"].as_str().unwrap();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    let after = body(&rig.call(crate::connections_app::OVERVIEW, json!({})).await);
    assert_ne!(before["digest"], after["digest"]);

    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    let rows = list["rules"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        if row["effect"] == "allow" && row["target"]["scope"] == "exact" {
            assert_eq!(row["stopped_by"], deny_id);
        } else {
            assert!(row.get("stopped_by").is_none());
        }
    }
    store.revoke_target_rule("direct", deny_id).unwrap();
    assert!(changes.has_changed().unwrap());
    let restored = body(&rig.call(crate::connections_app::OVERVIEW, json!({})).await);
    assert_eq!(restored["digest"], before["digest"]);
    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    let rows = list["rules"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.get("stopped_by").is_none()));
}

#[tokio::test]
async fn rules_add_rechecks_coverage_after_verification() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let store = rig.state.store().clone();
    seed_app(&store, "direct", SHARED);
    let allow = add_params(SEND, "email", "exact", "bob@example.com", "allow");
    let (id, check, _) = begin_check(&mut rig, ADD, allow).await;
    let deny_id = add_rule(
        &store,
        "direct",
        SHARED,
        "*",
        RuleHolder::AnyLocal,
        RuleTarget::Action,
    );
    let reply = answer_check(&mut rig, id, &check, None).await;
    refused(&reply, "stopped_by_deny");
    assert_eq!(body(&reply)["detail"]["rule_id"], deny_id);
    assert_eq!(
        store
            .list_target_rules("direct", Some(SHARED))
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn policies_include_only_the_connections_live_rules_in_order() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let store = rig.state.store().clone();
    seed_app(&store, "direct", SHARED);
    seed_app(&store, "direct", "another");
    seed_app(&store, "someone-else", SHARED);
    let add = |action, holder, target| add_rule(&store, "direct", SHARED, action, holder, target);
    let bob = add(
        SEND,
        RuleHolder::Agent("cedar".into()),
        email("bob@example.test"),
    );
    let ada = add(SEND, RuleHolder::AnyLocal, email("ada@example.test"));
    let inspect = add("inspect", RuleHolder::AnyLocal, RuleTarget::Action);
    let wildcard = add("*", RuleHolder::Module, RuleTarget::Action);
    let revoked = add(SEND, RuleHolder::AnyLocal, email("revoked@example.test"));
    store.revoke_target_rule("direct", &revoked).unwrap();
    add_rule(
        &store,
        "direct",
        "another",
        SEND,
        RuleHolder::AnyLocal,
        email("other@example.test"),
    );
    add_rule(
        &store,
        "someone-else",
        SHARED,
        SEND,
        RuleHolder::AnyLocal,
        email("other@example.test"),
    );

    let reply = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    let rules = reply["rules"]
        .as_array()
        .expect("policies.list rules array");
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["id"], wildcard);
    assert_eq!(rules[0]["holder"], json!({"kind":"module"}));
    assert_eq!(rules[0]["action"], "*");
    assert_eq!(rules[0]["title"], "All actions");
    assert!(rules[0].get("target").is_none());
    assert!(rules[0].get("card_ref").is_none());
    assert_eq!(rules[1]["id"], inspect);
    assert_eq!(rules[1]["action"], "inspect");
    assert_eq!(rules[1]["action_label"], "inspect");
    assert_eq!(rules[1]["title"], "Inspect");
    assert!(rules[1].get("words").is_none());
    assert!(rules[1].get("target").is_none());
    assert_eq!(rules[2]["id"], ada);
    assert_eq!(rules[2]["holder"], json!({"kind":"any_local"}));
    assert_eq!(rules[2]["title"], "Send mail");
    assert_eq!(rules[2]["action_label"], "send");
    assert_eq!(
        rules[2]["words"],
        json!({"to":"send mail to","does":"sends mail"})
    );
    assert_eq!(
        rules[2]["target"],
        json!({"kind":"email","scope":"exact","value":"ada@example.test"})
    );
    assert_eq!(rules[3]["id"], bob);
    assert_eq!(
        rules[3]["holder"],
        json!({"kind":"agent","agent_id":"cedar"})
    );
    assert_eq!(rules[3]["title"], "Send mail");
    assert!(reply.get("rules_omitted").is_none());
    let permission_rows = plexus_core::permissions::list_rules(
        &store,
        None,
        plexus_core::permissions::NeedsCheck::LeftOut,
        NOW_MS,
        plexus_core::permissions::RuleDateZone::Local,
    )
    .unwrap();
    for rule in rules {
        assert_eq!(rule["effect"], "deny");
        let permission = permission_rows
            .iter()
            .map(|row| row.to_wire(None, None))
            .find(|row| row["id"] == rule["id"])
            .unwrap();
        assert_eq!(rule["scope_label"], permission["scope_label"]);
        if rule["id"] == wildcard {
            assert_eq!(permission["subject_label"], "Test Mail: All actions");
        }
    }
}

#[tokio::test]
async fn policies_show_a_paired_holder_label_without_pairing_identifiers() {
    use plexus_core::federated::card::CallerIdentity;
    use subc_protocol::scope::ScopeStatus;
    use subc_protocol::session::{ModuleControlRequestFromModule, ModuleControlResponseToModule};

    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    let bind = paired_bind("fed-computer", "computer");
    let stamp = &bind["scope"];
    let federated = &stamp["attributes"]["federated"];
    let fingerprint = federated["peer_fingerprint"].as_str().unwrap();
    let pairing = federated["pairing_id"].as_str().unwrap();
    let id = add_rule(
        rig.state.store(),
        "direct",
        SHARED,
        SEND,
        RuleHolder::Paired {
            caller: CallerIdentity {
                peer_fingerprint: fingerprint.into(),
                pairing_id: pairing.into(),
                peer_class: "computer".into(),
                claim_kind: "agent".into(),
                canonical_claim_identity: "agent-a".into(),
            },
            selector: "send".into(),
        },
        email("bob@example.test"),
    );
    let corr = rig
        .request(
            17,
            3,
            json!({"method":LIST,"params":{"connection_id":SHARED}}),
        )
        .await;
    let query = bounded::recv_within(
        rig.replies.recv(),
        crate::bounded::HANG_GUARD,
        "policy rule pairing lookup",
    )
    .await;
    let ModuleControlRequestFromModule::ScopeDescribe { scope_ref, .. } =
        serde_json::from_slice(&query.body).unwrap()
    else {
        panic!("expected scope.describe")
    };
    assert_eq!(scope_ref, format!("fed-base:{fingerprint}:{pairing}"));
    let peer = ModuleControlResponseToModule::ScopeDescribe {
        status: ScopeStatus::Live,
        scope_epoch: Some(2),
        daemon_incarnation: "fixture".into(),
        owner_synced: true,
        owner_configured: true,
        scope: Some(serde_json::from_value(stamp.clone()).unwrap()),
    };
    let response = Frame::build_with_version(
        query.header.ver,
        FrameType::Response,
        wire::control_flags(),
        0,
        0,
        query.header.corr,
        serde_json::to_vec(&peer).unwrap(),
    )
    .unwrap();
    assert!(rig.routes.control_replies.complete(response));
    let reply = body(&rig.frame(corr).await);
    let row = &reply["rules"][0];
    assert_eq!(row["id"], id);
    assert_eq!(
        row["holder"],
        json!({"kind":"paired","label":federated["peer_name"]})
    );
    assert!(!row.to_string().contains(fingerprint));
    assert!(!row.to_string().contains(pairing));
}

#[tokio::test]
async fn policies_cap_the_sorted_rule_prefix_by_serialized_reply_bytes() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let store = rig.state.store().clone();
    seed_app(&store, "direct", SHARED);
    let total = 400;
    let address = |number| format!("{number:04}{}@example.test", "a".repeat(55));
    for number in (0..total).rev() {
        add_rule(
            &store,
            "direct",
            SHARED,
            SEND,
            RuleHolder::AnyLocal,
            email(&address(number)),
        );
    }
    let frame = rig.call(LIST, json!({"connection_id":SHARED})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    assert!(frame.body.len() < 64 * 1024);
    let reply = body(&frame);
    let rules = reply["rules"].as_array().unwrap();
    assert!(!rules.is_empty());
    assert!(rules.len() < total);
    assert_eq!(reply["rules_omitted"], total - rules.len());
    assert_eq!(reply["policies"].as_array().unwrap().len(), 3);
    for (number, rule) in rules.iter().enumerate() {
        assert_eq!(rule["target"]["value"], address(number));
    }
}
