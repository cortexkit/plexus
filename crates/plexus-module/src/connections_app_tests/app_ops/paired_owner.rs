use super::*;
use plexus_core::governance::AuthorizationRequest;
use plexus_core::storage::GrantInput;

#[tokio::test]
async fn paired_desktop_uses_the_operator_connection() {
    check_paired_route(paired_bind("fed-app", "app"), "fed-app").await;
}

#[tokio::test]
async fn production_phone_uses_the_operator_connection() {
    check_paired_route(phone_bind(Some("production")), "fed-phone").await;
}

async fn check_paired_route(bind: Value, actor: &str) {
    let mut rig = Rig::new();
    let acting_principal = bind_owner(&mut rig, bind).await;
    assert_eq!(acting_principal, "reserved:callosum");
    let store = rig.state.store().clone();
    seed_app(&store, "direct", SHARED);
    store
        .set_policy("direct", SHARED, SEND, "ask_first", None)
        .unwrap();
    decision(
        &store,
        "direct",
        SHARED,
        "agent-a",
        "local-owner@example.com",
    );

    let list = rig.call(LIST, json!({"connection_id":SHARED})).await;
    assert_eq!(list.header.ty, FrameType::Response, "{}", body(&list));
    let list = body(&list);
    let row = list["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["action"] == SEND)
        .unwrap();
    assert_eq!(row["setting"], "ask_first");
    let audit = body(
        &rig.call(AUDIT, json!({"connection_id":SHARED,"agent_id":"agent-a"}))
            .await,
    );
    assert_eq!(
        audit["entries"][0]["targets"][0]["value"],
        "local-owner@example.com"
    );

    let addr = "friend@example.com";
    let (id, check, _) = begin_check(
        &mut rig,
        ADD,
        add_params(SEND, "email", "exact", addr, "allow"),
    )
    .await;
    let added = body(&answer_check(&mut rig, id, &check, None).await);
    assert_eq!(added["outcome"], "added");
    let rules = store.list_target_rules("direct", Some(SHARED)).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].rule_id, added["rule_id"].as_str().unwrap());
    assert!(store
        .list_target_rules(&acting_principal, None)
        .unwrap()
        .is_empty());

    assert!(store
        .set_connection_filters("direct", SHARED, &json!({"write_enabling":["to"]}))
        .unwrap());
    store
        .insert_grant(&GrantInput {
            grant_id: "local-agent-invoke".into(),
            principal: "direct".into(),
            connection_id: SHARED.into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "write".into(),
            action_selectors: vec![SEND.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let request = AuthorizationRequest::new("direct", SHARED, SEND, json!({"to":addr}))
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
    rig.state
        .runtime
        .engine
        .authorize(request)
        .unwrap_or_else(|denial| {
            panic!("a local Fonso should pass the ask-first gate with this rule: {denial:?}")
        });
    let audit = body(
        &rig.call(AUDIT, json!({"connection_id":SHARED,"agent_id":"agent-a"}))
            .await,
    );
    assert_eq!(audit["entries"][0]["rule_id"], added["rule_id"]);

    let reply = body(&rig.call(SET, policy(SEND, "block")).await);
    assert_eq!(reply, json!({"outcome":"set"}));
    let rows = store.list_policies("direct", Some(SHARED)).unwrap();
    assert_eq!(rows[0].effect, "block");
    assert!(store
        .list_policies(&acting_principal, None)
        .unwrap()
        .is_empty());
    let audit = store.list_audit("direct").unwrap();
    for action in ["rule_add", "set_policy"] {
        let row = audit
            .iter()
            .find(|row| row.action.as_deref() == Some(action))
            .unwrap();
        assert_eq!(row.actor, actor);
        assert_eq!(row.acting_principal, acting_principal);
    }
    assert!(store.list_audit(&acting_principal).unwrap().is_empty());
}
