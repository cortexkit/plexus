use super::*;
use crate::github::agent_policy::{
    bot_grants::{decode_active, ActiveBotGrants},
    AgentPolicy,
};

fn grants_view(repositories: &[&str]) -> ActiveBotGrants {
    decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":repositories}
    ]}})).unwrap()
}

#[test]
fn one_tap_leaves_card_filing_to_the_vault_and_binds_from_the_view() {
    let mut f = Fixture::new();
    f.store
        .observe_github_bot_grants(
            &ActiveBotGrants::Grants {
                generation: 1,
                bindings: vec![],
            },
            None,
            || true,
        )
        .unwrap()
        .unwrap();
    f.cards.available.set(false);
    *f.vault.reply.lock().unwrap() = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/bot-grants-switch-v1/proposal-filed.json"
    ))
    .unwrap();
    f.discover();
    let record = f.record();
    assert_eq!(record.state, "pending");
    assert_eq!(record.card_id.as_deref(), Some("grant-card-1"));
    assert_eq!(f.cards.attempts.get(), 0);
    assert!(!f.bound());

    let next = NOW + DISCOVERY_INTERVAL.as_millis() as i64;
    *f.vault.reply.lock().unwrap() = json!({"result":{"status":"pending",
        "proposal_id":"00000000000000000000000001","grant_id":"00000000000000000000000000000001","card_id":null}});
    f.pass().discover(next).unwrap();
    assert_eq!(f.record().card_id, None);
    assert_ne!(
        f.record().proposal_id,
        record.proposal_id,
        "the vault, not our card, decides whether to re-propose"
    );
    assert!(!f.bound());

    f.store
        .observe_github_bot_grants(&grants_view(&[REPO]), None, || true)
        .unwrap()
        .unwrap();
    assert!(f.bound());
    assert_eq!(f.record().state, "bound");
    assert!(f.cards.actions.borrow().is_empty());
    assert!(f.cards.checked.borrow().is_empty());
}

#[test]
fn rollback_rebases_an_already_applied_policy_with_or_without_the_apply_switch() {
    let policy = AgentPolicy::parse(&json!({"schema":"ck-agent-policy/v1","version":1,
        "issued_at_unix_secs":1,"root_key_id":"56fae12f77164627","rule_sets":{},"bindings":[
            {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":[REPO,"octo-owner/shared"]}
        ]}).to_string()).unwrap();
    for apply in [true, false] {
        let store = store();
        let mut newer = handle();
        newer.app_handle_id = "new-bot".into();
        newer.app_id += 1;
        newer.agent_id = "new-holder".into();
        newer.credential_reference = "github_app:new-bot".into();
        newer.connection_id = "new-connection".into();
        store
            .insert_connection(
                "direct",
                &newer.connection_id,
                "github_rest",
                "active",
                &json!({}),
            )
            .unwrap();
        store.put_github_handle(&newer).unwrap();
        store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO policy_applied VALUES ('github',?1,1,'signed-policy',41,'[]',1)",
                [AGENT],
            )
        });
        store.set_github_policy_apply(apply).unwrap();
        let view = decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":[
            {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":["octo-owner/grants-only","octo-owner/shared"]},
            {"service":"github","agent":"new-holder","identity":"github_app:new-bot","resources":["octo-owner/new-bot"]}
        ]}})).unwrap();
        store
            .observe_github_bot_grants(&view, Some(&policy), || true)
            .unwrap()
            .unwrap();
        assert!(store
            .github_handle_for_repo("octo-owner/new-bot")
            .unwrap()
            .is_some());
        let before = store.github_repo_binding_generation().unwrap();
        store
            .observe_github_bot_grants(&ActiveBotGrants::Policy, Some(&policy), || true)
            .unwrap()
            .unwrap();
        assert_eq!(store.github_handle_for_repo(REPO).unwrap().is_some(), apply);
        assert!(store
            .github_handle_for_repo("octo-owner/shared")
            .unwrap()
            .is_some());
        assert!(store
            .github_handle_for_repo("octo-owner/grants-only")
            .unwrap()
            .is_none());
        assert!(store
            .github_handle_for_repo("octo-owner/new-bot")
            .unwrap()
            .is_none());
        assert_eq!(
            store.github_repo_binding_generation().unwrap(),
            before + 2 + i64::from(apply)
        );
        assert_eq!(store.github_policy_apply_enabled().unwrap(), apply);
        assert_eq!(
            store.github_policy_applied_version(AGENT).unwrap(),
            Some((1, "signed-policy".into()))
        );
    }
}

#[test]
fn invalid_grants_view_does_not_replace_any_of_the_previous_bindings() {
    let store = store();
    store
        .observe_github_bot_grants(&grants_view(&[REPO]), None, || true)
        .unwrap()
        .unwrap();
    let before = store.github_repo_binding_generation().unwrap();
    let bad = decode_active(json!({"result":{"mode":"grants","generation":2,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":["octo-owner/alternate"]},
        {"service":"github","agent":"not-imported","identity":"github_app:unknown","resources":["octo-owner/other"]}
    ]}})).unwrap();
    let error = store
        .observe_github_bot_grants(&bad, None, || true)
        .unwrap()
        .unwrap_err();
    assert!(error.contains("handle_not_imported"), "{error}");
    assert_eq!(store.github_repo_binding_generation().unwrap(), before);
    assert!(store.github_handle_for_repo(REPO).unwrap().is_some());
    assert!(store
        .github_handle_for_repo("octo-owner/alternate")
        .unwrap()
        .is_none());
}
