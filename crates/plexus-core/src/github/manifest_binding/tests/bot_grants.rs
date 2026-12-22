use super::*;
use crate::agent_registry::BotResidence;
use crate::github::agent_policy::{
    bot_grants::{decode_active, ActiveBotGrants},
    AgentPolicy,
};
use crate::storage::github_bot_grants::{BindingsKept, RoutingMode};

fn local(_: &str) -> BotResidence {
    BotResidence::Local
}

fn grants_view(repositories: &[&str]) -> ActiveBotGrants {
    let mut repositories = repositories.to_vec();
    repositories.sort_unstable();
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
            &local,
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
        .observe_github_bot_grants(&grants_view(&[REPO]), None, &local)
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
            .observe_github_bot_grants(&view, Some(&policy), &local)
            .unwrap()
            .unwrap();
        assert!(store
            .github_handle_for_repo("octo-owner/new-bot")
            .unwrap()
            .is_some());
        let before = store.github_repo_binding_generation().unwrap();
        store
            .observe_github_bot_grants(&ActiveBotGrants::Policy, Some(&policy), &local)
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
        .observe_github_bot_grants(&grants_view(&[REPO]), None, &local)
        .unwrap()
        .unwrap();
    let before = store.github_repo_binding_generation().unwrap();
    let bad = decode_active(json!({"result":{"mode":"grants","generation":2,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":["octo-owner/alternate"]},
        {"service":"github","agent":"not-imported","identity":"github_app:unknown","resources":["octo-owner/other"]}
    ]}})).unwrap();
    let error = store
        .observe_github_bot_grants(&bad, None, &local)
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(error.contains("handle_not_imported"), "{error}");
    assert_eq!(store.github_repo_binding_generation().unwrap(), before);
    assert!(store.github_handle_for_repo(REPO).unwrap().is_some());
    assert!(store
        .github_handle_for_repo("octo-owner/alternate")
        .unwrap()
        .is_none());
}

const ELSEWHERE_REPO: &str = "octo-owner/elsewhere";

/// The bot in the store plus one that isn't imported here.
fn bindings_with_an_unimported_bot(repository: &str) -> Value {
    json!([
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":[repository]},
        {"service":"github","agent":"agent-elsewhere","identity":"github_app:elsewhere","resources":[ELSEWHERE_REPO]}
    ])
}

fn view_with_an_unimported_bot(repository: &str) -> ActiveBotGrants {
    decode_active(json!({"result":{"mode":"grants","generation":2,
        "bindings":bindings_with_an_unimported_bot(repository)}}))
    .unwrap()
}

fn bound_here(store: &PlexusStore, repository: &str) -> bool {
    store.github_handle_for_repo(repository).unwrap().is_some()
}

#[test]
fn a_listed_bot_living_elsewhere_does_not_stop_the_other_bindings() {
    for residence in [
        || BotResidence::Remote(None),
        || BotResidence::Archived(None),
        || BotResidence::Moving,
        // The vault still lists a Fonso that was deleted.
        || BotResidence::NotHere,
    ] {
        let store = store();
        store
            .observe_github_bot_grants(&grants_view(&[REPO, ELSEWHERE_REPO]), None, &local)
            .unwrap()
            .unwrap();

        let asked = RefCell::new(Vec::new());
        store
            .observe_github_bot_grants(
                &view_with_an_unimported_bot("octo-owner/alternate"),
                None,
                &|agent| {
                    asked.borrow_mut().push(agent.to_owned());
                    residence()
                },
            )
            .unwrap()
            .unwrap();

        assert_eq!(*asked.borrow(), ["agent-elsewhere"]);
        assert!(bound_here(&store, "octo-owner/alternate"));
        assert!(!bound_here(&store, REPO));
        assert!(
            !bound_here(&store, ELSEWHERE_REPO),
            "the repository went to the bot on the other computer"
        );
    }
}

#[test]
fn an_imported_but_disabled_bot_living_elsewhere_is_skipped_too() {
    let store = store();
    let mut released = handle();
    released.app_handle_id = "elsewhere".into();
    released.agent_id = "agent-elsewhere".into();
    released.credential_reference = "github_app:elsewhere".into();
    released.connection_id = "released-connection".into();
    released.status = "disabled".into();
    store
        .insert_connection(
            "direct",
            &released.connection_id,
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    store.put_github_handle(&released).unwrap();
    let view = view_with_an_unimported_bot(REPO);
    assert!(store
        .observe_github_bot_grants(&view, None, &local)
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("handle_disabled"));
    store
        .observe_github_bot_grants(&view, None, &|_| BotResidence::Remote(None))
        .unwrap()
        .unwrap();
    assert!(bound_here(&store, REPO));
}

#[test]
fn unknown_residence_keeps_the_previous_bindings_until_it_is_answered() {
    let store = store();
    store
        .observe_github_bot_grants(&grants_view(&[REPO]), None, &local)
        .unwrap()
        .unwrap();
    let before = store.github_repo_binding_generation().unwrap();
    let view = view_with_an_unimported_bot("octo-owner/alternate");
    assert_eq!(
        store
            .observe_github_bot_grants(&view, None, &|_| BotResidence::Unavailable)
            .unwrap(),
        Err(BindingsKept::ResidenceUnknown {
            agent: "agent-elsewhere".into()
        })
    );
    assert_eq!(store.github_repo_binding_generation().unwrap(), before);
    assert!(bound_here(&store, REPO));
    assert_eq!(store.github_bot_routing_mode(), RoutingMode::Grants);

    store
        .observe_github_bot_grants(&view, None, &|_| BotResidence::Remote(None))
        .unwrap()
        .unwrap();
    assert!(bound_here(&store, "octo-owner/alternate"));
}

#[test]
fn a_return_to_policy_mode_skips_a_bot_living_elsewhere() {
    let policy = AgentPolicy::parse(
        &json!({"schema":"ck-agent-policy/v1","version":1,"issued_at_unix_secs":1,
            "root_key_id":"56fae12f77164627","rule_sets":{},
            "bindings":bindings_with_an_unimported_bot(REPO)})
        .to_string(),
    )
    .unwrap();
    let store = store();
    store.set_github_policy_apply(true).unwrap();
    store
        .observe_github_bot_grants(&grants_view(&["octo-owner/grants-only"]), None, &local)
        .unwrap()
        .unwrap();

    let back = |residence: &dyn Fn(&str) -> BotResidence| {
        store
            .observe_github_bot_grants(&ActiveBotGrants::Policy, Some(&policy), residence)
            .unwrap()
    };
    assert!(matches!(
        back(&|_| BotResidence::Unavailable),
        Err(BindingsKept::ResidenceUnknown { .. })
    ));
    assert!(bound_here(&store, "octo-owner/grants-only"));
    assert_eq!(store.github_bot_routing_mode(), RoutingMode::Fenced);
    assert!(matches!(back(&local), Err(BindingsKept::Refused(_))));

    back(&|_| BotResidence::NotHere).unwrap();
    assert_eq!(store.github_bot_routing_mode(), RoutingMode::Policy);
    assert!(bound_here(&store, REPO));
    assert!(!bound_here(&store, "octo-owner/grants-only"));
    // With policy mode restored, nothing asks where a Fonso lives.
    back(&|_| panic!("policy mode doesn't rebuild bindings")).unwrap();
}

/// Record a move of `agent` at `step`, as this computer's side of it.
fn stage_move(store: &PlexusStore, agent: &str, side: &str, step: &str) {
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs) VALUES ('cut-1',?1,?2,?3,'[]')",
            [agent, side, step],
        )
    });
}

/// Agents and Projects can place an arriving Fonso here before its bot is
/// activated. The view must neither wait for that bot nor touch its rows.
#[test]
fn a_view_leaves_a_moving_bot_alone_and_updates_the_others() {
    let arriving = store();
    stage_move(&arriving, "agent-elsewhere", "receiver", "imported");
    arriving
        .observe_github_bot_grants(&view_with_an_unimported_bot(REPO), None, &local)
        .unwrap()
        .unwrap();
    assert!(bound_here(&arriving, REPO));
    assert!(!bound_here(&arriving, ELSEWHERE_REPO));

    let leaving = store();
    leaving
        .observe_github_bot_grants(&grants_view(&[REPO]), None, &local)
        .unwrap()
        .unwrap();
    stage_move(&leaving, AGENT, "source", "prepared");
    leaving
        .observe_github_bot_grants(&grants_view(&["octo-owner/alternate"]), None, &local)
        .unwrap()
        .unwrap();
    assert!(
        bound_here(&leaving, REPO),
        "a frozen bot keeps its bindings"
    );
    assert!(!bound_here(&leaving, "octo-owner/alternate"));
}

fn grants_mode() -> Fixture {
    let f = Fixture::new();
    f.store
        .observe_github_bot_grants(
            &ActiveBotGrants::Grants {
                generation: 1,
                bindings: vec![],
            },
            None,
            &local,
        )
        .unwrap()
        .unwrap();
    *f.vault.reply.lock().unwrap() = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/bot-grants-switch-v1/proposal-filed.json"
    ))
    .unwrap();
    f
}

#[test]
fn a_grants_proposal_is_not_even_read_for_a_fonso_living_elsewhere() {
    let mut f = grants_mode();
    f.elsewhere.borrow_mut().insert(AGENT.into());
    f.discover();
    assert_eq!(f.reader.calls.get(), 0, "its installation was read");
    assert_eq!(f.vault.proposals(), 0);
    f.elsewhere.borrow_mut().clear();
    f.discover();
    assert_eq!(f.vault.proposals(), 1);
}

#[test]
fn a_fonso_leaving_between_two_grants_proposals_stops_the_second() {
    let mut f = grants_mode();
    f.repositories(&["octo-owner/first", "octo-owner/second"]);
    let asked = std::rc::Rc::new(Cell::new(0));
    let count = asked.clone();
    // It lives here for the pass, the installation and the first repository.
    f.gate = Box::new(move |_| {
        count.set(count.get() + 1);
        count.get() <= 3
    });
    f.discover();
    assert_eq!(asked.get(), 4);
    assert_eq!(f.vault.proposals(), 1);
}

#[test]
fn only_a_refusal_that_ends_by_itself_is_asked_again_soon() {
    let mut f = grants_mode();
    let filed = f.vault.reply.lock().unwrap().clone();
    let refused = |code: &str, class: &str| json!({"result":{"error":{"code":code,"class":class}}});
    for (reply, soon) in [
        // A code that this version doesn't know counts by its class.
        (refused("fleet_unnamed", "transient"), true),
        (refused("holder_not_bound", "permanent"), false),
        (json!({"code":"module_warming"}), true),
        (json!({"code":"unknown_method"}), false),
        (filed, false),
    ] {
        *f.vault.reply.lock().unwrap() = reply.clone();
        f.discover();
        assert_eq!(f.progress.ask_again_soon(), soon, "{reply}");
    }
}
