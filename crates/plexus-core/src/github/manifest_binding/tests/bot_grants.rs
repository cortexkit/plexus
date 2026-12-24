use super::*;
use crate::agent_registry::BotResidence;
use crate::github::agent_policy::{
    bot_grants::{decode_active, ActiveBotGrants},
    AgentPolicy,
};
use crate::storage::github_bot_grants::{BindingsKept, RoutingMode};

pub(super) fn local(_: &str) -> BotResidence {
    BotResidence::Local
}

pub(super) fn grants_view(repositories: &[&str]) -> ActiveBotGrants {
    let mut repositories = repositories.to_vec();
    repositories.sort_unstable();
    decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":repositories}
    ]}})).unwrap()
}

#[test]
fn the_vault_files_the_card_and_the_view_binds_the_repository() {
    let mut f = grants_mode();
    f.cards.available.set(false);
    f.discover();
    let record = f.record();
    assert_eq!(record.state, "pending");
    assert_eq!(record.card_id.as_deref(), Some("grant-card-1"));
    assert_eq!(f.cards.attempts.get(), 0);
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

pub(super) fn grants_mode() -> Fixture {
    let f = Fixture::new();
    enter_grants_mode(&f.store);
    f
}

pub(super) fn enter_grants_mode(store: &PlexusStore) {
    let view = ActiveBotGrants::Grants {
        generation: 1,
        bindings: vec![],
    };
    store
        .observe_github_bot_grants(&view, None, &local)
        .unwrap()
        .unwrap();
}

/// A person renames their GitHub account and approves the repositories again
/// under the new name. The vault keeps the old ones, so one bot has two owners.
#[test]
fn repositories_of_two_owners_hold_only_their_own_bot() {
    let store = store();
    let mut other = handle();
    other.app_handle_id = "new-bot".into();
    other.app_id += 1;
    other.agent_id = "new-holder".into();
    other.credential_reference = "github_app:new-bot".into();
    other.connection_id = "new-connection".into();
    store
        .insert_connection(
            "direct",
            "new-connection",
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    store.put_github_handle(&other).unwrap();
    let view = |renamed: &[&str], others: &[&str]| {
        decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":[
            {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":renamed},
            {"service":"github","agent":"new-holder","identity":"github_app:new-bot","resources":others}
        ]}}))
        .unwrap()
    };
    let observe = |renamed: &[&str], others: &[&str]| {
        store
            .observe_github_bot_grants(&view(renamed, others), None, &local)
            .unwrap()
    };
    let bound = |repository: &str| store.github_handle_for_repo(repository).unwrap().is_some();
    observe(&["old/app"], &["octo-owner/one"]).unwrap();

    let several = BindingsKept::SeveralOwners {
        agent: AGENT.into(),
        owners: vec!["new".into(), "old".into()],
    };
    assert_eq!(
        observe(
            &["new/app", "old/app"],
            &["octo-owner/one", "octo-owner/two"]
        ),
        Err(several)
    );
    assert!(bound("octo-owner/two"), "the other bot follows the view");
    assert!(bound("old/app") && !bound("new/app"), "this one waits");
    assert_eq!(store.github_bot_routing_mode(), RoutingMode::Grants);

    // The App's own list has the names of today.
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,state,present)
             VALUES (?1,'new/app',?2,'awaiting_active',1),(?1,'old/app',?2,'bound',0)",
            [SLUG, AGENT],
        )
    });
    observe(&["new/app", "old/app"], &["octo-owner/one"]).unwrap();
    assert!(bound("new/app") && !bound("old/app"));
    assert!(!bound("octo-owner/two"));
}

/// Such a bot can also live on another computer.
#[test]
fn a_bot_elsewhere_with_two_owners_holds_nothing_here() {
    let store = store();
    let view = decode_active(json!({"result":{"mode":"grants","generation":1,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":[REPO]},
        {"service":"github","agent":"elsewhere","identity":"github_app:remote","resources":["new/app","old/app"]}
    ]}}))
    .unwrap();
    store
        .observe_github_bot_grants(&view, None, &|agent| {
            if agent == "elsewhere" {
                BotResidence::NotHere
            } else {
                BotResidence::Local
            }
        })
        .unwrap()
        .unwrap();
    assert!(store.github_handle_for_repo(REPO).unwrap().is_some());
}
