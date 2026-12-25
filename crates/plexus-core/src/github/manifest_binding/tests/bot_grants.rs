use super::*;
use crate::agent_registry::BotResidence;
use crate::github::bot_permissions::vault_view::{decode_active, ActiveBotGrants};
use crate::storage::github_bot_grants::BindingsKept;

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
    f.discover();
    let record = f.record();
    assert_eq!(record.state, "pending");
    assert_eq!(record.card_id.as_deref(), Some("grant-card-1"));
    assert!(!f.bound());

    f.store
        .observe_github_bot_grants(&grants_view(&[REPO]), &local)
        .unwrap()
        .unwrap();
    assert!(f.bound());
    assert_eq!(f.record().state, "bound");
}

#[test]
fn invalid_grants_view_does_not_replace_any_of_the_previous_bindings() {
    let store = store();
    assert_eq!(store.github_vault_view(), VaultView::Waiting);
    store
        .observe_github_bot_grants(&grants_view(&[REPO]), &local)
        .unwrap()
        .unwrap();
    let before = store.github_repo_binding_generation().unwrap();
    let bad = decode_active(json!({"result":{"mode":"grants","generation":2,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":["octo-owner/alternate"]},
        {"service":"github","agent":"not-imported","identity":"github_app:unknown","resources":["octo-owner/other"]}
    ]}})).unwrap();
    let error = store
        .observe_github_bot_grants(&bad, &local)
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(error.contains("handle_not_imported"), "{error}");
    assert_eq!(
        store.github_vault_view(),
        VaultView::Current,
        "one unfinished bot doesn't stop the others"
    );
    assert_eq!(store.github_repo_binding_generation().unwrap(), before);
    assert!(store.github_handle_for_repo(REPO).unwrap().is_some());
    assert!(store
        .github_handle_for_repo("octo-owner/alternate")
        .unwrap()
        .is_none());
}

const ELSEWHERE_REPO: &str = "octo-owner/elsewhere";

/// The bot in the store plus one that isn't imported here.
fn view_with_an_unimported_bot(repository: &str) -> ActiveBotGrants {
    decode_active(json!({"result":{"mode":"grants","generation":2,"bindings":[
        {"service":"github","agent":AGENT,"identity":format!("github_app:{SLUG}"),"resources":[repository]},
        {"service":"github","agent":"agent-elsewhere","identity":"github_app:elsewhere","resources":[ELSEWHERE_REPO]}
    ]}}))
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
            .observe_github_bot_grants(&grants_view(&[REPO, ELSEWHERE_REPO]), &local)
            .unwrap()
            .unwrap();

        let asked = RefCell::new(Vec::new());
        store
            .observe_github_bot_grants(
                &view_with_an_unimported_bot("octo-owner/alternate"),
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
        .observe_github_bot_grants(&view, &local)
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("handle_disabled"));
    store
        .observe_github_bot_grants(&view, &|_| BotResidence::Remote(None))
        .unwrap()
        .unwrap();
    assert!(bound_here(&store, REPO));
}

#[test]
fn unknown_residence_keeps_the_previous_bindings_until_it_is_answered() {
    let store = store();
    store
        .observe_github_bot_grants(&grants_view(&[REPO]), &local)
        .unwrap()
        .unwrap();
    let before = store.github_repo_binding_generation().unwrap();
    let view = view_with_an_unimported_bot("octo-owner/alternate");
    assert_eq!(
        store
            .observe_github_bot_grants(&view, &|_| BotResidence::Unavailable)
            .unwrap(),
        Err(BindingsKept::ResidenceUnknown {
            agent: "agent-elsewhere".into()
        })
    );
    assert_eq!(store.github_repo_binding_generation().unwrap(), before);
    assert!(bound_here(&store, REPO));
    assert_eq!(store.github_vault_view(), VaultView::Current);

    store
        .observe_github_bot_grants(&view, &|_| BotResidence::Remote(None))
        .unwrap()
        .unwrap();
    assert!(bound_here(&store, "octo-owner/alternate"));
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
        .observe_github_bot_grants(&view_with_an_unimported_bot(REPO), &local)
        .unwrap()
        .unwrap();
    assert!(bound_here(&arriving, REPO));
    assert!(!bound_here(&arriving, ELSEWHERE_REPO));

    let leaving = store();
    leaving
        .observe_github_bot_grants(&grants_view(&[REPO]), &local)
        .unwrap()
        .unwrap();
    stage_move(&leaving, AGENT, "source", "prepared");
    leaving
        .observe_github_bot_grants(&grants_view(&["octo-owner/alternate"]), &local)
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
    let view = ActiveBotGrants {
        generation: 1,
        bindings: vec![],
    };
    store
        .observe_github_bot_grants(&view, &local)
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
            .observe_github_bot_grants(&view(renamed, others), &local)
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
    assert_eq!(store.github_vault_view(), VaultView::Current);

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
        .observe_github_bot_grants(&view, &|agent| {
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
