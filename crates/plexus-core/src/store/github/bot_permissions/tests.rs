use super::*;
use crate::agent_registry::BotResidence;
use crate::github::bot_permissions::{check_github, vault_view::decode_active};
use crate::github::control::{self, AgentPermission, Inventory, InventoryHandle};
use crate::test_scratch::Scratch;
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub(in crate::storage::github_store) fn open(path: &Path) -> PlexusStore {
    crate::test_scratch::open_store(&StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "policy-apply".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

fn catalog() -> crate::IngestedManifest {
    crate::ingest_value(
        serde_json::from_str(
            &subc_jsonc::jsonc_to_json(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../catalog/github_rest.jsonc"
            )))
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

pub(in crate::storage::github_store) fn store(label: &str) -> (Scratch, PlexusStore) {
    let scratch = Scratch::directory(label);
    let store = open(&scratch.join("store.db"));
    store.upsert_manifest("system", &catalog()).unwrap();
    (scratch, store)
}

fn hand_onboard(store: &PlexusStore, agent: &str, handle: &str, repo: &str, writes: &[&str]) {
    let inventory = Inventory {
        version: "github-grant-import.v1".into(),
        handles: vec![InventoryHandle {
            app_handle_id: handle.into(),
            agent_id: agent.into(),
            app_id: 42,
            installation_id: None,
            credential_id: format!("github_app:{handle}"),
            status: "enabled".into(),
            grants: vec![AgentPermission {
                action: "create_issue".into(),
                repository: repo.into(),
                provenance: "operator".into(),
                policy: "allow".into(),
            }],
        }],
    };
    control::import_listed(
        store,
        "direct",
        &inventory,
        &BTreeMap::from([(handle.into(), vec![repo.into()])]),
        false,
    )
    .unwrap();
    control::grant_read(
        store,
        "direct",
        &crate::storage::github_store::GithubHandleReadGrant {
            app_handle_id: Some(handle.into()),
            all_handles: false,
            module: crate::github::AFT_PRINCIPAL.into(),
            actions: crate::github::reads::bot::GRANT_ACTIONS
                .iter()
                .map(|s| (*s).into())
                .collect(),
            dry_run: false,
        },
    )
    .unwrap();
    if !writes.is_empty() {
        control::grant(
            store,
            "direct",
            handle,
            &writes.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
            crate::github::AFT_PRINCIPAL,
            "allow",
            false,
        )
        .unwrap();
    }
}

pub(in crate::storage::github_store) fn binding(
    agent: &str,
    handle: &str,
    repos: &[&str],
) -> Value {
    json!({"service":"github","agent":agent,"identity":format!("github_app:{handle}"),"resources":repos})
}

/// What this version serves with the shipped catalog, or only one request of it.
pub(in crate::storage::github_store) fn served(only: Option<&str>) -> CheckedGitHub {
    let mut rules = crate::github::vocabulary::rules().clone();
    if let Some(only) = only {
        rules.actions.retain(|action| action.action == only);
    }
    check_github(&rules, &catalog().manifest.actions_baseline)
}

/// The vault gives this view of its bot grants. All Fonsos live here.
pub(in crate::storage::github_store) fn observe(
    store: &PlexusStore,
    generation: u64,
    bindings: Vec<Value>,
) -> Result<(), crate::storage::github_bot_grants::BindingsKept> {
    let view = json!({"result":{"mode":"grants","generation":generation,"bindings":bindings}});
    store
        .observe_github_bot_grants(&decode_active(view).unwrap(), &|_| BotResidence::Local)
        .unwrap()
}

pub(in crate::storage::github_store) fn apply(
    store: &PlexusStore,
    checked: &CheckedGitHub,
) -> ApplyPlan {
    store.apply_bot_permissions(checked).unwrap()
}

fn generations(store: &PlexusStore, handle: &str) -> (i64, i64) {
    store.inner.with_read(|conn| conn.query_row(
        "SELECT g.generation,c.generation FROM github_repo_binding_generation g,github_app_handle h
         JOIN connections c ON c.principal=h.connection_principal AND c.connection_id=h.connection_id
         WHERE h.app_handle_id=?1", [handle], |r| Ok((r.get(0)?,r.get(1)?)),
    )).unwrap()
}

pub(in crate::storage::github_store) fn ids(store: &PlexusStore, agent: &str) -> Vec<String> {
    store
        .grants_held_by_agent(agent)
        .unwrap()
        .into_iter()
        .map(|g| g.grant_id)
        .collect()
}

/// Which grants a bot had before the vault bound it doesn't matter: they stay,
/// and it gets what is missing under its own id.
#[test]
fn a_bot_gets_what_it_lacks_and_keeps_what_an_operator_gave_it() {
    let (_dir, store) = store("bot-apply");
    hand_onboard(
        &store,
        "agent-a",
        "app-a",
        "org/one",
        &["add_issue_comment"],
    );
    hand_onboard(
        &store,
        "unbound",
        "app-other",
        "org/other",
        &["add_issue_comment"],
    );
    // An older version named the grants it made after the version of a policy.
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE grants SET grant_id='policy:github:agent-a:'||connection_id||':v7'
              WHERE agent_id='agent-a' AND rowid=(SELECT min(rowid) FROM grants WHERE agent_id='agent-a')",
            [],
        )
    });
    let before = ids(&store, "agent-a");
    let other = ids(&store, "unbound");
    observe(&store, 1, vec![binding("agent-a", "app-a", &["org/one"])]).unwrap();
    let checked = served(None);
    let plan = store.bot_permissions_preview(&checked).unwrap();
    let [row] = plan.agents.as_slice() else {
        panic!("{plan:#?}")
    };
    assert!(row.held.is_none() && row.conflicts.is_empty(), "{row:#?}");
    assert!(!row.add_selectors.contains(&"add_issue_comment".into()));
    let own = format!(
        "policy:github:agent-a:{}:grants",
        row.target.as_ref().unwrap().connection
    );
    assert_eq!(row.derived_grant.as_ref().unwrap().id, own);
    assert_eq!(ids(&store, "agent-a"), before, "a preview writes nothing");

    let bindings = generations(&store, "app-a").0;
    let left = apply(&store, &checked);
    assert_eq!(
        (left.unchanged_agents, left.has_eligible_agents()),
        (1, false)
    );
    let mut expected = before;
    expected.push(own);
    expected.sort_unstable();
    let mut held = ids(&store, "agent-a");
    held.sort_unstable();
    assert_eq!(held, expected);
    assert_eq!(
        ids(&store, "unbound"),
        other,
        "the vault binds it to nothing"
    );
    let after = generations(&store, "app-a");
    assert_eq!(after.0, bindings);
    assert_eq!(apply(&store, &checked).unchanged_agents, 1);
    assert_eq!(generations(&store, "app-a"), after);
}

/// Each write is checked by itself before it's sent. If the second one had no
/// allow policy, a bot that somebody set up by hand could set a label on another
/// person's issue but not take it off.
#[test]
fn a_permission_with_two_writes_allows_both_on_a_bot_set_up_by_hand() {
    let (_dir, store) = store("bot-two-writes");
    hand_onboard(&store, "agent-a", "app-a", "org/one", &[]);
    observe(&store, 1, vec![binding("agent-a", "app-a", &["org/one"])]).unwrap();
    apply(&store, &served(Some("issue_label")));
    let writes = ["add_labels_to_issue", "remove_labels_from_issue"];
    store.sql_for_test(|conn| {
        for write in writes {
            let effect: Option<String> = conn
                .query_row(
                    "SELECT effect FROM policies WHERE principal='direct' AND action_selector=?1",
                    [write],
                    |row| row.get(0),
                )
                .optional()?;
            assert_eq!(effect.as_deref(), Some("allow"), "{write}");
        }
        for action in writes
            .iter()
            .chain(&["github.issue.get", "github.label.list"])
        {
            let held: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM grants g, json_each(g.action_selectors) s
                  WHERE g.grantee_principal=?1 AND g.agent_id IS NULL
                    AND g.authority_kind='invoke' AND g.risk_ceiling='write' AND s.value=?2)",
                [crate::github::AFT_PRINCIPAL, *action],
                |row| row.get(0),
            )?;
            assert!(held, "{action}");
        }
        Ok(())
    });
}

#[test]
fn github_binding_wake_tracks_committed_binds_not_previews_or_refusals() {
    let (_dir, store) = store("github-binding-wake");
    hand_onboard(&store, "agent-a", "app-a", "org/one", &[]);
    assert!(store.take_github_bot_binding_wake());
    let mut bind = crate::storage::github_store::GithubHandleBind {
        app_handle_id: "app-a".into(),
        repositories: vec!["org/two".into()],
        installation: vec!["org/two".into()],
        dry_run: true,
    };
    store.bind_github_handle_repos(&bind).unwrap().unwrap();
    assert!(!store.take_github_bot_binding_wake());
    bind.dry_run = false;
    bind.repositories.push("org/not-installed".into());
    assert!(store.bind_github_handle_repos(&bind).unwrap().is_err());
    assert!(!store.take_github_bot_binding_wake());
    assert!(store.github_handle_for_repo("org/two").unwrap().is_none());
    bind.repositories.pop();
    store.bind_github_handle_repos(&bind).unwrap().unwrap();
    assert!(store.take_github_bot_binding_wake());
    store.bind_github_handle_repos(&bind).unwrap().unwrap();
    assert!(
        !store.take_github_bot_binding_wake(),
        "already bound is not a write"
    );
    store
        .unbind_github_handle_repo("direct", "app-a", "org/two", "preview", true)
        .unwrap()
        .unwrap();
    assert!(!store.take_github_bot_binding_wake());
    store
        .unbind_github_handle_repo("direct", "app-a", "org/two", "commit", false)
        .unwrap()
        .unwrap();
    assert!(store.take_github_bot_binding_wake());
}

/// The bindings come from the vault's view as a whole. The grants then follow
/// for each bot that has one.
#[test]
fn a_view_wakes_the_package_check_only_when_it_changes_a_binding() {
    let (_dir, store) = store("view-wake");
    hand_onboard(&store, "agent-a", "app-a", "org/one", &[]);
    hand_onboard(&store, "agent-b", "app-b", "org/two", &[]);
    assert!(store.take_github_bot_binding_wake());
    let same = || {
        vec![
            binding("agent-a", "app-a", &["org/one"]),
            binding("agent-b", "app-b", &["org/two"]),
        ]
    };
    observe(&store, 1, same()).unwrap();
    assert!(!store.take_github_bot_binding_wake());
    apply(&store, &served(None));
    assert!(
        !store.take_github_bot_binding_wake(),
        "new grants don't change bindings"
    );
    // The person took the second bot's permission back.
    observe(&store, 2, vec![binding("agent-a", "app-a", &["org/one"])]).unwrap();
    assert!(store.take_github_bot_binding_wake());
    assert!(store.github_handle_for_repo("org/two").unwrap().is_none());
}

#[test]
fn a_failed_second_agent_rolls_back_the_entire_sql_apply() {
    let (_dir, store) = store("apply-atomic");
    for (agent, handle, repo) in [
        ("agent-a", "app-a", "org/one"),
        ("agent-b", "app-b", "org/two"),
    ] {
        hand_onboard(&store, agent, handle, repo, &[]);
    }
    let bindings = vec![
        binding("agent-a", "app-a", &["org/one"]),
        binding("agent-b", "app-b", &["org/two"]),
    ];
    observe(&store, 1, bindings).unwrap();
    let checked = served(None);
    let state = |store: &PlexusStore| {
        ["app-a", "app-b"].map(|handle| {
            let agent = handle.replace("app", "agent");
            (ids(store, &agent), generations(store, handle))
        })
    };
    let before = state(&store);
    store.sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER refuse_second BEFORE INSERT ON grants
             WHEN NEW.agent_id='agent-b' BEGIN SELECT RAISE(ABORT,'injected failure'); END;",
        )
    });
    let error = store.apply_bot_permissions(&checked).unwrap_err();
    assert!(error.to_string().contains("injected failure"), "{error}");
    assert_eq!(state(&store), before);

    store.sql_for_test(|conn| conn.execute_batch("DROP TRIGGER refuse_second"));
    assert_eq!(apply(&store, &checked).unchanged_agents, 2);
    for ((ids_before, before), (ids_after, after)) in before.iter().zip(state(&store)) {
        assert_eq!(ids_after.len(), ids_before.len() + 1);
        assert_eq!(after.0, before.0);
        assert_eq!(after.1, before.1 + 1, "the ceiling grew once");
    }
}

/// A grant that somebody took back stays away, also after the restore of a
/// database that still has it.
#[test]
fn an_older_database_does_not_revive_a_revoked_bot_grant() {
    let (dir, store) = store("bot-restore");
    hand_onboard(&store, "agent-a", "app-a", "org/one", &[]);
    let bindings = || vec![binding("agent-a", "app-a", &["org/one"])];
    observe(&store, 1, bindings()).unwrap();
    let checked = served(None);
    apply(&store, &checked);
    let own = ids(&store, "agent-a")
        .into_iter()
        .find(|id| id.ends_with(":grants"))
        .unwrap();
    let backup = dir.join("backup.db");
    store
        .inner
        .with_conn(|conn| conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]))
        .unwrap();
    assert!(store.revoke_grant("direct", &own).unwrap());
    drop(store);
    // The backup is a consistent database beside the original journal, so
    // opening it exercises the normal replay without copying a live file.
    let restored = open(&backup);
    assert!(!ids(&restored, "agent-a").contains(&own));
    observe(&restored, 2, bindings()).unwrap();
    let refused = apply(&restored, &checked);
    assert_eq!(
        refused.agents[0].conflicts[0].reason,
        "derived_grant_id_revoked"
    );
    assert!(!ids(&restored, "agent-a").contains(&own));
}
