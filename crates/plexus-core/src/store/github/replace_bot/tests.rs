use super::super::bot_permissions::tests::{apply, binding, ids, observe, open, served, store};
use super::*;
use crate::credentials::InstallationRepositories;
use crate::github::control::{
    AttestedApp, AttestedImport, ExistingAttestedApp, InstallationReader,
};
use crate::storage::target_rules::{NewTargetRule, RuleHolder, RuleOrigin, RuleTarget};
use std::collections::BTreeSet;

const AGENT: &str = "agent_0123456789abcdef";
const FIRST: &str = "github-handle-first";

struct Installed(bool);

impl InstallationReader for Installed {
    fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
        match self.0 {
            true => Ok(InstallationRepositories::selected(["org/one"])),
            false => Err("installation_repositories_github_unavailable".into()),
        }
    }
}

fn app(slug: &str, app_id: i64) -> AttestedApp<'_> {
    AttestedApp {
        slug,
        agent: AGENT,
        app_id,
    }
}

fn import(store: &PlexusStore, slug: &str, app_id: i64) {
    let imported = app(slug, app_id).import(store, &Installed(true), 1, &|| true);
    assert!(matches!(
        imported,
        Ok(AttestedImport::Imported { proven: true })
    ));
}

fn bot(store: &PlexusStore) -> GithubHandle {
    let handles = store.github_handles_for_agent(AGENT).unwrap();
    assert_eq!(handles.len(), 1, "a Fonso has one bot at any time");
    store
        .github_handle_and_bindings(&handles[0].app_handle_id)
        .unwrap()
        .unwrap()
        .0
}

fn try_replace(store: &PlexusStore, slug: &str, app_id: i64) -> Result<(), String> {
    let old = bot(store);
    match app(slug, app_id).replace(store, &Installed(true), 2, &|| true, &old)? {
        AttestedImport::Imported { proven: true } => Ok(()),
        _ => panic!("the new App is installed and wasn't there before"),
    }
}

fn replace(store: &PlexusStore, slug: &str, app_id: i64) {
    try_replace(store, slug, app_id).unwrap();
    let new = bot(store);
    assert_eq!((&*new.app_handle_id, new.app_id), (slug, app_id));
}

/// The person approved this repository for the Fonso's present bot, and the
/// vault's list of bot permissions has it now.
fn approve_cards(store: &PlexusStore, generation: u64, repository: &str) {
    let slug = bot(store).app_handle_id;
    observe(
        store,
        generation,
        vec![binding(AGENT, &slug, &[repository])],
    )
    .unwrap();
    let plan = apply(store, &served(None));
    assert!(
        plan.agents.iter().all(|row| row.conflicts.is_empty()),
        "{:?}",
        plan.agents
    );
}

fn live_grants(store: &PlexusStore, connection: &str) -> BTreeSet<String> {
    store.sql_for_test(|conn| {
        let ids = strings(
            conn,
            "SELECT grant_id FROM grants WHERE connection_id=?1",
            [connection],
        )?;
        Ok(ids.into_iter().collect())
    })
}

fn holds(store: &PlexusStore, connection: &str, module: &str, kind: &str) -> bool {
    store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grants WHERE connection_id=?1 AND grantee_principal=?2
               AND authority_kind=?3 AND agent_id IS NULL)",
            [connection, module, kind],
            |row| row.get(0),
        )
    })
}

/// Every rule of the bot, by who it is for: (principal, action, effect).
fn rules(store: &PlexusStore, connection: &str) -> BTreeSet<(String, String, String)> {
    store.sql_for_test(|conn| {
        conn.prepare(
            "SELECT principal,action_selector,effect FROM policies WHERE connection_id=?1",
        )?
        .query_map([connection], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect()
    })
}

fn has(rules: &BTreeSet<(String, String, String)>, rule: (&str, &str, &str)) -> bool {
    rules.contains(&(rule.0.into(), rule.1.into(), rule.2.into()))
}

fn number(store: &PlexusStore, sql: &str) -> i64 {
    store.sql_for_test(|conn| conn.query_row(sql, [], |row| row.get(0)))
}

const BINDING_GENERATION: &str =
    "SELECT generation FROM github_repo_binding_generation WHERE singleton=1";

#[test]
fn the_new_bot_starts_with_nothing_of_the_old_one_and_survives_a_restart() {
    for slug in ["second", "first"] {
        let (dir, store) = store("replace-bot");
        import(&store, "first", 1);
        approve_cards(&store, 1, "org/one");
        let old_grants = live_grants(&store, FIRST);
        assert!(!ids(&store, AGENT).is_empty());
        let before = number(&store, BINDING_GENERATION);

        replace(&store, slug, 2);
        let connection = format!("github-handle-{slug}");
        assert!(number(&store, BINDING_GENERATION) > before);
        assert_eq!(
            number(&store, "SELECT count(*) FROM github_repo_binding"),
            0
        );
        assert!(ids(&store, AGENT).is_empty());
        let new_grants = live_grants(&store, &connection);
        assert_eq!(new_grants.len(), 4, "{new_grants:?}");
        assert!(new_grants.is_disjoint(&old_grants));
        assert!(rules(&store, &connection).is_empty());
        if slug != "first" {
            assert!(live_grants(&store, FIRST).is_empty());
            let old = store.connection("direct", FIRST).unwrap().unwrap();
            assert_eq!(old.status, "disabled");
            // The app lists no connection that is only kept for the records.
            let overview = store.connections_overview(1, false).unwrap();
            let overview = serde_json::to_string(&overview).unwrap();
            assert!(overview.contains("second"), "{overview}");
            assert!(!overview.contains(FIRST), "{overview}");
        }
        let audits = store.list_audit("direct").unwrap();
        let audits: Vec<_> = audits
            .iter()
            .filter(|row| row.action.as_deref() == Some("replace_github_bot"))
            .collect();
        assert_eq!(audits.len(), 1);

        // The same list again.
        let new = bot(&store);
        assert!(matches!(
            app(slug, 2).existing(&store),
            Ok(Some(ExistingAttestedApp::Enabled))
        ));
        assert!(matches!(
            app(slug, 2).replace(&store, &Installed(true), 3, &|| true, &new),
            Ok(AttestedImport::AlreadyImported)
        ));
        assert_eq!(live_grants(&store, &connection), new_grants);

        // The person's approval gives the new App its own permissions, also where the
        // bot's names are those of the old one.
        approve_cards(&store, 2, "org/two");
        let of_agent = ids(&store, AGENT);
        assert!(!of_agent.is_empty());
        assert!(has(
            &rules(&store, &connection),
            ("direct", "create_issue", "allow")
        ));

        // A start applies the revocation journal and seeds the defaults.
        drop(store);
        let store = open(&dir.join("store.db"));
        store.ensure_default_grants().unwrap();
        assert_eq!(ids(&store, AGENT), of_agent);
        let mut expected = new_grants;
        expected.extend(of_agent);
        assert_eq!(live_grants(&store, &connection), expected);
        // The Permissions page still finds the Automations default.
        let defaults = store.github_bot_defaults().unwrap();
        assert_eq!(defaults.len(), 1);
        assert_eq!(defaults[0].connection_id, connection);
    }
}

#[test]
fn a_restored_database_does_not_bring_the_old_grants_back() {
    for slug in ["second", "first"] {
        let (dir, store) = store("replace-bot-restore");
        import(&store, "first", 1);
        approve_cards(&store, 1, "org/one");
        let backup = dir.join("backup.db");
        store
            .inner
            .with_conn(|conn| conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]))
            .unwrap();
        replace(&store, slug, 2);
        drop(store);

        // The backup lies beside the journal, as a restored database does.
        let restored = open(&backup);
        assert_eq!(bot(&restored).app_id, 1, "the old rows are back");
        assert!(live_grants(&restored, FIRST).is_empty());
        restored.ensure_default_grants().unwrap();
        assert!(live_grants(&restored, FIRST).is_empty());
        // The next list replaces the bot again. The journal doesn't say who
        // revoked the module permissions, but it wasn't the person.
        replace(&restored, slug, 2);
        assert_eq!(
            live_grants(&restored, &format!("github-handle-{slug}")).len(),
            4
        );
    }
}

#[test]
fn what_the_person_restricted_stays_restricted_and_allows_are_not_carried() {
    for slug in ["second", "first"] {
        let (dir, store) = store("replace-bot-rules");
        import(&store, "first", 1);
        for (action, effect) in [
            ("add_issue_labels", "ask_first"),
            ("edit_pull_request", "allow"),
        ] {
            store.sql_for_test(|conn| {
                conn.execute(
                    "INSERT INTO policies (policy_id,principal,connection_id,action_selector,effect,generation,updated_at_ms)
                     VALUES ('github-import:first:module-policy:' || ?2,'direct',?1,?2,?3,1,1)",
                    [FIRST, action, effect],
                )
            });
        }
        approve_cards(&store, 1, "org/one");
        let set = |principal: &str, action: &str, effect: &str, until: Option<i64>| {
            store
                .set_policy(principal, FIRST, action, effect, until)
                .unwrap();
        };
        let later = now_ms() + 3_600_000;
        set("direct", "create_issue", "block", None);
        set(AGENT, "edit_issue", "ask_first", None);
        set("direct", "close_issue", "block", Some(later));
        set("direct", "github.repo.get", "allow", None);
        // Lifted again by the person.
        set("direct", "reopen_issue", "block", None);
        set("direct", "reopen_issue", "allow", None);
        // A rule of the import that the person made stricter is theirs.
        set("direct", "edit_pull_request", "ask_first", None);
        let rule = |effect, action: &str| NewTargetRule {
            holder: RuleHolder::Agent(AGENT.into()),
            action: action.into(),
            target: RuleTarget::Action,
            effect,
            made_by: RuleOrigin::App,
        };
        for (effect, action) in [
            (RuleEffect::Deny, "add_reaction"),
            (RuleEffect::Allow, "github.issue.get"),
        ] {
            store
                .add_target_rule("direct", FIRST, &rule(effect, action))
                .unwrap();
        }
        assert!(store
            .disable_catalog_action("direct", FIRST, "create_pull_request")
            .unwrap());
        // Automations and the scheduled reads were switched off for this bot.
        for (module, kind) in [("reserved:basal", "invoke"), ("direct", "poll")] {
            let grant: String = store.sql_for_test(|conn| {
                conn.query_row(
                    "SELECT grant_id FROM grants WHERE connection_id=?1 AND grantee_principal=?2
                       AND authority_kind=?3 AND agent_id IS NULL",
                    [FIRST, module, kind],
                    |row| row.get(0),
                )
            });
            assert!(store.revoke_grant("direct", &grant).unwrap());
            // Permissions that end in the same millisecond count as a removed bot's, not as
            // some that the person took back one by one.
            let revoked = now_ms();
            while now_ms() == revoked {
                std::thread::yield_now();
            }
        }

        let check = |store: &PlexusStore, connection: &str| {
            let rules = rules(store, connection);
            assert!(has(&rules, ("direct", "create_issue", "block")));
            assert!(has(&rules, (AGENT, "edit_issue", "ask_first")));
            assert!(has(&rules, ("direct", "close_issue", "block")));
            assert!(!has(&rules, ("direct", "github.repo.get", "allow")));
            assert!(has(&rules, ("direct", "edit_pull_request", "ask_first")));
            assert!(!has(&rules, ("direct", "reopen_issue", "block")));
            assert!(!has(&rules, ("direct", "add_issue_labels", "ask_first")));
            let live = store
                .list_target_rules("direct", None)
                .unwrap()
                .into_iter()
                .map(|row| (row.connection_id, row.rule.action, row.rule.effect))
                .collect::<Vec<_>>();
            assert_eq!(
                live,
                [(
                    connection.to_owned(),
                    "add_reaction".into(),
                    RuleEffect::Deny
                )]
            );
            let off = store
                .catalog_action("direct", connection, "create_pull_request")
                .unwrap()
                .unwrap();
            assert_eq!(off.status, "disabled");
            let on = store
                .catalog_action("direct", connection, "create_issue")
                .unwrap()
                .unwrap();
            assert_eq!(on.status, "active");
            for (module, kind, held) in [
                ("reserved:aft", "invoke", true),
                ("reserved:prefrontal", "invoke", true),
                ("reserved:basal", "invoke", false),
                ("direct", "poll", false),
            ] {
                assert_eq!(holds(store, connection, module, kind), held, "{module}");
            }
        };
        replace(&store, slug, 2);
        let connection = format!("github-handle-{slug}");
        check(&store, &connection);
        assert!(rules(&store, &connection)
            .iter()
            .all(|(_, _, effect)| effect != "allow"));
        let until: i64 = store.sql_for_test(|conn| {
            conn.query_row(
                "SELECT expires_at FROM policies WHERE connection_id=?1 AND action_selector='close_issue'",
                [&connection],
                |row| row.get(0),
            )
        });
        assert_eq!(until, later);
        let audits = store.list_audit("direct").unwrap();
        let summary = audits
            .iter()
            .find(|row| row.action.as_deref() == Some("replace_github_bot"))
            .and_then(|row| row.args_redaction_summary.clone())
            .unwrap();
        assert_eq!(
            summary,
            format!(
                "replaced first (App 1) with {slug} (App 2); carried rules: 5; \
                 actions kept off: create_pull_request; \
                 module permissions kept revoked: direct poll, reserved:basal invoke"
            )
        );

        // Neither new permissions, nor a start, nor one more App lift them.
        approve_cards(&store, 2, "org/two");
        check(&store, &connection);
        drop(store);
        let store = open(&dir.join("store.db"));
        store.ensure_default_grants().unwrap();
        check(&store, &connection);
        replace(&store, "third", 3);
        check(&store, "github-handle-third");
    }
}

/// An allow for one action counts more than a rule for all of them, and that is
/// how the person's approvals reach the store.
#[test]
fn a_block_of_all_actions_also_holds_against_the_permissions_of_the_new_app() {
    let (_dir, store) = store("replace-bot-wildcard");
    import(&store, "first", 1);
    store.set_policy(AGENT, FIRST, "*", "block", None).unwrap();
    replace(&store, "second", 2);
    approve_cards(&store, 1, "org/one");
    assert!(!ids(&store, AGENT).is_empty());
    let of_fonso = |store: &PlexusStore| -> Vec<_> {
        rules(store, "github-handle-second")
            .into_iter()
            .filter(|(principal, _, _)| principal == AGENT)
            .map(|(_, action, effect)| (action, effect))
            .collect()
    };
    assert_eq!(of_fonso(&store), [("*".to_owned(), "block".to_owned())]);

    // Once the person lifts it, the approved actions work.
    store
        .set_policy(AGENT, "github-handle-second", "*", "allow", None)
        .unwrap();
    approve_cards(&store, 2, "org/one");
    assert!(of_fonso(&store).contains(&("create_issue".to_owned(), "allow".to_owned())));
}

/// The person's restrictions are also recorded in a file beside the database,
/// for the case that an older database is restored.
#[test]
fn restrictions_survive_a_restart_and_a_restored_database() {
    for slug in ["second", "first"] {
        let (dir, store) = store("replace-bot-journal");
        import(&store, "first", 1);
        let backup = |store: &PlexusStore, name: &str| {
            let path = dir.join(name);
            store
                .inner
                .with_conn(|conn| conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()]))
                .unwrap();
            path
        };
        let before_the_rules = backup(&store, "before-rules.db");
        for (principal, action, effect) in [
            ("direct", "create_issue", "block"),
            (AGENT, "edit_issue", "ask_first"),
        ] {
            store
                .set_policy(principal, FIRST, action, effect, None)
                .unwrap();
        }
        let deny = NewTargetRule {
            holder: RuleHolder::Agent(AGENT.into()),
            action: "add_reaction".into(),
            target: RuleTarget::Action,
            effect: RuleEffect::Deny,
            made_by: RuleOrigin::App,
        };
        store.add_target_rule("direct", FIRST, &deny).unwrap();
        replace(&store, slug, 2);

        let connection = format!("github-handle-{slug}");
        // Everywhere, so that nothing stays or comes back on the old bot.
        let restrictions = |store: &PlexusStore| {
            let policies: BTreeSet<String> = store.sql_for_test(|conn| {
                Ok(strings(
                    conn,
                    "SELECT connection_id || ' ' || principal || ' ' || action_selector || ' ' || effect
                     FROM policies",
                    [],
                )?
                .into_iter()
                .collect())
            });
            let denies: Vec<_> = store
                .list_target_rules("direct", None)
                .unwrap()
                .into_iter()
                .map(|row| (row.connection_id, row.rule))
                .collect();
            (policies, denies)
        };
        let expected = (
            BTreeSet::from([
                format!("{connection} direct create_issue block"),
                format!("{connection} {AGENT} edit_issue ask_first"),
            ]),
            vec![(connection.clone(), deny.clone())],
        );
        assert_eq!(restrictions(&store), expected);
        let after = backup(&store, "after.db");
        drop(store);
        for path in [dir.join("store.db"), after] {
            let store = open(&path);
            assert_eq!(restrictions(&store), expected, "{path:?}");
        }

        // The old bot is back, from a time when it had no rules yet.
        let restored = open(&before_the_rules);
        replace(&restored, slug, 2);
        assert_eq!(restrictions(&restored), expected, "{slug}");
    }
}

/// A move revokes a bot's grants, too, and a bot can arrive without its key.
#[test]
fn a_module_permission_that_a_move_revoked_comes_with_the_new_app() {
    let (_dir, store) = store("replace-bot-moved");
    import(&store, "first", 1);
    for grant in live_grants(&store, FIRST) {
        store
            .inner
            .with_conn_fenced(|conn| {
                store.revoke_grant_on_conn(conn, "direct", &grant, MOVE_ACTOR, None)
            })
            .unwrap();
    }
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs,app_handle_id)
             VALUES ('cut-1',?1,'receiver','activated','[]','first')",
            [AGENT],
        )
    });
    replace(&store, "first", 2);
    assert_eq!(live_grants(&store, FIRST).len(), 4);
}

/// Catches a permission that a new bot gets although the person took it away,
/// because the old bot went while the clock was a day ahead.
#[test]
fn the_persons_removal_counts_after_an_older_one_from_the_future() {
    let (_dir, store) = store("replace-bot-clock");
    import(&store, "first", 1);
    replace(&store, "first", 2);
    let grant: String = store.sql_for_test(|conn| {
        conn.execute_batch(
            "DROP TRIGGER grant_revocations_no_update;
             UPDATE grant_revocations SET revoked_at_ms=revoked_at_ms+86400000;",
        )?;
        conn.query_row(
            "SELECT grant_id FROM grants WHERE connection_id=?1 AND agent_id IS NULL
               AND grantee_principal='reserved:basal' AND authority_kind='invoke'",
            [FIRST],
            |row| row.get(0),
        )
    });
    assert!(store.revoke_grant("direct", &grant).unwrap());
    replace(&store, "first", 3);
    assert!(!holds(&store, FIRST, "reserved:basal", "invoke"));
    assert!(holds(&store, FIRST, "reserved:aft", "invoke"));
}

#[test]
fn a_slug_can_come_back_and_no_generation_is_used_twice() {
    let (_dir, store) = store("replace-bot-slug");
    import(&store, "first", 1);
    let mut seen = BTreeSet::from([bot(&store).credential_generation]);
    let mut last = 0;
    for (slug, app_id) in [("second", 2), ("first", 3), ("first", 4)] {
        replace(&store, slug, app_id);
        let handle = bot(&store);
        if slug == "first" {
            assert!(seen.insert(handle.credential_generation));
            let generation = store
                .connection("direct", FIRST)
                .unwrap()
                .unwrap()
                .generation;
            assert!(generation > last);
            last = generation;
        }
        let connection = store
            .connection("direct", &handle.connection_id)
            .unwrap()
            .unwrap();
        assert_eq!(connection.status, "active");
        assert_eq!(live_grants(&store, &handle.connection_id).len(), 4);
    }
}

#[test]
fn nothing_changes_while_the_fonso_moves_or_a_request_is_on_its_way() {
    let (dir, store) = store("replace-bot-refused");
    import(&store, "first", 1);
    let journal = dir.join(crate::grant_journal::NAME);
    let state = || {
        (
            live_grants(&store, FIRST),
            std::fs::read(&journal).unwrap(),
            number(&store, "SELECT count(*) FROM audit_journal"),
        )
    };
    let before = state();
    for (side, step, handle, code) in [
        ("receiver", "imported", None, "agent_moving"),
        ("source", "prepared", None, "agent_moving"),
        ("source", "released", Some("first"), "agent_moved"),
    ] {
        store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs,app_handle_id)
                 VALUES ('cut-1',?1,?2,?3,'[]',?4)",
                params![AGENT, side, step, handle],
            )
        });
        assert_eq!(
            try_replace(&store, "second", 2).unwrap_err(),
            code,
            "{step}"
        );
        store.sql_for_test(|conn| conn.execute("DELETE FROM agent_moves", []));
        assert_eq!(state(), before, "{step}");
    }
    {
        let _admission = store.admit_github_dispatch("direct", FIRST).unwrap();
        assert_eq!(try_replace(&store, "second", 2).unwrap_err(), IN_FLIGHT);
        assert_eq!(state(), before);
    }
    // The bot is another one than the list was compared with.
    let mut stale = bot(&store);
    stale.app_id = 77;
    let refused = app("second", 2).replace(&store, &Installed(true), 2, &|| true, &stale);
    assert_eq!(refused.err().unwrap(), CHANGED);
    assert_eq!(state(), before);

    // An App that isn't installed yet is imported as not proven.
    let old = bot(&store);
    let imported = app("second", 2).replace(&store, &Installed(false), 2, &|| true, &old);
    assert!(matches!(
        imported,
        Ok(AttestedImport::Imported { proven: false })
    ));
    assert_eq!(bot(&store).status, "disabled");
}

#[test]
fn watches_and_open_approvals_dont_stay_with_the_old_bot() {
    for slug in ["second", "first"] {
        let (_dir, store) = store("replace-bot-watches");
        import(&store, "first", 1);
        store
            .insert_connection(
                "direct",
                "conn-github",
                "github",
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        store.sql_for_test(|conn| {
            for (id, connection) in [("own-key", "conn-github"), ("old-bot", FIRST)] {
                conn.execute(
                    "INSERT INTO trigger_subscriptions (subscription_id,principal,connection_id,action,
                        cadence_s,cursor_kind,cursor_state,fixed_args,schema_hash,status,generation,created_at_ms)
                     VALUES (?1,'direct',?2,'list_issues',300,'ordered_timestamp','{}',
                        '{\"owner\":\"org\",\"repo\":\"one\"}','hash','active',0,1)",
                    [id, connection],
                )?;
            }
            for (id, connection, status) in [
                ("asked", FIRST, "pending"),
                ("allowed", FIRST, "approved"),
                ("elsewhere", "conn-github", "pending"),
            ] {
                conn.execute(
                    "INSERT INTO action_requests (request_id,principal,connection_id,action,args_snapshot,
                        args_hash,schema_hash,requester,status,expires_at,created_at_ms,agent_id)
                     VALUES (?1,'direct',?2,'create_issue','{}','h','s','reserved:aft',?3,?4,1,?5)",
                    params![id, connection, status, i64::MAX, AGENT],
                )?;
            }
            Ok(())
        });
        replace(&store, slug, 2);
        let column =
            |sql: &str| -> Vec<String> { store.sql_for_test(|conn| strings(conn, sql, [])) };
        assert_eq!(
            column("SELECT subscription_id FROM trigger_subscriptions WHERE status='active'"),
            ["own-key"]
        );
        // The other computers of the person learn it.
        assert_eq!(
            column("SELECT status FROM trigger_subscriptions WHERE subscription_id='old-bot'"),
            ["retired"]
        );
        assert_eq!(
            column("SELECT request_id FROM action_requests WHERE status='denied' ORDER BY 1"),
            ["allowed", "asked"]
        );
    }
}

/// Nobody is asked before a bot whose key is stored in the vault comes back into a
/// new store, together with the permissions that were approved for it.
#[test]
fn a_bot_that_comes_back_into_a_new_store_keeps_what_the_person_forbade() {
    let (dir, store) = store("import-bot-new-store");
    import(&store, "first", 1);
    for (principal, action, effect) in [
        ("direct", "create_issue", "block"),
        (AGENT, "edit_issue", "ask_first"),
        ("direct", "close_issue", "block"),
        ("direct", "close_issue", "allow"),
    ] {
        store
            .set_policy(principal, FIRST, action, effect, None)
            .unwrap();
    }
    let deny = NewTargetRule {
        holder: RuleHolder::Agent(AGENT.into()),
        action: "add_reaction".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Deny,
        made_by: RuleOrigin::App,
    };
    store.add_target_rule("direct", FIRST, &deny).unwrap();
    drop(store);

    let check = |store: &PlexusStore| {
        let forbidden: BTreeSet<_> = rules(store, FIRST)
            .into_iter()
            .filter(|(_, _, effect)| effect != "allow")
            .collect();
        let rule = |principal: &str, action: &str, effect: &str| {
            (principal.to_owned(), action.to_owned(), effect.to_owned())
        };
        assert_eq!(
            forbidden,
            BTreeSet::from([
                rule("direct", "create_issue", "block"),
                rule(AGENT, "edit_issue", "ask_first"),
            ])
        );
        let denies: Vec<_> = store
            .list_target_rules("direct", None)
            .unwrap()
            .into_iter()
            .map(|row| (row.connection_id, row.rule))
            .collect();
        assert_eq!(denies, [(FIRST.to_owned(), deny.clone())]);
    };
    let path = dir.join("store.db");
    for _ in 0..2 {
        for name in ["store.db", "store.db-wal", "store.db-shm"] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        let store = open(&path);
        let catalog =
            crate::ingest_value(crate::manifest::catalog_fixture("github_rest.jsonc")).unwrap();
        store.upsert_manifest("system", &catalog).unwrap();
        import(&store, "first", 1);
        check(&store);
        // The permissions that were approved for the bot don't undo a block.
        approve_cards(&store, 1, "org/one");
        assert!(!has(&rules(&store, FIRST), (AGENT, "edit_issue", "allow")));
        check(&store);
        drop(store);
        check(&open(&path));
    }
}
