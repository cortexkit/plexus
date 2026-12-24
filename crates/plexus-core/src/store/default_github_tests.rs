use super::*;
use crate::permissions::{self, RevokeOutcome};
use crate::test_scratch::Scratch;
use std::collections::BTreeMap;

const BOT: &str = "github-handle-example";
const HAND_MADE_POLL: &str = r#"["get_repository","pull_request_read","issue_read","get_latest_release","list_pull_requests","list_issues"]"#;

#[test]
fn fresh_store_has_three_github_label_defaults() {
    let store =
        PlexusStore::open(&plexus_store_descriptor(crate::test_scratch::store_path())).unwrap();
    store.ensure_default_grants().unwrap();
    let rows = store.list_label_grants(Some("direct"), None).unwrap();
    let actions: BTreeMap<_, _> = rows
        .iter()
        .filter(|row| row.label == "github")
        .map(|row| {
            assert_eq!(row.grantee_principal, "reserved:basal");
            assert!(row.expires_at.is_none());
            (
                row.authority_kind.as_str(),
                row.action_selectors
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(rows.len(), 8);
    assert_eq!(
        actions,
        BTreeMap::from([
            (
                "poll",
                vec![
                    "list_issues",
                    "list_pull_requests",
                    "get_latest_release",
                    "issue_read",
                    "pull_request_read",
                    "get_repository"
                ]
            ),
            (
                "invoke",
                vec![
                    "get_job",
                    "github.actions.job_log",
                    "list_workflow_run_artifacts",
                    "github.actions.artifact_file",
                    "get_workflow_run_metadata",
                    "list_workflow_runs_for_workflow"
                ]
            ),
            (
                "events_consume",
                vec![
                    "list_issues",
                    "list_pull_requests",
                    "list_workflow_runs",
                    "get_latest_release"
                ]
            ),
        ])
    );
}

/// Automations without a Fonso read events with this permission. It once left
/// out releases, so their notices went out and reading the event was refused.
#[test]
fn an_older_events_default_gets_releases_and_a_revoked_one_stays_revoked() {
    let store =
        PlexusStore::open(&plexus_store_descriptor(crate::test_scratch::store_path())).unwrap();
    fleet_connection(&store, "conn-github-releases", &["get_latest_release"]);
    store.ensure_default_grants().unwrap();
    let id = "lg_default-github:basal:events_consume";
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE label_grants SET action_selectors=?2 WHERE grant_id=?1",
            (
                id,
                r#"["list_issues","list_pull_requests","list_workflow_runs"]"#,
            ),
        )
    });
    let releases = || {
        store.sql_for_test(|conn| {
            conn.query_row(
                "SELECT action_selectors, generation FROM call_grants
                 WHERE grant_id=?1 AND connection_id='conn-github-releases'",
                [id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
        })
    };
    let before = releases().unwrap();
    assert_eq!(before.0, "[]");
    store.ensure_default_grants().unwrap();
    assert_eq!(
        releases().unwrap(),
        (r#"["get_latest_release"]"#.into(), before.1)
    );

    let row = permissions::list(&store, None, now_ms())
        .unwrap()
        .into_iter()
        .find(|row| row.to_wire()["scope"] == "label_events_consume")
        .unwrap();
    permissions::revoke(&store, "reserved:cingulate", row.id(), now_ms()).unwrap();
    store.ensure_default_grants().unwrap();
    assert_eq!(releases(), None);
}

fn fleet_connection(store: &PlexusStore, id: &str, actions: &[&str]) {
    store
        .insert_connection("direct", id, "github", "active", &serde_json::json!({}))
        .unwrap();
    store.sql_for_test(|conn| {
        labels::add_label_on_conn(conn, "direct", id, "github")?;
        conn.execute("UPDATE connections SET ceiling_risk='read',ceiling_selectors='[\"*\"]' WHERE connection_id=?1", [id])?;
        for action in actions {
            conn.execute("INSERT INTO catalog_actions(principal,connection_id,name,schema_json,schema_hash,risk,severity,status,first_seen_at_ms,last_seen_at_ms)
                          VALUES ('direct',?1,?2,'{}','hash','read','S1','active',1,1)", (id, action))?;
        }
        Ok(())
    });
}

fn existing_bot(store: &PlexusStore, risk: &str, actions: &[&str]) {
    store
        .insert_connection(
            "direct",
            BOT,
            "github_rest",
            "active",
            &serde_json::json!({}),
        )
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET ceiling_risk=?1,ceiling_selectors=?2 WHERE connection_id=?3",
            (risk, serde_json::json!(actions).to_string(), BOT),
        )
    });
    store
        .put_github_handle(&github_store::GithubHandle {
            app_handle_id: "example".into(),
            agent_id: "agent-example".into(),
            app_id: 1,
            installation_id: None,
            credential_reference: "github_app:example".into(),
            credential_generation: 1,
            status: "enabled".into(),
            proven_at: Some(1),
            connection_principal: "direct".into(),
            connection_id: BOT.into(),
        })
        .unwrap();
}

fn hand_made_module(store: &PlexusStore, id: &str, connection: &str, kind: &str, actions: &[&str]) {
    store
        .insert_grant(&GrantInput {
            grant_id: id.into(),
            principal: "direct".into(),
            connection_id: connection.into(),
            grantee_principal: "reserved:basal".into(),
            risk_ceiling: if connection == BOT { "write" } else { "read" }.into(),
            authority_kind: kind.into(),
            action_selectors: actions.iter().map(|action| (*action).into()).collect(),
            expires_at: None,
        })
        .unwrap();
}

#[test]
fn github_cutover_retires_only_replaced_grants_and_journals_the_revokes() {
    let scratch = Scratch::directory("github-default-cutover");
    let descriptor = plexus_store_descriptor(scratch.join("store.db").to_str().unwrap());
    let store = PlexusStore::open(&descriptor).unwrap();
    let invoke = [
        "get_job",
        "github.actions.job_log",
        "list_workflow_run_artifacts",
        "github.actions.artifact_file",
        "get_workflow_run_metadata",
        "list_workflow_runs_for_workflow",
    ];
    let mut ci = invoke.to_vec();
    ci.push("list_workflow_runs");
    fleet_connection(&store, "conn-github", &["list_issues"]);
    fleet_connection(&store, "conn-github-prs", &["list_pull_requests"]);
    fleet_connection(&store, "conn-github-actions", &ci);
    existing_bot(&store, "write", BOT_ACTIONS);
    store.sql_for_test(|conn| {
        for (id, selectors) in [("lg_manual_poll", HAND_MADE_POLL), ("lg_unrelated_poll", r#"["list_issues"]"#)] {
            conn.execute("INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,action_selectors,created_at_ms)
                          VALUES (?1,'direct','reserved:basal','github','poll',?2,1)", (id, selectors))?;
        }
        Ok(())
    });
    for (id, connection, kind, actions) in [
        (
            "old-issues",
            "conn-github",
            "events_consume",
            &["list_issues"][..],
        ),
        (
            "old-prs",
            "conn-github-prs",
            "events_consume",
            &["list_pull_requests"],
        ),
        (
            "old-ci-events",
            "conn-github-actions",
            "events_consume",
            &["list_workflow_runs"],
        ),
        ("old-ci-invoke", "conn-github-actions", "invoke", &invoke),
        (
            "old-bot",
            BOT,
            "invoke",
            &[
                "github.issue.get",
                "github.issue.search",
                "add_issue_comment",
                "add_reaction",
            ],
        ),
        ("keep-ci-extra", "conn-github-actions", "invoke", &ci),
        ("keep-bot-poll", BOT, "poll", &["github.issue.get"]),
    ] {
        hand_made_module(&store, id, connection, kind, actions);
    }
    store.ensure_default_grants().unwrap();
    let expected = BTreeSet::from([
        "old-issues",
        "old-prs",
        "old-ci-events",
        "old-ci-invoke",
        "old-bot",
    ]);
    let grants = store.list_all_grants("direct").unwrap();
    let revoked: BTreeSet<_> = grants
        .iter()
        .filter(|row| row.revoked_at_ms.is_some())
        .map(|row| {
            assert_eq!(row.revoked_by.as_deref(), Some("system"));
            row.grant_id.as_str()
        })
        .collect();
    assert_eq!(revoked, expected);
    let journal = crate::grant_journal::read(&scratch.join(crate::grant_journal::NAME)).unwrap();
    assert_eq!(
        journal
            .iter()
            .map(|entry| entry.grant_id.as_str())
            .collect::<BTreeSet<_>>(),
        expected
    );
    let mut labels = Vec::new();
    crate::label_journal::scan(&scratch.join(crate::label_journal::NAME), |entry| {
        labels.push(entry);
        Ok(())
    })
    .unwrap();
    assert!(
        matches!(labels.as_slice(), [crate::label_journal::Narrowing::RevokeGrant { grant_id, .. }] if grant_id == "lg_manual_poll")
    );
    assert_eq!(
        store
            .list_label_grants(Some("direct"), None)
            .unwrap()
            .iter()
            .filter(|row| row.label == "github")
            .count(),
        4
    );
    assert_eq!(store.github_bot_defaults().unwrap().len(), 1);
    assert_eq!(
        grants
            .iter()
            .find(|row| row.grant_id == "github-default:basal:github-handle-example")
            .unwrap()
            .action_selectors,
        BOT_ACTIONS
    );
    assert_eq!(
        grants
            .iter()
            .filter(|row| row.revoked_at_ms.is_none())
            .count(),
        3
    );

    hand_made_module(&store, "keep-later", BOT, "invoke", &["add_issue_comment"]);
    store.ensure_default_grants().unwrap();
    assert!(store.grant_by_id("direct", "keep-later").unwrap().is_some());
}

#[test]
fn github_defaults_revoked_in_permissions_stay_revoked_after_restart_and_restore() {
    let scratch = Scratch::directory("github-default-restore");
    let path = scratch.join("store.db");
    let backup = scratch.join("before-seed.db");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let store = PlexusStore::open(&descriptor).unwrap();
    existing_bot(&store, "write", BOT_ACTIONS);
    store
        .inner
        .with_conn(|conn| conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]))
        .unwrap();
    store.ensure_default_grants().unwrap();
    let rows = permissions::list(&store, None, now_ms()).unwrap();
    let row_for = |scope: &str| {
        rows.iter()
            .find(|row| row.to_wire()["scope"] == scope)
            .unwrap()
    };
    let poll = row_for("label_poll");
    let bot = row_for("github_bot_default");
    assert_eq!(
        permissions::revoke(&store, "reserved:cingulate", poll.id(), now_ms()).unwrap(),
        RevokeOutcome::LabelRevoked
    );
    assert!(
        matches!(permissions::revoke(&store, "reserved:cingulate", bot.id(), now_ms()).unwrap(), RevokeOutcome::Revoked(grants) if grants.len() == 1)
    );
    drop(store);

    for restore in [false, true] {
        if restore {
            std::fs::copy(&backup, &path).unwrap();
        }
        let reopened = PlexusStore::open(&descriptor).unwrap();
        reopened.ensure_default_grants().unwrap();
        let rows = permissions::list(&reopened, None, now_ms()).unwrap();
        assert!(rows
            .iter()
            .all(|row| row.id() != poll.id() && row.id() != bot.id()));
        assert_eq!(
            rows.iter()
                .filter(|row| row.to_wire()["subject_label"] == "github connections")
                .count(),
            2
        );
    }
}

#[test]
fn github_startup_never_widens_a_handle_ceiling_and_warns_once() {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    existing_bot(&store, "read", &["github.issue.get", "add_reaction"]);
    let ceiling = || {
        store.inner.with_read(|conn| conn.query_row(
        "SELECT ceiling_risk,ceiling_selectors,generation FROM connections WHERE connection_id=?1",
        [BOT], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?)),
    )).unwrap()
    };
    let before = ceiling();
    let output = crate::test_log_capture::capture_logs(|| {
        store.ensure_default_grants().unwrap();
        store.ensure_default_grants().unwrap();
    });
    assert_eq!(ceiling(), before);
    let grants = store.list_grants("direct", BOT).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].action_selectors, ["github.issue.get"]);
    assert_eq!(grants[0].risk_ceiling, "read");
    let warnings: Vec<_> = output
        .lines()
        .filter(|line| {
            line.contains("GitHub default omitted actions outside the connection ceiling")
        })
        .collect();
    assert_eq!(warnings.len(), 1, "{output}");
    assert!(warnings[0].contains("WARN"));
    assert!(warnings[0].contains("github-handle-example missing_actions=github.issue.search, github.issue_comment.get, github.issue_comments.list, add_reaction"));
}
