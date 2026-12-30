use super::*;
use crate::grant_journal;
use crate::manifest::ingest_value;
use crate::storage::history_reports::ReportKind;
use crate::test_scratch::Scratch;
use serde_json::json;

const PACKAGE: &str = "@cortexkit/plugin-alpha";
const CONNECTION: &str = "plugin-ck__alpha";

#[test]
fn removal_history_switch_reports_only_the_selected_fonso() {
    use crate::storage::history_reports::{as_reported, PressBy, PressPlace};
    let f = Fixture::new();
    f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["A", "B"]),
    );
    let expected = crate::permissions::list(&f.store, Some("A"), now_ms()).unwrap()[0].to_wire();
    f.store
        .switch_off_catalog_plugin_access(
            "A",
            PACKAGE,
            OWNER,
            PressBy::new(PressPlace::PairedComputer(None), false),
        )
        .unwrap();
    let pending = f
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .unwrap();
    let report: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
    assert_eq!(report["rows"], json!([as_reported(expected)]));
    assert_eq!(report["scope"], "this_computer");
    assert_eq!(report["pressed"], "plugin_off");
    assert_eq!(report["by"], json!({"place":"paired_computer"}));
    assert_eq!(f.state("B"), PluginAccessState::Granted);
    f.store
        .finish_history_report(ReportKind::Removed, &pending.id)
        .unwrap();
    f.store
        .switch_off_catalog_plugin_access(
            "A",
            PACKAGE,
            OWNER,
            PressBy::new(PressPlace::PairedComputer(None), false),
        )
        .unwrap();
    assert!(f
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .is_none());
}

#[test]
fn history_hears_each_time_a_person_gives_a_fonso_more_of_a_plugin() {
    use crate::storage::history_reports::{as_reported, PressBy, PressPlace};
    let f = Fixture::new();
    f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["B"]),
    );
    let digest = &f.store.catalog_plugin_installs().unwrap()[0].manifest_sha256;
    let press = |request: &str, place| {
        f.store
            .switch_on_catalog_plugin_access("A", PACKAGE, digest, None, request, place)
            .unwrap();
        let kind = ReportKind::Given;
        let pending = f.store.first_history_report(kind, now_ms()).unwrap()?;
        f.store.finish_history_report(kind, &pending.id).unwrap();
        Some(serde_json::from_str::<serde_json::Value>(&pending.body).unwrap())
    };
    let row = || {
        let rows = crate::permissions::list(&f.store, Some("A"), now_ms()).unwrap();
        json!([as_reported(rows[0].to_wire())])
    };
    let report = press("first", Some(PressBy::new(PressPlace::Phone(None), false))).unwrap();
    assert_eq!(report["rows"], row());
    assert_eq!(report["scope"], "this_computer");
    assert_eq!(report["pressed"], "plugin_on");
    assert_eq!(report["by"], json!({"place":"phone"}));
    assert!(report["given_at_ms"].is_i64());
    assert_eq!(
        press("again", Some(PressBy::new(PressPlace::Phone(None), false))),
        None
    );

    // The older grant covers less, so it is replaced in the press.
    f.store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE grants SET action_selectors='[\"one\"]' WHERE agent_id='A'",
            [],
        )
    });
    let report = press("more", Some(PressBy::command(false))).unwrap();
    assert_eq!(report["rows"], row());

    f.store
        .revoke_catalog_plugin_access("A", PACKAGE, OWNER)
        .unwrap();
    assert_eq!(press("by a service", None), None);
    assert_eq!(f.state("A"), PluginAccessState::Granted);
}

#[test]
fn removal_history_never_reports_approvals_revokes() {
    let f = Fixture::new();
    f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["A", "B"]),
    );
    let now = now_ms();
    let id = |agent| {
        crate::permissions::list(&f.store, Some(agent), now).unwrap()[0]
            .id()
            .to_owned()
    };
    crate::permissions::revoke(&f.store, "reserved:cingulate", &id("A"), now).unwrap();
    assert_eq!(f.state("A"), PluginAccessState::None);
    assert!(f
        .store
        .first_history_report(ReportKind::Removed, now)
        .unwrap()
        .is_none());
    crate::permissions::apply_durable_revoke(&f.store, &id("B"), now, now, false, |_, _| {})
        .unwrap();
    assert_eq!(f.state("B"), PluginAccessState::None);
    assert!(f
        .store
        .first_history_report(ReportKind::Removed, now)
        .unwrap()
        .is_none());
}

#[test]
fn removal_history_report_rolls_back_with_a_failed_switch() {
    use crate::storage::history_reports::PressBy;
    let f = Fixture::new();
    f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["A"]),
    );
    f.store.sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER reject_removal BEFORE DELETE ON grants
        WHEN OLD.agent_id='A' BEGIN SELECT RAISE(ABORT, 'reject removal'); END;",
        )
    });
    assert!(f
        .store
        .switch_off_catalog_plugin_access("A", PACKAGE, OWNER, PressBy::command(false))
        .is_err());
    assert!(f
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .is_none());
    assert!(f
        .invokes()
        .iter()
        .any(|grant| grant.agent.as_deref() == Some("A")));
}

#[test]
fn removal_history_command_reports_only_when_a_grant_row_ends() {
    use crate::storage::history_reports::as_reported;
    let f = Fixture::new();
    f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["A"]),
    );
    f.insert_legacy(
        "second",
        Some("A"),
        "invoke",
        "read",
        r#"["read_one_tool"]"#,
        None,
    );
    let first = f
        .invokes()
        .into_iter()
        .find(|row| row.agent.as_deref() == Some("A") && row.id != "second")
        .unwrap()
        .id;
    let revoke = |id| {
        f.store
            .revoke_catalog_plugin_grant_audited(
                OWNER,
                id,
                OWNER,
                crate::storage::history_reports::PressBy::command(false),
                &|_| {
                    crate::storage::AuditRecord::ceremony(
                        OWNER,
                        None,
                        Some(CONNECTION),
                        "revoke_grant",
                        "write",
                        None,
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    revoke(&first);
    assert!(f
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .is_none());
    assert_eq!(
        f.state("A"),
        PluginAccessState::None,
        "the incomplete grant still has a Permissions row even though it cannot use the plugin"
    );
    let expected = crate::permissions::list(&f.store, Some("A"), now_ms()).unwrap()[0].to_wire();
    revoke("second");
    let pending = f
        .store
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .unwrap();
    let body: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
    assert_eq!(body["pressed"], "command_line");
    assert_eq!(body["rows"], json!([as_reported(expected)]));
}

struct Fixture {
    store: PlexusStore,
    path: Scratch,
}

impl Fixture {
    fn new() -> Self {
        let path = Scratch::database("plugin-access");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(path.to_str().unwrap()))
                .unwrap();
        Self { store, path }
    }

    fn journal(&self) -> Vec<String> {
        grant_journal::read(&self.path.with_file_name(grant_journal::NAME))
            .unwrap()
            .into_iter()
            .map(|entry| entry.grant_id)
            .collect()
    }

    fn apply(
        &self,
        generation: &str,
        digest: &str,
        drop_write: bool,
        picks: &[&str],
    ) -> CatalogPluginApply {
        let plugin = reviewed(PACKAGE, "ck__alpha", digest, drop_write);
        self.apply_reviewed(generation, plugin, access(generation, drop_write, picks))
    }

    fn apply_reviewed(
        &self,
        generation: &str,
        plugin: ReviewedPlugin,
        access: PluginPackageAccess,
    ) -> CatalogPluginApply {
        self.store
            .apply_catalog_plugins_with_access(
                generation,
                &[plugin],
                &BTreeSet::new(),
                &BTreeMap::from([(PACKAGE.into(), access)]),
            )
            .unwrap()
    }

    fn state(&self, agent: &str) -> PluginAccessState {
        self.store
            .catalog_plugin_access_state(agent, PACKAGE)
            .unwrap()
    }

    fn invokes(&self) -> Vec<InvokeRow> {
        self.store.sql_for_test(|conn| {
            let mut query = conn.prepare(
                "SELECT g.grant_id,g.agent_id,g.risk_ceiling,g.action_selectors,g.expires_at,s.source_kind,s.source_id
                 FROM grants g LEFT JOIN plugin_grant_sources s USING (grant_id)
                 WHERE g.connection_id=?1 AND g.authority_kind='invoke' ORDER BY g.agent_id,g.grant_id",
            )?;
            let rows = query.query_map([CONNECTION], |row| Ok(InvokeRow {
                id: row.get(0)?, agent: row.get(1)?, risk: row.get(2)?,
                actions: parse_json_column(&row.get::<_, String>(3)?)?, expires: row.get(4)?,
                source_kind: row.get(5)?, source_id: row.get(6)?,
            }))?;
            rows.collect()
        })
    }

    fn insert_legacy(
        &self,
        id: &str,
        agent_id: Option<&str>,
        kind: &str,
        risk: &str,
        selectors: &str,
        expires: Option<i64>,
    ) {
        self.store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,
                  authority_kind,risk_ceiling,action_selectors,expires_at,created_at_ms)
                 VALUES ('direct',?1,?2,?3,?4,?5,?6,?7,?8,0)",
                params![
                    id,
                    CONNECTION,
                    PLUGIN_CARRIER,
                    agent_id,
                    kind,
                    risk,
                    selectors,
                    expires
                ],
            )?;
            Ok(())
        });
    }
}

#[derive(Debug)]
struct InvokeRow {
    id: String,
    agent: Option<String>,
    risk: String,
    actions: Vec<String>,
    expires: Option<i64>,
    source_kind: Option<String>,
    source_id: Option<String>,
}

fn reviewed(package: &str, key: &str, digest: &str, drop_write: bool) -> ReviewedPlugin {
    let mut actions =
        vec![json!({"name":"search", "risk":"read", "input_schema":{"type":"object"}})];
    if !drop_write {
        actions.push(json!({"name":"update", "risk":"write", "input_schema":{"type":"object"}}));
    }
    let manifest = ingest_value(json!({
        "schema_version": 1, "key": key, "name": "Alpha", "description": format!("fixture {digest}"), "tier": "S2",
        "reuse_path": "mcp_direct", "reuse_rationale": "fixture",
        "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
        "auth": {"mode": "none"}, "credential_bindings": [],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": actions, "defaults": {"ask_first_risk": ["write"]}, "availability": "ga"
    })).unwrap();
    ReviewedPlugin {
        package: package.into(),
        version: "1.0.0".into(),
        manifest_sha256: digest.into(),
        archive_sha256: "archive".into(),
        key_provider: None,
        scopes: Default::default(),
        manifest,
    }
}

fn access(review_id: &str, drop_write: bool, agents: &[&str]) -> PluginPackageAccess {
    let mut tool_names = BTreeSet::from(["alpha_search".into()]);
    if !drop_write {
        tool_names.insert("alpha_update".into());
    }
    PluginPackageAccess {
        capability: PluginCapability {
            tag: "plugin:alpha".into(),
            title: "Alpha".into(),
            summary: "Finds pages in a workspace.".into(),
            guide: "Guide".into(),
        },
        tool_names,
        picks: Some(InstallPicks {
            review_id: review_id.into(),
            agent_ids: agents.iter().map(|agent| (*agent).into()).collect(),
        }),
    }
}

#[test]
fn skill_index_backfill_returns_fonso_ids_not_grant_instances() {
    let fixture = Fixture::new();
    fixture.apply("1", "manifest", false, &["agent-a", "agent-b"]);
    let [install]: [_; 1] = fixture
        .store
        .catalog_skill_packages_to_backfill()
        .unwrap()
        .try_into()
        .unwrap();

    let index = PluginSkillIndex::Ready {
        skills: BTreeMap::new(),
        unavailable: BTreeMap::new(),
    };
    assert_eq!(
        fixture
            .store
            .backfill_catalog_skill_index(&install, &index)
            .unwrap(),
        BTreeSet::from(["agent-a".to_owned(), "agent-b".to_owned()])
    );
}

#[test]
fn skill_backfill_reopens_legacy_gaps_but_not_verified_digest_mismatches() {
    let fixture = Fixture::new();
    fixture.apply("1", "manifest", false, &["cedar"]);
    let due = || fixture.store.catalog_skill_packages_to_backfill().unwrap();
    let install = due().pop().unwrap();
    let path = "skills/cedar/SKILL.md";
    let mark = |problem| {
        fixture
            .store
            .backfill_catalog_skill_index(
                &install,
                &PluginSkillIndex::Ready {
                    skills: BTreeMap::new(),
                    unavailable: BTreeMap::from([(path.into(), problem)]),
                },
            )
            .unwrap()
    };
    mark(PluginSkillProblem::SkillFileUnverified);
    assert_eq!(due().len(), 1);
    assert!(fixture
        .store
        .backfill_catalog_skill_index(&install, &PluginSkillIndex::Unverified)
        .unwrap()
        .is_empty());
    assert_eq!(
        mark(PluginSkillProblem::SkillFileDigestMismatch),
        BTreeSet::from(["cedar".into()])
    );
    assert!(due().is_empty());
}

fn change(agent: &str, state: PluginAccessState) -> PluginPairChange {
    PluginPairChange {
        package: PACKAGE.into(),
        agent_id: agent.into(),
        state,
        cause: match state {
            PluginAccessState::Granted => PluginPairChangeCause::Granted,
            PluginAccessState::None => PluginPairChangeCause::Revoked,
        },
        grant_instance: String::new(),
        title: Some("Alpha".into()),
        summary: Some("Finds pages in a workspace.".into()),
    }
}

fn without_instances(mut changes: Vec<PluginPairChange>) -> Vec<PluginPairChange> {
    for change in &mut changes {
        assert_eq!(change.grant_instance.len(), 24, "{change:?}");
        change.grant_instance.clear();
    }
    changes
}

fn server_listed(digest: &str, overrides: serde_json::Value) -> ReviewedPlugin {
    let mut plugin = reviewed(PACKAGE, "ck__alpha", digest, false);
    let mut manifest = plugin.manifest.json;
    manifest["tools"] = json!("from_server");
    manifest["actions_baseline"] = overrides;
    plugin.manifest = ingest_value(manifest).unwrap();
    plugin
}

fn server_access(review: &str, picks: &[&str]) -> PluginPackageAccess {
    let mut access = access(review, false, picks);
    access.tool_names.clear();
    access
}

#[test]
fn scope_migration_keeps_legacy_install_with_no_scopes() {
    let path = Scratch::database("plugin-oauth-scopes-migration");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let db = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let version = crate::storage::migrations_store::PLUGIN_OAUTH_SCOPES_MIGRATION.version;
    let index = MIGRATIONS
        .iter()
        .position(|m| m.version == version)
        .unwrap();
    db.migrate("plexus", &MIGRATIONS[..index]).unwrap();
    db.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO catalog_plugin_installs
             (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id)
             VALUES (?1, '1.0.0', 'manifest', 'archive', 'ck__alpha', ?2, 'generation')",
            (PACKAGE, CONNECTION),
        )
    })
    .unwrap();
    assert_eq!(
        db.migrate("plexus", &MIGRATIONS[..=index]).unwrap().applied,
        1
    );
    assert_eq!(
        db.migrate("plexus", &MIGRATIONS[..=index]).unwrap().applied,
        0
    );
    db.with_read(|conn| {
        assert!(conn.query_row(
            "SELECT oauth_scopes IS NULL FROM catalog_plugin_installs WHERE package=?1",
            [PACKAGE],
            |row| row.get::<_, bool>(0),
        )?);
        let install = install_for_package(conn, PACKAGE)?.unwrap();
        assert_eq!(install.manifest_sha256, "manifest");
        assert!(install.scopes.is_empty());
        Ok(())
    })
    .unwrap();
}

#[test]
fn widening_oauth_scopes_revokes_existing_grants_but_narrowing_keeps_them() {
    let f = Fixture::new();
    let plugin = |digest, scopes: &[&str]| {
        let mut plugin = server_listed(digest, json!([]));
        let mut manifest = plugin.manifest.json;
        manifest["auth"] = json!({"mode":"oauth","oauth":{"profile_id":"google"}});
        manifest["credential_bindings"] = json!([{
            "placement":"header","key":"Authorization","prefix":"Bearer ","ref_role":"primary","required":true,
        }]);
        plugin.manifest = ingest_value(manifest).unwrap();
        plugin.scopes = scopes.iter().map(|scope| (*scope).into()).collect();
        plugin
    };
    f.apply_reviewed(
        "install",
        plugin("v1", &["write", "read"]),
        server_access("install", &["A"]),
    );
    let grants = f.invokes();
    assert_eq!(grants.len(), 2);
    assert_eq!(
        f.store.sql_for_test(|conn| conn.query_row(
            "SELECT oauth_scopes FROM catalog_plugin_installs WHERE package=?1",
            [PACKAGE],
            |row| row.get::<_, String>(0)
        )),
        r#"["read","write"]"#,
    );

    for (generation, scopes) in [("same", &["read", "write"][..]), ("narrow", &["read"][..])] {
        let result = f.apply_reviewed(
            generation,
            plugin(generation, scopes),
            server_access(generation, &[]),
        );
        assert!(result.pair_changes.is_empty());
        assert_eq!(f.state("A"), PluginAccessState::Granted);
    }
    let wide = f.apply_reviewed(
        "wide",
        plugin("wide", &["read", "write"]),
        server_access("wide", &[]),
    );
    assert_eq!(
        without_instances(wide.pair_changes),
        [change("A", PluginAccessState::None)]
    );
    assert!(f.invokes().is_empty());
}

#[test]
fn server_listed_pairs_cover_wildcard_and_revoke_only_the_chosen_pair() {
    let f = Fixture::new();
    let applied = f.apply_reviewed(
        "install",
        server_listed("v1", json!([])),
        server_access("install", &["A", "B"]),
    );
    assert_eq!(
        without_instances(applied.pair_changes),
        [
            change("A", PluginAccessState::Granted),
            change("B", PluginAccessState::Granted),
        ]
    );
    let grants = f.invokes();
    assert_eq!(grants.len(), 3);
    assert!(grants
        .iter()
        .all(|row| row.risk == "write" && row.actions == ["*"]));

    let rows = |agent| f.store.catalog_plugin_access_list(agent).unwrap();
    let permission_id = |agent| {
        let rows = crate::permissions::list(&f.store, Some(agent), now_ms()).unwrap();
        assert_eq!(rows.len(), 1);
        Some(rows[0].id().to_owned())
    };
    let entry = |state, permission_id| {
        [PluginAccessEntry {
            package: PACKAGE.into(),
            state,
            limited: false,
            shared: false,
            tag: Some("plugin:alpha".into()),
            title: Some("Alpha".into()),
            permission_id,
            fleet: None,
        }]
    };
    assert_eq!(
        rows("A"),
        entry(PluginAccessState::Granted, permission_id("A"))
    );
    assert_eq!(rows("unpicked"), entry(PluginAccessState::None, None));
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_access("A", PACKAGE, "reserved:prefrontal")
                .unwrap()
        ),
        [change("A", PluginAccessState::None)]
    );
    assert_eq!(rows("A"), entry(PluginAccessState::None, None));
    assert_eq!(
        rows("B"),
        entry(PluginAccessState::Granted, permission_id("B"))
    );
    assert_eq!(f.journal(), [grants[1].id.as_str()]);
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_access("B", PACKAGE, "reserved:prefrontal")
                .unwrap()
        ),
        [change("B", PluginAccessState::None)]
    );
    assert!(f.invokes().is_empty());
    assert_eq!(
        f.journal(),
        [1, 0, 2].map(|index| grants[index].id.as_str())
    );
}

#[test]
fn server_listed_mode_and_override_changes_revoke_existing_grants() {
    let read = json!({"name":"search", "risk":"read"});
    let write = json!({"name":"search", "risk":"write"});
    let legacy = |digest| {
        // Keep the action identical across the mode change so the mode itself
        // is the only control that revokes the existing grants.
        let mut plugin = reviewed(PACKAGE, "ck__alpha", digest, true);
        let mut manifest = plugin.manifest.json;
        manifest["actions_baseline"] = json!([read]);
        plugin.manifest = ingest_value(manifest).unwrap();
        plugin
    };
    for (case, prior, next) in [
        (
            "legacy to server",
            legacy("v1"),
            server_listed("v2", json!([read])),
        ),
        (
            "server to legacy",
            server_listed("v1", json!([read])),
            legacy("v2"),
        ),
        (
            "add override",
            server_listed("v1", json!([])),
            server_listed("v2", json!([read])),
        ),
        (
            "remove override",
            server_listed("v1", json!([read])),
            server_listed("v2", json!([])),
        ),
        (
            "edit override",
            server_listed("v1", json!([write])),
            server_listed("v2", json!([read])),
        ),
    ] {
        let f = Fixture::new();
        let info = |plugin: &ReviewedPlugin, review, picks: &[&str]| {
            if plugin.manifest.manifest.tools.is_some() {
                server_access(review, picks)
            } else {
                access(review, true, picks)
            }
        };
        let access = info(&prior, "install", &["A"]);
        f.apply_reviewed("install", prior, access);
        let grants = f.invokes();
        assert_eq!(grants.len(), 2, "{case}");
        let access = info(&next, "update", &[]);
        let applied = f.apply_reviewed("update", next, access);
        assert_eq!(
            without_instances(applied.pair_changes),
            [change("A", PluginAccessState::None)],
            "{case}"
        );
        assert!(f.invokes().is_empty(), "{case}");
        assert_eq!(
            f.journal(),
            [0, 1].map(|index| grants[index].id.as_str()),
            "{case}"
        );
    }
}

#[test]
fn authority_preserving_v1_v2_v1_uses_distinct_ids_and_carries_original_sources() {
    let f = Fixture::new();
    let installed = f.apply("review", "v1", false, &["A"]);
    assert_eq!(
        without_instances(installed.pair_changes),
        [change("A", PluginAccessState::Granted)]
    );
    let v1 = f.invokes();
    assert_eq!(v1.len(), 2);
    assert_eq!(v1[0].agent, None);
    assert_eq!(v1[1].agent.as_deref(), Some("A"));
    assert!(f.apply("v2", "v2", false, &["A"]).pair_changes.is_empty());
    let v2 = f.invokes();
    assert_eq!(v2.len(), 2);
    assert_eq!(f.journal(), [v1[0].id.as_str(), v1[1].id.as_str()]);

    assert!(f
        .apply("review-again", "v1", false, &[])
        .pair_changes
        .is_empty());
    let v1_again = f.invokes();
    assert_eq!(v1_again.len(), 2);
    assert_eq!(f.state("A"), PluginAccessState::Granted);
    let mut unique = BTreeSet::new();
    for rows in [&v1, &v2, &v1_again] {
        for row in rows {
            assert!(unique.insert(&row.id));
            assert!(row.id.starts_with("plg_") && row.id.len() == 68);
            assert_eq!(row.source_kind.as_deref(), Some("install_review"));
            assert_eq!(row.source_id.as_deref(), Some("review"));
            assert_eq!(row.expires, None);
        }
    }
    assert!(v1_again
        .iter()
        .all(|row| row.risk == "write" && row.actions == ["search", "update"]));
    let audit_rows: i64 = f.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM audit_journal WHERE action='grant'",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(audit_rows, 6);
}

/// The plugin with these filters. Its tools are the same whatever they are.
fn filtered(
    digest: &str,
    required: &[&str],
    optional: &[&str],
    write_enabling: &[&str],
) -> ReviewedPlugin {
    let mut plugin = reviewed(PACKAGE, "ck__alpha", digest, false);
    let mut manifest = plugin.manifest.json;
    manifest["resource_filters"] = json!({
        "required": required, "optional": optional, "write_enabling": write_enabling,
    });
    let properties: serde_json::Map<_, _> = ["team", "workspace", "page", "section", "document"]
        .into_iter()
        .map(|key| (key.to_owned(), json!({"type":"string"})))
        .collect();
    manifest["actions_baseline"][1]["input_schema"]["properties"] = json!(properties);
    plugin.manifest = ingest_value(manifest).unwrap();
    plugin
}

#[test]
fn an_update_takes_the_new_filters_and_keeps_what_the_person_limited_further() {
    let f = Fixture::new();
    let install = |version: &str, required: &[&str], write_enabling: &[&str]| {
        let plugin = filtered(version, required, &[], write_enabling);
        f.store
            .apply_catalog_plugins(version, &[plugin], &BTreeSet::new())
            .unwrap();
        let connection = f.store.connection(OWNER, CONNECTION).unwrap().unwrap();
        connection.resource_filters
    };
    let configure = |filters: serde_json::Value| {
        assert!(matches!(
            f.store
                .configure_connection_filters(OWNER, CONNECTION, &filters)
                .unwrap(),
            crate::storage::ConfigureOutcome::Configured(_)
        ));
    };
    install("v1", &["team"], &["page"]);
    configure(json!({"write_enabling":["page"], "values":{"page":["old"]}}));
    let both = json!({
        "required":["team","workspace"], "write_enabling":["page","section"],
        "values":{"page":["old"]},
    });
    assert_eq!(
        install("v2", &["team", "workspace"], &["page", "section"]),
        both
    );

    // Without any filter for writes, nothing is written. That stays off.
    configure(json!({"write_enabling":[], "values":{"page":["old"]}}));
    assert_eq!(
        install("v3", &["team", "workspace"], &["page", "section"])["write_enabling"],
        json!([])
    );
    // With fewer than the plugin asks for, more is written. The update ends that.
    configure(json!({"write_enabling":["page"], "values":{"page":["old"]}}));
    assert_eq!(
        install("v4", &["team", "workspace"], &["page", "section"]),
        both
    );

    // A value for a filter that is gone has nothing to limit.
    assert_eq!(
        install("v5", &["workspace"], &["document", "section"]),
        json!({"required":["workspace"], "write_enabling":["document","section"]})
    );
}

#[test]
fn an_update_that_loosens_a_filter_ends_access() {
    use LoosenedFilters::{AllTools, Writes};
    type Filters<'a> = [&'a [&'a str]; 3];
    let full: Filters = [&["team"], &["section"], &["page"]];
    let cases: [(Filters, Filters, Option<LoosenedFilters>); 9] = [
        (full, full, None),
        (full, [&["team", "document"], &["section"], &["page"]], None),
        // Now needed for every call, so for a write, too.
        (full, [&["team", "page"], &["section"], &[]], None),
        (full, [&[], &["section"], &["page"]], Some(AllTools)),
        (full, [&[], &["section", "team"], &["page"]], Some(AllTools)),
        // The person may have limited its values.
        (full, [&["team"], &[], &["page"]], Some(AllTools)),
        (full, [&["team"], &["section"], &[]], Some(Writes)),
        (full, [&["team"], &["section"], &["document"]], Some(Writes)),
        // Its writes were refused until now.
        ([&[], &[], &[]], [&[], &[], &["page"]], Some(Writes)),
    ];
    for (old, new, loosened) in cases {
        let f = Fixture::new();
        let version = |digest, [required, optional, writes]: Filters| {
            filtered(digest, required, optional, writes)
        };
        let (old_plugin, new_plugin) = (version("v1", old), version("v2", new));
        assert_eq!(
            loosened_filters(&old_plugin.manifest.manifest, &new_plugin.manifest.manifest),
            loosened,
            "{old:?} {new:?}"
        );
        f.apply_reviewed("install", old_plugin, access("install", false, &["A"]));
        assert_eq!(f.state("A"), PluginAccessState::Granted);
        f.apply_reviewed("update", new_plugin, access("update", false, &[]));
        let expected = if loosened.is_none() {
            PluginAccessState::Granted
        } else {
            PluginAccessState::None
        };
        assert_eq!(f.state("A"), expected, "{old:?} {new:?}");
    }
}

#[test]
fn upgrade_removing_an_action_narrows_the_replacement_and_mints_only_new_pick() {
    let f = Fixture::new();
    f.apply("original", "v1", false, &["A"]);
    let upgrade = f.apply("upgrade", "v2", true, &["B", "A"]);
    assert_eq!(
        without_instances(upgrade.pair_changes),
        [change("B", PluginAccessState::Granted)]
    );
    let grants = f.invokes();
    assert_eq!(grants.len(), 3);
    assert!(grants
        .iter()
        .all(|row| row.risk == "read" && row.actions == ["search"]));
    assert_eq!(grants[0].source_id.as_deref(), Some("original"));
    assert_eq!(grants[1].source_id.as_deref(), Some("original"));
    assert_eq!(grants[2].source_id.as_deref(), Some("upgrade"));
    assert_eq!(
        f.store.catalog_plugin_retired_tool_names().unwrap(),
        BTreeMap::from([("alpha_update".into(), PACKAGE.into())])
    );
}

#[test]
fn poll_grant_does_not_count_and_scoped_multi_grant_revoke_leaves_b_usable() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &[]);
    f.insert_legacy(
        "poll-only",
        None,
        "poll",
        "write",
        r#"["search","update"]"#,
        None,
    );
    assert_eq!(f.state("A"), PluginAccessState::None);
    for agent in ["A", "B"] {
        let PluginGrantOutcome::Applied {
            state,
            pair_changes,
        } = f
            .store
            .grant_catalog_plugin_access(agent, PACKAGE, "v1", agent)
            .unwrap()
        else {
            panic!("grant not applied")
        };
        assert_eq!(state, PluginAccessState::Granted);
        assert_eq!(
            without_instances(pair_changes),
            [change(agent, PluginAccessState::Granted)]
        );
    }
    f.insert_legacy(
        "another-a",
        Some("A"),
        "invoke",
        "read",
        r#"["search"]"#,
        None,
    );
    let ids = f.invokes();
    assert_eq!(ids.len(), 4);
    assert_eq!(ids[0].agent, None);
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_access("A", PACKAGE, "reserved:prefrontal")
                .unwrap()
        ),
        [change("A", PluginAccessState::None)]
    );
    assert_eq!(f.journal(), [ids[1].id.as_str(), ids[2].id.as_str()]);
    assert_eq!(f.state("A"), PluginAccessState::None);
    assert_eq!(f.state("B"), PluginAccessState::Granted);
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_access("B", PACKAGE, "reserved:prefrontal")
                .unwrap()
        ),
        [change("B", PluginAccessState::None)]
    );
    assert_eq!(
        f.journal(),
        [1, 2, 0, 3].map(|index| ids[index].id.as_str())
    );
    let poll_rows: i64 = f.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM grants WHERE grant_id='poll-only'",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(poll_rows, 1);
}

#[test]
fn a_partial_or_expiring_pair_does_not_count_and_mint_repairs_the_module_without_reviving_orphans()
{
    let f = Fixture::new();
    f.apply("install", "v1", false, &[]);
    f.insert_legacy("module", None, "invoke", "write", r#"["search"]"#, None);
    f.insert_legacy(
        "agent-b",
        Some("B"),
        "invoke",
        "write",
        r#"["search","update"]"#,
        None,
    );
    assert_eq!(f.state("B"), PluginAccessState::None);
    f.store.sql_for_test(|conn| conn.execute(
        "UPDATE grants SET action_selectors='[\"search\",\"update\"]', expires_at=?1 WHERE grant_id='module'",
        [now_ms() + 60_000],
    ));
    assert_eq!(f.state("B"), PluginAccessState::None);
    assert!(matches!(
        f.store
            .grant_catalog_plugin_access("A", PACKAGE, "v1", "request")
            .unwrap(),
        PluginGrantOutcome::Applied {
            state: PluginAccessState::Granted,
            ..
        }
    ));
    assert_eq!(f.journal(), ["module", "agent-b"]);
    assert_eq!(f.state("B"), PluginAccessState::None);
    assert_eq!(f.invokes().len(), 2);
}

/// A call reads only the rows of its Fonso and of the module. Every mix of rows
/// has to decide as if all rows of the connection were read.
#[test]
fn a_call_is_decided_as_if_every_fonsos_grants_were_read() {
    const ALL: &str = r#"["search","update"]"#;
    let f = Fixture::new();
    f.apply("1", "manifest", false, &[]);
    let past = now_ms() - 1_000;
    let future = now_ms() + 3_600_000;
    let rows = [
        ("module", None, "invoke", "write", ALL, None),
        ("module-second", None, "invoke", "write", ALL, None),
        ("module-expired", None, "invoke", "write", ALL, Some(past)),
        (
            "module-expiring",
            None,
            "invoke",
            "write",
            ALL,
            Some(future),
        ),
        ("module-narrow", None, "invoke", "read", ALL, None),
        (
            "ada-wildcard",
            Some("ada"),
            "invoke",
            "write",
            r#"["*"]"#,
            None,
        ),
        ("ada-shared", Some("ada"), "invoke", "write", ALL, None),
        (
            "ada-expired",
            Some("ada"),
            "invoke",
            "write",
            ALL,
            Some(past),
        ),
        ("ada-polls", Some("ada"), "poll", "write", ALL, None),
        ("bo", Some("bo"), "invoke", "write", ALL, None),
    ];
    let over_all_rows = |agent: &str| {
        f.store.sql_for_test(|conn| {
            let install = install_for_package(conn, PACKAGE)?.unwrap();
            let served = Served::new(&installed_manifest(conn, &install)?);
            let pairs =
                Grants::read(conn, CONNECTION, false)?.pairs(PACKAGE, served.as_ref(), now_ms());
            Ok(pairs.contains_key(&(PACKAGE.to_owned(), agent.to_owned())))
        })
    };
    let mut granted = 0;
    for mix in 0_u32..1 << rows.len() {
        f.store.sql_for_test(|conn| {
            conn.execute_batch("DELETE FROM plugin_grant_sources; DELETE FROM grants;")?;
            let picked = rows.iter().enumerate().filter(|(i, _)| mix & (1 << i) != 0);
            for (_, (id, agent, kind, risk, selectors, expires)) in picked {
                conn.execute(
                    "INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,
                      authority_kind,risk_ceiling,action_selectors,expires_at,created_at_ms)
                     VALUES ('direct',?1,?2,?3,?4,?5,?6,?7,?8,0)",
                    params![id, CONNECTION, PLUGIN_CARRIER, agent, kind, risk, selectors, expires],
                )?;
                if id.ends_with("-shared") {
                    conn.execute(
                        "INSERT INTO plugin_grant_sources (grant_id, source_kind, source_id)
                         VALUES (?1, 'fleet_record', 'record')",
                        [id],
                    )?;
                }
            }
            Ok(())
        });
        for agent in ["ada", "bo", "nobody"] {
            let expected = if over_all_rows(agent) {
                granted += 1;
                PluginAccessState::Granted
            } else {
                PluginAccessState::None
            };
            assert_eq!(
                f.store
                    .catalog_plugin_call_access(CONNECTION, Some(agent), true)
                    .unwrap(),
                (Some(expected), None),
                "{agent} with mix {mix:010b}"
            );
        }
    }
    assert!(granted > 100, "{granted}");

    // And after a person took it away.
    f.store.sql_for_test(|conn| {
        conn.execute_batch("DELETE FROM plugin_grant_sources; DELETE FROM grants;")
    });
    for (id, agent) in [("module", None), ("ada", Some("ada")), ("bo", Some("bo"))] {
        f.insert_legacy(id, agent, "invoke", "write", ALL, None);
    }
    f.store
        .revoke_catalog_plugin_access("ada", PACKAGE, "person")
        .unwrap();
    for (agent, expected) in [
        ("ada", PluginAccessState::None),
        ("bo", PluginAccessState::Granted),
    ] {
        assert_eq!(over_all_rows(agent), expected == PluginAccessState::Granted);
        let state = f
            .store
            .catalog_plugin_call_access(CONNECTION, Some(agent), true);
        assert_eq!(state.unwrap(), (Some(expected), None), "{agent}");
    }
}

#[test]
fn grant_instance_changes_when_either_grant_row_changes() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &[]);
    let insert = |id, agent| {
        f.insert_legacy(id, agent, "invoke", "write", r#"["search","update"]"#, None);
    };
    let instance = || f.store.catalog_plugin_grant_instance("A", PACKAGE).unwrap();
    let revoke = |id| {
        f.store
            .revoke_catalog_plugin_grant_audited(
                OWNER,
                id,
                "operator",
                crate::storage::history_reports::PressBy::command(false),
                &|_| {
                    AuditRecord::ceremony(
                        OWNER,
                        None,
                        Some(CONNECTION),
                        "revoke_grant",
                        "write",
                        None,
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    insert("original-module", None);
    insert("alpha-agent", Some("A"));
    let first = instance().unwrap();
    insert("zulu-agent", Some("A"));
    assert_eq!(instance().as_deref(), Some(first.as_str()));

    let off = revoke("original-module");
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].grant_instance, first);
    assert_eq!(off[0].cause, PluginPairChangeCause::Revoked);
    assert_eq!(instance(), None);
    assert_eq!(f.invokes().len(), 2, "both agent grants are still live");

    insert("replacement-module", None);
    let second = instance().unwrap();
    assert_ne!(
        second, first,
        "changing only the module row changes the instance"
    );
    assert!(
        revoke("alpha-agent").is_empty(),
        "the other agent row keeps access on"
    );
    assert_ne!(
        instance().unwrap(),
        second,
        "changing only the selected agent row changes the instance"
    );
}

#[test]
fn journaled_module_blocks_a_replayed_pick_but_not_a_request_with_the_same_source_string() {
    let f = Fixture::new();
    f.apply("same-id", "v1", false, &["A"]);
    let original = f.invokes();
    let module_id = &original[0].id;
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_grant_audited(
                    OWNER,
                    module_id,
                    "operator",
                    crate::storage::history_reports::PressBy::command(false),
                    &|_| {
                        AuditRecord::ceremony(
                            OWNER,
                            None,
                            Some(CONNECTION),
                            "revoke_grant",
                            "write",
                            None,
                        )
                    }
                )
                .unwrap()
                .unwrap()
        ),
        [change("A", PluginAccessState::None)]
    );

    // Replay the old review against a store with the current journal but no
    // snapshot for a grant the database never contained.
    let restored = Fixture::new();
    std::fs::copy(
        f.path.with_file_name(grant_journal::NAME),
        restored.path.with_file_name(grant_journal::NAME),
    )
    .unwrap();
    let f = restored;
    assert!(f
        .apply("same-id", "v1", false, &["A", "B"])
        .pair_changes
        .is_empty());
    assert!(f.invokes().is_empty());
    assert_eq!(f.state("A"), PluginAccessState::None);
    assert_eq!(f.state("B"), PluginAccessState::None);
    assert!(matches!(
        f.store
            .grant_catalog_plugin_access("A", PACKAGE, "v1", "same-id")
            .unwrap(),
        PluginGrantOutcome::Applied {
            state: PluginAccessState::Granted,
            ..
        }
    ));
    let manual = f.invokes();
    assert_ne!(manual[0].id, original[0].id);
    assert_ne!(manual[1].id, original[1].id);
    assert!(manual
        .iter()
        .all(|row| row.source_kind.as_deref() == Some("grant_request")));
}

#[test]
fn later_phase_one_collision_does_not_journal_the_staged_upgrade() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &["A"]);
    let plugins = [
        reviewed(PACKAGE, "ck__alpha", "v2", true),
        reviewed("@cortexkit/plugin-beta", "ck__alpha", "v1", false),
    ];
    let result = f.store.apply_catalog_plugins_with_access(
        "upgrade",
        &plugins,
        &BTreeSet::new(),
        &BTreeMap::from([(PACKAGE.into(), access("upgrade", true, &[]))]),
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("ck__alpha is already in use"));
    assert!(f.journal().is_empty());
    assert!(!f.store.catalog_plugin_awaiting_recovery(CONNECTION));
    assert_eq!(f.state("A"), PluginAccessState::Granted);
    assert!(f.apply("upgrade", "v2", true, &[]).pair_changes.is_empty());
}

#[test]
fn failed_removal_commit_refuses_access_until_fenced_replay_reports_each_loss_once() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &["B", "A"]);
    let original = f.invokes();
    f.store.sql_for_test(|conn| conn.execute_batch(
        "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
            BEGIN INSERT INTO test_child VALUES (7); END;",
    ));
    let remove = || {
        f.store
            .apply_catalog_plugins("remove", &[], &BTreeSet::new())
    };
    assert!(remove().unwrap_err().to_string().contains("FOREIGN KEY"));
    assert_eq!(
        f.journal(),
        [0, 1, 2].map(|index| original[index].id.as_str())
    );
    assert_eq!(f.invokes().len(), 3);
    assert!(f.store.catalog_plugin_awaiting_recovery(CONNECTION));
    assert_eq!(f.state("A"), PluginAccessState::None);
    assert_eq!(f.state("B"), PluginAccessState::None);
    f.store.sql_for_test(|conn| conn.execute_batch(
        "DROP TRIGGER fail_removal_commit;
         CREATE TRIGGER fail_recovery BEFORE DELETE ON grants BEGIN SELECT RAISE(ABORT,'replay failed'); END;",
    ));
    assert!(f
        .store
        .recover_catalog_plugin_grants()
        .unwrap_err()
        .to_string()
        .contains("replay failed"));
    assert!(f
        .store
        .grant_catalog_plugin_access("A", PACKAGE, "v1", "request")
        .is_err());
    assert!(f.store.catalog_plugin_awaiting_recovery(CONNECTION));
    f.store
        .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER fail_recovery"));
    assert_eq!(
        without_instances(f.store.recover_catalog_plugin_grants().unwrap()),
        [
            change("A", PluginAccessState::None),
            change("B", PluginAccessState::None),
        ]
    );
    assert!(f.store.recover_catalog_plugin_grants().unwrap().is_empty());
    assert!(!f.store.catalog_plugin_awaiting_recovery(CONNECTION));
    assert_eq!(f.state("A"), PluginAccessState::None);
    assert!(f.invokes().is_empty());
    assert_eq!(remove().unwrap(), [CONNECTION]);
    drop(f.store);
    let reopened = PlexusStore::open(&plexus_store_descriptor(f.path.to_str().unwrap())).unwrap();
    assert_eq!(
        reopened.catalog_plugin_access_state("B", PACKAGE).unwrap(),
        PluginAccessState::None
    );
    assert!(reopened.recover_catalog_plugin_grants().unwrap().is_empty());
}

#[test]
fn migration_71_keeps_a_v69_legacy_pair_and_backfill_leaves_its_grants_alone() {
    let path = Scratch::database("plugin-access-migrate");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let old = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let v69 = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 69)
        .unwrap();
    old.migrate("plexus", &MIGRATIONS[..=v69]).unwrap();
    let plugin = reviewed(PACKAGE, "ck__alpha", "v1", false);
    let read_rows = |conn: &Connection| {
        conn.query_row(
        "SELECT (SELECT group_concat(id) FROM (SELECT grant_id || ':' || action_selectors || ':' ||
             coalesce(agent_id,'-') || ':' || generation AS id FROM grants ORDER BY grant_id)),
                (SELECT credential_binding FROM connections WHERE connection_id=?1)", [CONNECTION],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
    )
    };
    let original = old.with_conn_fenced(|conn| {
        upsert_manifest_on_conn(conn, CATALOG_PRINCIPAL, &plugin.manifest, Some(PACKAGE))?;
        conn.execute_batch(
            "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                 VALUES ('direct','plugin-ck__alpha','ck__alpha','active',1,1);
             INSERT INTO catalog_plugin_installs (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id)
                 VALUES ('@cortexkit/plugin-alpha','1.0','v1','archive','ck__alpha','plugin-ck__alpha','last');
             INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,
                  authority_kind,risk_ceiling,action_selectors,generation,created_at_ms)
                 VALUES ('direct','legacy-module','plugin-ck__alpha','reserved:prefrontal',NULL,'invoke','write','[\"search\",\"update\"]',5,1),
                        ('direct','legacy-agent','plugin-ck__alpha','reserved:prefrontal','A','invoke','write','[\"search\",\"update\"]',9,1);",
        )?;
        read_rows(conn)
    }).unwrap();
    drop(old);
    let store = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(store.inner.with_read(read_rows).unwrap(), original);
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(
        (
            install.capability_tag.as_ref(),
            install.capability_title.as_ref(),
            install.capability_guide.as_ref()
        ),
        (None, None, None)
    );
    assert_eq!(
        store.catalog_plugin_access_state("A", PACKAGE).unwrap(),
        PluginAccessState::Granted
    );
    assert_eq!(
        store
            .grant_catalog_plugin_access("B", PACKAGE, "v1", "request")
            .unwrap(),
        PluginGrantOutcome::NotInstalled
    );
    assert!(store
        .backfill_catalog_plugin_capability(&install, &access("review", false, &[]).capability)
        .unwrap());
    assert_eq!(store.inner.with_read(read_rows).unwrap(), original);
    let upgrade = reviewed(PACKAGE, "ck__alpha", "v2", true);
    let applied = store
        .apply_catalog_plugins_with_access(
            "upgrade",
            &[upgrade],
            &BTreeSet::new(),
            &BTreeMap::from([(PACKAGE.into(), access("upgrade", true, &[]))]),
        )
        .unwrap();
    assert_eq!(
        without_instances(applied.pair_changes),
        [change("A", PluginAccessState::None)]
    );
    assert_eq!(
        store.catalog_plugin_access_state("A", PACKAGE).unwrap(),
        PluginAccessState::None
    );
}

#[test]
fn migration_81_preserves_legacy_capabilities_and_is_idempotent() {
    let path = Scratch::database("plugin-capability-summary-migrate");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let raw = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let v80 = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 80)
        .unwrap();
    raw.migrate("plexus", &MIGRATIONS[..=v80]).unwrap();
    raw.with_conn_fenced(|conn| {
        conn.execute_batch(
            "INSERT INTO catalog_plugin_installs
                (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id,
                 capability_tag,capability_title,capability_guide)
             VALUES ('@cortexkit/plugin-alpha','1.0','v1','archive','ck__alpha','plugin-ck__alpha','last',
                     'plugin:alpha','Alpha','Guide');",
        )
    })
    .unwrap();
    raw.migrate("plexus", MIGRATIONS).unwrap();
    drop(raw);

    let store = PlexusStore::open(&descriptor).unwrap();
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(install.capability_tag.as_deref(), Some("plugin:alpha"));
    assert_eq!(install.capability_title.as_deref(), Some("Alpha"));
    assert_eq!(install.capability_guide.as_deref(), Some("Guide"));
    assert_eq!(install.capability_summary, None);

    let capability = access("review", false, &[]).capability;
    assert!(store
        .backfill_catalog_plugin_capability(&install, &capability)
        .unwrap());
    assert!(!store
        .backfill_catalog_plugin_capability(&install, &capability)
        .unwrap());
    drop(store);

    let reopened = PlexusStore::open(&descriptor).unwrap();
    let current = reopened.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(
        current.capability_summary.as_deref(),
        Some(capability.summary.as_str())
    );
    assert_eq!(current.capability_tag, install.capability_tag);
    assert_eq!(current.capability_title, install.capability_title);
    assert_eq!(current.capability_guide, install.capability_guide);
}

fn pick_offer(digest: &str, sections: &[(&str, &[(&str, &str)])], at: i64) -> PluginPickOffer {
    PluginPickOffer {
        picks_digest: digest.into(),
        sections: sections
            .iter()
            .map(|(key, packages)| PluginPickSection {
                key: (*key).into(),
                option_ids: BTreeSet::from(["A".into(), "B".into()]),
                packages: packages
                    .iter()
                    .map(|(package, manifest)| ((*package).into(), (*manifest).into()))
                    .collect(),
            })
            .collect(),
        created_at_ms: at,
    }
}

#[test]
fn one_pick_digest_holds_an_offer_for_each_set_of_versions_and_each_expires_alone() {
    let f = Fixture::new();
    let now = now_ms();
    let offers = || f.store.catalog_plugin_pick_offers("shared-digest").unwrap();
    let v1 = pick_offer(
        "shared-digest",
        &[("alfonsos", &[(PACKAGE, "v1")])],
        now - 2,
    );
    let v2 = pick_offer(
        "shared-digest",
        &[("alfonsos", &[(PACKAGE, "v2")])],
        now - 1,
    );
    f.store.save_catalog_plugin_pick_offer(&v1).unwrap();
    f.store.save_catalog_plugin_pick_offer(&v2).unwrap();
    assert_eq!(offers(), [v2.clone(), v1.clone()]);

    let renewed = PluginPickOffer {
        created_at_ms: now,
        ..v1.clone()
    };
    f.store.save_catalog_plugin_pick_offer(&renewed).unwrap();
    assert_eq!(offers(), [renewed.clone(), v2.clone()]);

    let expired = PluginPickOffer {
        created_at_ms: now - super::PICK_OFFER_LIFETIME_MS - 1,
        ..v2
    };
    f.store.save_catalog_plugin_pick_offer(&expired).unwrap();
    assert_eq!(offers(), [renewed]);
    f.store.prune_catalog_plugin_pick_offers().unwrap();
    let rows: i64 = f.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM catalog_plugin_pick_offer_packages",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(rows, 1);
}

#[test]
fn an_apply_uses_up_one_plugin_of_an_offer_and_leaves_the_others() {
    let f = Fixture::new();
    let offer = pick_offer(
        "shared-digest",
        &[
            (
                "alfonsos",
                &[(PACKAGE, "v1"), ("@cortexkit/plugin-beta", "b1")],
            ),
            ("alfonsos-2", &[("@cortexkit/plugin-gamma", "g1")]),
            // Ten sorts after two.
            ("alfonsos-10", &[("@cortexkit/plugin-delta", "d1")]),
        ],
        now_ms(),
    );
    f.store.save_catalog_plugin_pick_offer(&offer).unwrap();
    f.apply("install", "v1", false, &["A"]);
    let mut left = offer.clone();
    left.sections[0].packages.remove(PACKAGE);
    assert_eq!(
        f.store.catalog_plugin_pick_offers("shared-digest").unwrap(),
        [left]
    );
}

#[test]
fn an_offer_from_the_older_table_is_read_and_used_up() {
    let f = Fixture::new();
    let now = now_ms();
    f.store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO catalog_plugin_pick_offers
                 (picks_digest, package, manifest_sha256, option_ids, created_at_ms)
             VALUES ('older-digest', ?1, 'v1', '[\"A\",\"B\"]', ?2)",
            (PACKAGE, now),
        )
    });
    let read = || f.store.catalog_plugin_pick_offers("older-digest").unwrap();
    let older = pick_offer("older-digest", &[("alfonsos", &[(PACKAGE, "v1")])], now);
    assert_eq!(read(), [older]);
    let newer = pick_offer("older-digest", &[("alfonsos", &[(PACKAGE, "v2")])], now);
    f.store.save_catalog_plugin_pick_offer(&newer).unwrap();
    assert_eq!(
        read().len(),
        2,
        "an offer of an older build stays beside new ones"
    );
    f.apply("install", "v1", false, &["A"]);
    assert_eq!(read(), []);
}

#[test]
fn the_oldest_unused_offer_of_a_digest_goes_when_there_are_too_many() {
    let f = Fixture::new();
    let now = now_ms();
    let save = |package: &str, manifest: &str, at| {
        f.store
            .save_catalog_plugin_pick_offer(&pick_offer(
                "shared-digest",
                &[("alfonsos", &[(package, manifest)])],
                at,
            ))
            .unwrap();
    };
    save(PACKAGE, "v1", now - 100);
    f.apply("install", "v1", false, &[]);
    for version in 0..32 {
        save(
            "@cortexkit/plugin-beta",
            &format!("b{version}"),
            now - 50 + version,
        );
    }
    let kept: Vec<String> = f
        .store
        .catalog_plugin_pick_offers("shared-digest")
        .unwrap()
        .into_iter()
        .map(|offer| offer.sections[0].packages["@cortexkit/plugin-beta"].clone())
        .collect();
    // The used offer counts towards the 32 and stays.
    let expected: Vec<_> = (1..32).rev().map(|version| format!("b{version}")).collect();
    assert_eq!(kept, expected);
    let rows: i64 = f.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM catalog_plugin_pick_offer_packages",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(rows, 32);
}

/// Each connection's `enabled_for` in the connections overview, or `None`
/// when the row has no such member.
fn enabled_for(f: &Fixture) -> BTreeMap<String, Option<u64>> {
    let overview =
        serde_json::to_value(f.store.connections_overview(now_ms(), false).unwrap()).unwrap();
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["connection_id"].as_str().unwrap().to_owned(),
                row.get("enabled_for").map(|count| count.as_u64().unwrap()),
            )
        })
        .collect()
}

fn plugin_count(f: &Fixture) -> Option<u64> {
    enabled_for(f)[CONNECTION]
}

/// Run a store write and report whether it told overview watchers that the
/// overview may have changed.
fn wakes_watchers<T>(f: &Fixture, write: impl FnOnce() -> T) -> (T, bool) {
    let structure = || f.store.subscribe_connections_overview().borrow().structure;
    let before = structure();
    let value = write();
    (value, structure() != before)
}

fn grant(f: &Fixture, agent: &str) {
    assert!(matches!(
        f.store
            .grant_catalog_plugin_access(agent, PACKAGE, "v1", agent)
            .unwrap(),
        PluginGrantOutcome::Applied {
            state: PluginAccessState::Granted,
            ..
        }
    ));
}

#[test]
fn overview_counts_the_fonsos_each_plugin_install_is_enabled_for() {
    let f = Fixture::new();
    f.store
        .insert_connection("direct", "brave", "brave_rest", "active", &json!({}))
        .unwrap();
    f.apply("install", "v1", false, &["A", "B", "C"]);
    // A grant that does not cover every served action is not access.
    f.insert_legacy(
        "partial-d",
        Some("D"),
        "invoke",
        "read",
        r#"["search"]"#,
        None,
    );
    assert_eq!(f.state("D"), PluginAccessState::None);
    assert_eq!(
        enabled_for(&f),
        BTreeMap::from([("brave".into(), None), (CONNECTION.into(), Some(3))])
    );
    f.store
        .revoke_catalog_plugin_access("B", PACKAGE, "operator")
        .unwrap();
    assert_eq!(plugin_count(&f), Some(2));
}

#[test]
fn every_write_that_moves_a_granted_pair_wakes_overview_watchers() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &[]);
    assert_eq!(plugin_count(&f), Some(0));

    for agent in ["A", "B", "C", "D"] {
        let ((), woke) = wakes_watchers(&f, || grant(&f, agent));
        assert!(woke, "granting {agent} did not wake overview watchers");
    }
    assert_eq!(plugin_count(&f), Some(4));

    let (changes, woke) = wakes_watchers(&f, || {
        f.store
            .revoke_catalog_plugin_access("A", PACKAGE, "operator")
            .unwrap()
    });
    assert_eq!(
        without_instances(changes),
        [change("A", PluginAccessState::None)]
    );
    assert!(
        woke,
        "a plugin_access revoke did not wake overview watchers"
    );
    assert_eq!(plugin_count(&f), Some(3));

    let (changes, woke) = wakes_watchers(&f, || {
        f.store
            .revoke_catalog_plugin_access("nobody", PACKAGE, "operator")
            .unwrap()
    });
    assert!(changes.is_empty());
    assert!(
        !woke,
        "a revoke that changed nothing woke overview watchers"
    );

    // A durable revoke of a Permissions row, as the revoke events from the
    // Permissions page apply it.
    let now = now_ms();
    let rows = crate::permissions::list(&f.store, Some("B"), now).unwrap();
    let row = rows
        .iter()
        .find(|row| matches!(row, crate::permissions::ListedRow::PluginAccess(_)))
        .expect("B's plugin access row");
    let (outcome, woke) = wakes_watchers(&f, || {
        crate::permissions::apply_durable_revoke(
            &f.store,
            row.id(),
            now + 60_000,
            now,
            false,
            |_, _| {},
        )
        .unwrap()
    });
    assert_eq!(outcome, crate::permissions::DurableRevokeOutcome::Revoked);
    assert!(
        woke,
        "a durable Permissions revoke did not wake overview watchers"
    );
    assert_eq!(plugin_count(&f), Some(2));

    // An administrator revoking one grant by id.
    let c_grant = f
        .invokes()
        .into_iter()
        .find(|row| row.agent.as_deref() == Some("C"))
        .unwrap()
        .id;
    let (changes, woke) = wakes_watchers(&f, || {
        f.store
            .revoke_catalog_plugin_grant_audited(
                OWNER,
                &c_grant,
                "operator",
                crate::storage::history_reports::PressBy::command(false),
                &|_| {
                    AuditRecord::ceremony(
                        OWNER,
                        None,
                        Some(CONNECTION),
                        "revoke_grant",
                        "write",
                        None,
                    )
                },
            )
            .unwrap()
            .unwrap()
    });
    assert_eq!(
        without_instances(changes),
        [change("C", PluginAccessState::None)]
    );
    assert!(
        woke,
        "an audited grant revoke did not wake overview watchers"
    );
    assert_eq!(plugin_count(&f), Some(1));

    // The retired-agent sweep revokes through the ordinary grant revoke.
    let registry = crate::agent_registry::StubAgentRegistry::with_default_response(
        crate::agent_registry::AgentLookup::Known,
    );
    registry.set_response("D", crate::agent_registry::AgentLookup::Retired);
    let (sweep, woke) = wakes_watchers(&f, || {
        crate::agent_retirement::sweep_retired_agents(&f.store, &registry).unwrap()
    });
    assert_eq!(sweep.agents_gone, ["D"]);
    assert!(
        woke,
        "the retired-agent sweep did not wake overview watchers"
    );
    assert_eq!(plugin_count(&f), Some(0));

    grant(&f, "E");
    let (_, woke) = wakes_watchers(&f, || {
        f.store
            .apply_catalog_plugins("remove", &[], &BTreeSet::new())
            .unwrap()
    });
    assert!(woke, "removing the plugin did not wake overview watchers");
    assert_eq!(enabled_for(&f).get(CONNECTION), None);
}

#[test]
fn a_plugin_awaiting_grant_recovery_counts_no_fonso_and_both_steps_wake_watchers() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &["B", "A"]);
    assert_eq!(plugin_count(&f), Some(2));
    f.store.sql_for_test(|conn| conn.execute_batch(
        "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
            BEGIN INSERT INTO test_child VALUES (7); END;",
    ));
    let (removed, woke) = wakes_watchers(&f, || {
        f.store
            .apply_catalog_plugins("remove", &[], &BTreeSet::new())
    });
    assert!(removed.is_err());
    assert!(
        woke,
        "a failed write left awaiting recovery did not wake overview watchers"
    );
    // The grants are still stored, but access reads them as gone.
    assert_eq!(f.invokes().len(), 3);
    assert!(f.store.catalog_plugin_awaiting_recovery(CONNECTION));
    assert_eq!(plugin_count(&f), Some(0));
    f.store
        .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER fail_removal_commit"));
    let (recovered, woke) = wakes_watchers(&f, || f.store.recover_catalog_plugin_grants().unwrap());
    assert_eq!(recovered.len(), 2);
    assert!(
        woke,
        "finishing grant recovery did not wake overview watchers"
    );
    assert_eq!(plugin_count(&f), Some(0));
}

#[test]
fn pair_changes_carry_the_install_title_and_summary_and_omit_a_missing_one() {
    let f = Fixture::new();
    f.apply("install", "v1", false, &["A"]);
    let named = |agent, state, summary: Option<&str>| PluginPairChange {
        summary: summary.map(Into::into),
        ..change(agent, state)
    };
    let set_summary = |summary: Option<&str>| {
        f.store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_plugin_installs SET capability_summary=?1 WHERE package=?2",
                (summary, PACKAGE),
            )
            .map(|_| ())
        })
    };

    set_summary(None);
    let PluginGrantOutcome::Applied { pair_changes, .. } = f
        .store
        .grant_catalog_plugin_access("B", PACKAGE, "v1", "request")
        .unwrap()
    else {
        panic!("grant not applied");
    };
    assert_eq!(
        without_instances(pair_changes),
        [named("B", PluginAccessState::Granted, None)]
    );

    // A blank stored summary is no summary.
    set_summary(Some("  "));
    assert_eq!(
        without_instances(
            f.store
                .revoke_catalog_plugin_access("B", PACKAGE, "operator")
                .unwrap()
        ),
        [named("B", PluginAccessState::None, None)]
    );

    // Removing the install still names it in the notice for each lost pair.
    set_summary(Some("Finds pages in a workspace."));
    let removed = f
        .store
        .apply_catalog_plugins_with_access("remove", &[], &BTreeSet::new(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        without_instances(removed.pair_changes),
        [named(
            "A",
            PluginAccessState::None,
            Some("Finds pages in a workspace.")
        )]
    );
}
