//! Cross-module samples captured from the outbox after real store writes.

use super::take_test_report;
use crate::fleet_guard::tests::{
    install_version, plugin_at, samples, set_time, SharingRig, PACKAGE,
};
use crate::manifest;
use crate::test_support::open_memory_store;
use crate::tests::web_search_provider_admin_tests::{request, state_with_endpoint, Outcome};
use plexus_core::storage::catalog_plugins::{
    AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth, PagePicks,
};
use plexus_core::storage::fleet_guard::PlaceForDenies;
use plexus_core::storage::history_reports::{
    PressBy, PressDevice, PressPlace, ReportKind, RuleNames,
};
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{
    AuditActor, AuditRecord, DeleteConnectionOutcome, GrantMintRequest, LooseningWrite, PlexusStore,
};
use plexus_core::test_scratch::Scratch;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

const OWNER: &str = "direct";
const CEDAR: &str = "agent_0123456789abcdef";
const BIRCH: &str = "agent_fedcba9876543210";
const SIGNED_AT: u64 = 1_790_000_000_000;

fn names() -> RuleNames {
    RuleNames {
        agents: BTreeMap::from([
            (CEDAR.into(), "Cedar".into()),
            (BIRCH.into(), "Birch".into()),
        ]),
        ..RuleNames::default()
    }
}

fn recorded(store: &PlexusStore) -> Value {
    recorded_as(store, ReportKind::Removed)
}

fn recorded_as(store: &PlexusStore, kind: ReportKind) -> Value {
    let report = take_test_report(store, kind).expect("press wrote a history report");
    assert!(take_test_report(store, kind).is_none());
    report
}

fn install_plugin_with_access(store: &PlexusStore) -> String {
    let plugin = plugin_at("1.0.0", "https://notes.example.com/mcp");
    let digest = plugin.manifest_sha256.clone();
    install_version(store, plugin);
    store
        .grant_catalog_plugin_access(CEDAR, PACKAGE, &digest, OWNER)
        .unwrap();
    store
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package == PACKAGE)
        .unwrap()
        .connection_id
}

fn switch() -> Value {
    let store = open_memory_store("history sample: local switch");
    install_plugin_with_access(&store);
    store
        .switch_off_catalog_plugin_access(CEDAR, PACKAGE, OWNER, PressBy::command(false))
        .unwrap();
    recorded(&store)
}

fn signed_switch() -> Value {
    let rig = SharingRig::new(
        "history sample: signed switch",
        json!({"agents":[{"agentId":BIRCH,"displayName":"Birch"}]}),
    );
    let plugin = plugin_at("1.0.0", "https://notes.example.com/mcp");
    let digest =
        plexus_core::fleet_guard::reach_digest(&plugin.manifest.manifest, None, &plugin.scopes)
            .unwrap();
    let store = rig.state.store();
    install_version(store, plugin);
    set_time(&rig.state, SIGNED_AT + 1000);
    let grant = samples::GrantSpec::new(
        1,
        vec![samples::may_use(BIRCH, PACKAGE, &digest)],
        SIGNED_AT,
    );
    rig.deliver(&grant.sign());
    assert!(rig.may_use(BIRCH, PACKAGE));
    store
        .switch_off_catalog_plugin_access(BIRCH, PACKAGE, OWNER, PressBy::command(false))
        .unwrap();
    recorded(store)
}

fn added_server(store: &PlexusStore, name: &str, host: &str, agents: &[&str]) -> String {
    let picks = InstallPicks {
        review_id: "history-sample-review".into(),
        agent_ids: agents.iter().map(|id| (*id).into()).collect(),
    };
    add_server(store, name, host, picks.into())
}

fn add_server(store: &PlexusStore, name: &str, host: &str, picks: PagePicks) -> String {
    let added = store
        .add_mcp(
            AddedMcpManifest::new(
                name,
                &format!("https://{host}.example.com/mcp"),
                McpAuth::None,
            )
            .unwrap(),
            None,
            picks,
            |package| cortexkit_role_tool_provider::plugin_capability_tag(package, 1),
        )
        .unwrap();
    let AddMcpOutcome::Added(added) = added else {
        panic!("the sample server must be newly added")
    };
    added.changed_connections.into_iter().next().unwrap()
}

fn add_rule(
    store: &PlexusStore,
    connection: &str,
    agent: &str,
    target: RuleTarget,
    effect: RuleEffect,
) -> String {
    let result = store
        .add_target_rule(
            OWNER,
            connection,
            &NewTargetRule {
                holder: RuleHolder::Agent(agent.into()),
                action: "*".into(),
                target,
                effect,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
    let AddRuleOutcome::Applied(id) = result else {
        panic!("expected a new rule: {result:?}")
    };
    id
}

fn remove_server() -> Value {
    let store = open_memory_store("history sample: server removal");
    let connection = added_server(&store, "Docs", "docs", &[CEDAR]);
    add_rule(
        &store,
        &connection,
        BIRCH,
        RuleTarget::Action,
        RuleEffect::Deny,
    );
    let target = store.added_mcp_target(&connection).unwrap().unwrap();
    store
        .remove_mcp_with_history(
            &target,
            OWNER,
            Some((
                PressBy::new(PressPlace::PairedComputer(None), false),
                &names(),
            )),
        )
        .unwrap()
        .unwrap();
    recorded(&store)
}

fn revoke_grant() -> Value {
    let store = open_memory_store("history sample: admin revoke");
    let connection = install_plugin_with_access(&store);
    let grant = store
        .list_all_grants(OWNER)
        .unwrap()
        .into_iter()
        .find(|grant| grant.connection_id == connection && grant.agent_id.as_deref() == Some(CEDAR))
        .unwrap();
    store
        .revoke_catalog_plugin_grant_audited(
            OWNER,
            &grant.grant_id,
            OWNER,
            PressBy::command(false),
            &|_| {
                AuditRecord::ceremony(OWNER, None, Some(&connection), "revoke_grant", "read", None)
            },
        )
        .unwrap()
        .unwrap();
    recorded(&store)
}

fn server_with_rule(store: &PlexusStore) -> String {
    let connection = added_server(store, "Notebook", "notebook", &[]);
    add_rule(
        store,
        &connection,
        CEDAR,
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    connection
}

fn delete_connection() -> Value {
    let store = open_memory_store("history sample: admin connection deletion");
    let connection = server_with_rule(&store);
    let LooseningWrite::NeedsCheck(ending) = store
        .plan_delete_connection_confirmation(OWNER, &connection)
        .unwrap()
    else {
        panic!("the sample deletion needs confirmation")
    };
    assert!(matches!(
        store
            .delete_connection_checked(
                OWNER,
                &connection,
                Some(&ending),
                &names(),
                PressBy::command(false)
            )
            .unwrap(),
        LooseningWrite::Written(DeleteConnectionOutcome::Deleted { .. })
    ));
    recorded(&store)
}

fn remove_server_with_many_rules() -> Value {
    use plexus_core::{manifest::TargetKind, targets::TargetScope};
    let store = open_memory_store("history sample: capped rows");
    let connection = added_server(&store, "Sites", "sites", &[]);
    for n in 1..=66 {
        let id = add_rule(
            &store,
            &connection,
            CEDAR,
            RuleTarget::Target {
                kind: TargetKind::WebHost,
                scope: TargetScope::Exact,
                value: format!("site{n:02}.example.com"),
            },
            RuleEffect::Deny,
        );
        // The store takes the first 64 by rule id. Fix the fixture ids before removing the server
        // so the same 64 sites are sampled, without reordering or adding any reported rows.
        let fixed = format!("plxr_{n:024x}");
        assert_eq!(
            store.sql_for_test(|conn| conn.execute(
                "UPDATE target_rules SET rule_id=?2 WHERE rule_id=?1",
                (&id, &fixed)
            )),
            1
        );
    }
    let target = store.added_mcp_target(&connection).unwrap().unwrap();
    store
        .remove_mcp_with_history(&target, OWNER, Some((PressBy::command(false), &names())))
        .unwrap()
        .unwrap();
    recorded(&store)
}

fn switched_on() -> Value {
    let store = open_memory_store("history sample: switched on");
    install_plugin_with_access(&store);
    let digest = &store.catalog_plugin_installs().unwrap()[0].manifest_sha256;
    let device = PressDevice::parse("5eb94746bbabfdb0835f9ea91fe36f6c");
    let place = Some(PressBy::new(PressPlace::Phone(device), false));
    store
        .switch_on_catalog_plugin_access(BIRCH, PACKAGE, digest, None, "press", place)
        .unwrap();
    recorded_as(&store, ReportKind::Given)
}

fn server_with_two_fonsos() -> Value {
    let store = open_memory_store("history sample: server with picks");
    let picks = PagePicks {
        picks: InstallPicks {
            review_id: "history-sample-review".into(),
            agent_ids: [CEDAR, BIRCH].map(String::from).into(),
        },
        by: Some(PressBy::new(
            PressPlace::PairedComputer(PressDevice::parse("f05fcd1fe8d7be51f79bf91c6b7cf285")),
            false,
        )),
    };
    add_server(&store, "Docs", "docs", picks);
    recorded_as(&store, ReportKind::Given)
}

fn page_rule(holder: RuleHolder, target: RuleTarget, effect: RuleEffect) -> NewTargetRule {
    NewTargetRule {
        holder,
        action: "*".into(),
        target,
        effect,
        made_by: RuleOrigin::App,
    }
}

fn rule_on_the_page(
    store: &PlexusStore,
    connection: &str,
    rule: &NewTargetRule,
    for_all: Option<PlaceForDenies>,
) -> Value {
    let actor = AuditActor {
        kind: "direct",
        principal: OWNER,
    };
    let history = Some((PressBy::command(false), &names()));
    store
        .add_target_rule_with_history(OWNER, connection, rule, actor, for_all, history)
        .unwrap();
    recorded_as(store, ReportKind::Given)
}

fn always_allow() -> Value {
    let store = open_memory_store("history sample: rule on the page");
    let connection = added_server(&store, "Docs", "docs", &[]);
    let rule = page_rule(
        RuleHolder::Agent(CEDAR.into()),
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    rule_on_the_page(&store, &connection, &rule, None)
}

fn deny_for_one_site() -> Value {
    let store = open_memory_store("history sample: site on the page");
    let connection = added_server(&store, "Sites", "sites", &[]);
    let target = RuleTarget::Target {
        kind: plexus_core::manifest::TargetKind::WebHost,
        scope: plexus_core::targets::TargetScope::Exact,
        value: "news.example.com".into(),
    };
    let rule = page_rule(RuleHolder::AnyLocal, target, RuleEffect::Deny);
    rule_on_the_page(&store, &connection, &rule, None)
}

fn deny_on_all_computers() -> Value {
    let rig = SharingRig::new(
        "history sample: shared rule on the page",
        json!({"agents":[{"agentId":BIRCH,"displayName":"Birch"}]}),
    );
    rig.for_samples();
    let store = rig.state.store();
    install_version(store, plugin_at("1.0.0", "https://notes.example.com/mcp"));
    let connection = &store.catalog_plugin_installs().unwrap()[0].connection_id;
    let rule = page_rule(
        RuleHolder::Agent(BIRCH.into()),
        RuleTarget::Action,
        RuleEffect::Deny,
    );
    let everywhere = crate::fleet_guard::writing::place_for_denies(&rig.state);
    assert!(everywhere.is_some());
    rule_on_the_page(store, connection, &rule, everywhere)
}

fn seed_grantable_connection(store: &PlexusStore) {
    let settings = json!({});
    store
        .insert_connection(OWNER, "exa", "exa_rest", "active", &settings)
        .unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET ceiling_risk='read', ceiling_selectors='[\"*\"]'",
            [],
        )
    });
}

fn grant_for_a_module() -> Value {
    let store = open_memory_store("history sample: admin grant");
    seed_grantable_connection(&store);
    store
        .mint_grant_bounded_audited(
            &GrantMintRequest {
                principal: OWNER,
                connection_id: "exa",
                grantee_principal: "reserved:broca",
                authority_kind: "invoke",
                requested_risk: "read",
                requested_selectors: &["*".into()],
                expires_at: None,
            },
            &|_| AuditRecord::ceremony(OWNER, None, Some("exa"), "grant", "read", None),
            PressBy::command(false),
        )
        .unwrap()
        .unwrap();
    recorded_as(&store, ReportKind::Given)
}

async fn admin_command(
    store: &Arc<PlexusStore>,
    path: &std::path::Path,
    method: &str,
    params: Value,
) -> Outcome {
    let state = state_with_endpoint(store, None);
    request(
        &state,
        path,
        json!({"method":method,"params":params}),
        Ok(()),
    )
    .await
}

async fn confirmed_grant() -> Value {
    let scratch = Scratch::database("history confirmed grant");
    let path = scratch.path();
    let store = Arc::new(crate::test_support::open_file_store(path));
    seed_grantable_connection(&store);
    let granted = admin_command(
        &store,
        path,
        manifest::ADMIN_GRANT_OP,
        json!({
            "connection_id":"exa", "grantee_principal":"reserved:broca",
            "authority_kind":"invoke", "risk_ceiling":"read", "action_selectors":["*"]
        }),
    )
    .await;
    assert_eq!(granted.prompts.len(), 1, "{}", granted.reply);
    let grant_id = granted.reply["result"]["grant"]["grant_id"]
        .as_str()
        .unwrap();
    let report = recorded_as(&store, ReportKind::Given);
    assert_eq!(
        report["by"],
        json!({"place":"this_computer","verified":true})
    );

    let revoked = admin_command(
        &store,
        path,
        manifest::ADMIN_REVOKE_GRANT_OP,
        json!({"grant_id":grant_id}),
    )
    .await;
    assert_eq!(revoked.prompts.len(), 1, "{}", revoked.reply);
    assert_eq!(revoked.reply["result"]["revoked"], true);
    let removal = recorded(&store);
    assert_eq!(removal["by"], json!({"place":"this_computer"}));
    report
}

async fn delete_by_command(pre_revoke: bool) -> Value {
    let scratch = Scratch::database("history checked deletion");
    let path = scratch.path();
    let store = Arc::new(crate::test_support::open_file_store(path));
    let connection = server_with_rule(&store);
    if pre_revoke {
        assert!(store.revoke_connection(OWNER, &connection).unwrap());
    }
    let deleted = admin_command(
        &store,
        path,
        manifest::ADMIN_DELETE_CONNECTION_OP,
        json!({"connection_id":connection,"dry_run":false}),
    )
    .await;
    assert_eq!(
        deleted.reply["result"]["outcome"], "deleted",
        "{}",
        deleted.reply
    );
    assert_eq!(deleted.prompts.len(), usize::from(!pre_revoke));
    let report = recorded(&store);
    let by = if pre_revoke {
        json!({"place":"this_computer"})
    } else {
        json!({"place":"this_computer","verified":true})
    };
    assert_eq!(report["by"], by);
    report
}

fn normalize(body: &mut Value, press: usize) {
    let fixed_rule_ids = body.get("more").is_some();
    body["id"] = json!(format!("{:032x}", press + 1));
    let time = if body.get("given_at_ms").is_some() {
        "given_at_ms"
    } else {
        "removed_at_ms"
    };
    body[time] = json!(1798355417912_i64 + press as i64);
    for (index, row) in body["rows"].as_array_mut().unwrap().iter_mut().enumerate() {
        if row["granted_at_ms"] != SIGNED_AT {
            row["granted_at_ms"] = json!(1798355400000_i64);
        }
        // Plugin row ids are already stable. The overflow case only has fixed rule ids.
        if !fixed_rule_ids && row["id"].as_str().unwrap().starts_with("plxr_") {
            row["id"] = json!(format!("plxr_{:024x}", (press + 1) * 100 + index));
        }
    }
}

async fn capture() -> String {
    let local_change =
        crate::connections_app_tests::report_for_changed_program_sample(CEDAR, &names()).await;
    let mut reports = [
        switch(),
        signed_switch(),
        remove_server(),
        serde_json::from_str(&local_change).unwrap(),
        revoke_grant(),
        delete_connection(),
        remove_server_with_many_rules(),
        delete_by_command(false).await,
    ];
    assert_eq!(reports[0]["pressed"], "plugin_off");
    assert_eq!(reports[0]["scope"], "this_computer");
    assert_eq!(reports[1]["pressed"], "plugin_off");
    assert_eq!(reports[1]["scope"], "all_computers");
    assert_eq!(reports[1]["rows"][0]["fleet"]["grant_id"], samples::id(1));
    assert_eq!(reports[2]["pressed"], "server_removed");
    assert_eq!(reports[2]["rows"].as_array().unwrap().len(), 2);
    assert_eq!(reports[2]["rows"][1]["effect"], "deny");
    assert_eq!(reports[3]["pressed"], "server_change_accepted");
    assert_eq!(reports[3]["rows"].as_array().unwrap().len(), 1);
    assert!(reports[3]["rows"][0].get("effect").is_none());
    assert_eq!(reports[4]["pressed"], "command_line");
    assert_eq!(reports[4]["rows"][0]["scope"], "plugin_access");
    assert_eq!(reports[5]["pressed"], "command_line");
    assert_eq!(reports[5]["rows"][0]["scope"], "action_rule");
    assert_eq!(reports[6]["pressed"], "server_removed");
    assert_eq!(reports[6]["rows"].as_array().unwrap().len(), 64);
    assert_eq!(reports[6]["more"], 2);
    assert_eq!(reports[7]["pressed"], "command_line");
    lines("permissions.report_removed", &mut reports)
}

async fn capture_given() -> String {
    let mut reports = [
        switched_on(),
        server_with_two_fonsos(),
        always_allow(),
        deny_for_one_site(),
        deny_on_all_computers(),
        grant_for_a_module(),
        confirmed_grant().await,
    ];
    let facts: Vec<_> = reports
        .iter()
        .map(|report| {
            let rows = report["rows"].as_array().unwrap();
            (
                report["pressed"].as_str().unwrap(),
                report["scope"].as_str().unwrap(),
                rows.len(),
                rows[0].get("effect").is_some(),
            )
        })
        .collect();
    assert_eq!(
        facts,
        [
            ("plugin_on", "this_computer", 1, false),
            ("server_added", "this_computer", 2, false),
            ("rule_added", "this_computer", 1, false),
            ("rule_added", "this_computer", 1, true),
            ("rule_added", "all_computers", 1, true),
            ("command_line", "this_computer", 1, false),
            ("command_line", "this_computer", 1, false),
        ]
    );
    lines("permissions.report_given", &mut reports)
}

fn lines(method: &str, reports: &mut [Value]) -> String {
    reports
        .iter_mut()
        .enumerate()
        .map(|(index, body)| {
            normalize(body, index);
            format!("{}\n", json!({"method":method,"params":body}))
        })
        .collect()
}

/// Compare with the checked-in samples, or write them anew when asked to.
fn compare_or_write(name: &str, reports: String, again: impl FnOnce() -> String) {
    let sums = format!(
        "{}  reports.jsonl\n",
        plexus_core::jcs::sha256_hex(reports.as_bytes())
    );
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    if std::env::var("PLEXUS_REGENERATE_HISTORY").as_deref() == Ok("1") {
        assert_eq!(
            again(),
            reports,
            "independent presses must give the same normalized samples"
        );
        let output = std::env::var_os("PLEXUS_HISTORY_OUTPUT_DIR")
            .map_or(fixture, |dir| PathBuf::from(dir).join(name));
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("reports.jsonl"), reports).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        let read = |file| std::fs::read_to_string(fixture.join(file)).unwrap();
        assert_eq!(read("reports.jsonl"), reports);
        assert_eq!(read("SHA256SUMS"), sums);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_history_wire_samples() {
    let reports = capture().await;
    let again = capture().await;
    compare_or_write("history-removals-v1", reports, || again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn given_history_wire_samples() {
    let reports = capture_given().await;
    let again = capture_given().await;
    compare_or_write("history-given-v1", reports, || again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_history_omits_verification_when_nobody_was_asked() {
    delete_by_command(true).await;
}
