//! Cross-module samples captured from the outbox after real store writes.

use crate::fleet_guard::tests::{
    install_version, plugin_at, samples, set_time, SharingRig, PACKAGE,
};
use crate::test_support::open_memory_store;
use plexus_core::storage::catalog_plugins::{
    AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
};
use plexus_core::storage::removal_reports::{PressPlace, RuleNames};
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{
    now_ms, AuditRecord, DeleteConnectionOutcome, LooseningWrite, PlexusStore,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf};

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
    let report = store
        .first_removal_report(now_ms())
        .unwrap()
        .expect("press wrote a history report");
    store.finish_removal_report(&report.id).unwrap();
    assert!(store.first_removal_report(now_ms()).unwrap().is_none());
    serde_json::from_str(&report.body).unwrap()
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
        .switch_off_catalog_plugin_access(CEDAR, PACKAGE, OWNER, PressPlace::ThisComputer)
        .unwrap();
    recorded(&store)
}

fn signed_switch() -> Value {
    let rig = SharingRig::writing(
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
        .switch_off_catalog_plugin_access(BIRCH, PACKAGE, OWNER, PressPlace::ThisComputer)
        .unwrap();
    recorded(store)
}

fn added_server(store: &PlexusStore, name: &str, host: &str, agents: &[&str]) -> String {
    let added = store
        .add_mcp(
            AddedMcpManifest::new(
                name,
                &format!("https://{host}.example.com/mcp"),
                McpAuth::None,
            )
            .unwrap(),
            None,
            InstallPicks {
                review_id: "history-sample-review".into(),
                agent_ids: agents.iter().map(|id| (*id).into()).collect(),
            },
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
        .remove_mcp_with_history(&target, OWNER, Some((PressPlace::PairedComputer, &names())))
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
        .revoke_catalog_plugin_grant_audited(OWNER, &grant.grant_id, OWNER, &|_| {
            AuditRecord::ceremony(OWNER, None, Some(&connection), "revoke_grant", "read", None)
        })
        .unwrap()
        .unwrap();
    recorded(&store)
}

fn delete_connection() -> Value {
    let store = open_memory_store("history sample: admin connection deletion");
    let connection = added_server(&store, "Notebook", "notebook", &[]);
    add_rule(
        &store,
        &connection,
        CEDAR,
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    let LooseningWrite::NeedsCheck(ending) = store
        .plan_delete_connection_confirmation(OWNER, &connection)
        .unwrap()
    else {
        panic!("the sample deletion needs confirmation")
    };
    assert!(matches!(
        store
            .delete_connection_checked(OWNER, &connection, Some(&ending), &names())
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
        .remove_mcp_with_history(&target, OWNER, Some((PressPlace::ThisComputer, &names())))
        .unwrap()
        .unwrap();
    recorded(&store)
}

fn normalize(body: &mut Value, press: usize) {
    let fixed_rule_ids = body.get("more").is_some();
    body["id"] = json!(format!("{:032x}", press + 1));
    body["removed_at_ms"] = json!(1798355417912_i64 + press as i64);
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
    reports
        .iter_mut()
        .enumerate()
        .map(|(index, body)| {
            normalize(body, index);
            format!(
                "{}\n",
                json!({"method":"permissions.report_removed","params":body})
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_history_wire_samples() {
    let reports = capture().await;
    let sums = format!(
        "{}  reports.jsonl\n",
        plexus_core::jcs::sha256_hex(reports.as_bytes())
    );
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/history-removals-v1");
    if std::env::var("PLEXUS_REGENERATE_HISTORY_REMOVALS").as_deref() == Ok("1") {
        assert_eq!(
            capture().await,
            reports,
            "independent presses must give the same normalized samples"
        );
        let output =
            std::env::var_os("PLEXUS_HISTORY_REMOVALS_OUTPUT_DIR").map_or(fixture, PathBuf::from);
        std::fs::write(output.join("reports.jsonl"), reports).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(fixture.join("reports.jsonl")).unwrap(),
            reports
        );
        assert_eq!(
            std::fs::read_to_string(fixture.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}
