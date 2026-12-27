use serde_json::json;

use super::*;
use crate::mcp_route::parse_server_entry;
use crate::storage::catalog_plugins::{
    AddLocalMcpOutcome, AddMcpOutcome, AddedLocalMcpManifest, AddedMcpManifest, InstallPicks,
    McpAuth, OWNER,
};
use crate::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use crate::storage::CatalogActionInput;
use crate::test_scratch::{open_store, Scratch};
use crate::PlexusStore;

const JUNIPER: &str = "agent_aaaaaaaaaaaa0001";
const WILLOW: &str = "agent_bbbbbbbbbbbb0001";

fn picks(agent: Option<&str>) -> InstallPicks {
    InstallPicks {
        review_id: "trial-review".into(),
        agent_ids: agent.into_iter().map(str::to_owned).collect(),
    }
}

fn tag(package: &str) -> Option<String> {
    Some(format!(
        "plugin:local.{}/v1",
        package.strip_prefix("@local/plugin-")?
    ))
}

fn remote(store: &PlexusStore, name: &str, host: &str, agent: &str) -> String {
    let url = format!("https://{host}.example.com/mcp");
    let AddMcpOutcome::Added(result) = store
        .add_mcp(
            AddedMcpManifest::new(name, &url, McpAuth::None).unwrap(),
            None,
            picks(Some(agent)),
            tag,
        )
        .unwrap()
    else {
        panic!("expected a new server");
    };
    result.changed_connections[0].clone()
}

fn study(store: &PlexusStore) {
    let connection = remote(store, "Study Library", "study-library", JUNIPER);
    for (action, effect) in [
        ("find_book", RuleEffect::Allow),
        ("send_note", RuleEffect::Deny),
    ] {
        let schema = json!({"type":"object"});
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: connection.clone(),
                principal: OWNER.into(),
                name: action.into(),
                title: None,
                schema_hash: crate::jcs::jcs_sha256(&schema).unwrap(),
                schema,
                risk: if effect == RuleEffect::Allow {
                    "read"
                } else {
                    "write"
                }
                .into(),
                severity: "S1".into(),
                ask_first: true,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        let result = store
            .add_target_rule(
                OWNER,
                &connection,
                &NewTargetRule {
                    holder: RuleHolder::Agent(JUNIPER.into()),
                    action: action.into(),
                    target: RuleTarget::Action,
                    effect,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        assert!(matches!(result, AddRuleOutcome::Applied(_)), "{result:?}");
    }

    let entry = json!({"command":"/example/study-notes","args":[]});
    let digest = crate::jcs::sha256_hex(&crate::jcs::canonicalize(&entry).unwrap());
    let settings = parse_server_entry(
        "study-notes",
        &json!({"server":"study-notes","entry":entry,"server_digest":digest}),
    )
    .unwrap();
    assert!(matches!(
        store
            .add_local_mcp(
                AddedLocalMcpManifest::new("Study Notes", "study-notes").unwrap(),
                &settings,
                &digest,
                picks(None),
                tag,
            )
            .unwrap(),
        AddLocalMcpOutcome::Added(_)
    ));
}

#[test]
#[ignore = "writes the sample data for the whole-computer restore trial"]
fn write_restore_trial() {
    let output = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/restore-trial");
    let here = output.join("here");
    let prepared = output.join("prepared");
    // CI keeps `target` between runs, and with it the data of the last one.
    if output.exists() {
        fs::remove_dir_all(&output).unwrap();
    }
    fs::create_dir_all(&here).unwrap();
    fs::create_dir(&prepared).unwrap();

    let files = Files::from_catalog("store.db", &restore_data::JOURNALS).unwrap();
    let willow = Scratch::directory("restore-trial-willow");
    let store = open_store(&destination(willow.path(), &files).unwrap()).unwrap();
    remote(&store, "Willow Garden", "willow-garden", WILLOW);
    let search = crate::usage::Report::request(
        "trial-garden-search",
        "example",
        "web-search",
        1798286300000,
        None,
    );
    store.write_usage_and_audit(&search, |_| Ok(())).unwrap();
    drop(store);
    for name in &files.backup {
        let path = willow.path().join(name);
        if path.is_file() {
            fs::copy(path, here.join(name)).unwrap();
        }
    }

    let lost = Scratch::directory("restore-trial-study");
    let store = open_store(&destination(lost.path(), &files).unwrap()).unwrap();
    study(&store);
    drop(store);
    // The old permission is gone from the store; only its journal record remains.
    let name = crate::grant_journal::NAME;
    fs::write(lost.path().join(name), b"{\"principal\":\"direct\",\"grant_id\":\"study-old-revocation\",\"revoked_at_ms\":1798286300000}\n").unwrap();

    let mut entries = Vec::new();
    for name in &files.backup {
        let source = lost.path().join(name);
        if !source.is_file() {
            continue;
        }
        let stem = if name == "store.db" {
            "store"
        } else {
            name.strip_suffix(".jsonl").unwrap()
        };
        let entry = prepared.join(stem);
        fs::create_dir(&entry).unwrap();
        fs::copy(&source, entry.join(name)).unwrap();
        let sum = crate::jcs::sha256_hex(&fs::read(&source).unwrap());
        let digest = crate::jcs::sha256_hex(format!("{sum}  {name}\n").as_bytes());
        entries.push(json!({
            "id": format!("plexus/{stem}"), "path": stem, "to": name, "to_is": "file",
            "read_at_ms": 1798286390000_i64, "digest": digest,
        }));
    }
    let doc = json!({
        "format":"engram-restore/v1", "module":"plexus", "run":"rr_TRIAL", "restore_run":"rr_TRIAL",
        "computer":{"name":"Study", "machine_id":"aaaaaaaaaaaa0001aaaaaaaaaaaa0001"},
        "made_at_ms":1798286400000_i64, "this_computer":false, "entries": entries,
    });
    fs::write(
        prepared.join("restore.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    println!("Wrote {}", output.display());
}
