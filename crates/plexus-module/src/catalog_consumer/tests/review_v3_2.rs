use super::{
    dispatch, review_json, review_package,
    review_v2::{scope_only_update_reply, skills_only_update_reply},
    signed_folder::{Folders, SignedFolder},
    EmptyFleet, Package, CHECK,
};
use crate::catalog_consumer::activation::tests::apply_pins_for_test;
use plexus_core::{
    manifest::{Risk, Tier, DEFAULT_CATALOG_TTL_S},
    storage::catalog_plugins::PluginAccessState,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const AGENT: &str = "agent_0000000000000001";
/// A key or a named sign-in is only for plugins of CortexKit.
const OWN_MAIL: &str = "@cortexkit/plugin-example-mail";

fn mail_version(
    source: &SignedFolder,
    version: &str,
    edit_tools: impl FnOnce(&mut Value),
) -> SignedFolder {
    let mut members = source.members.clone();
    let mut ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&members["plugin.json"]).unwrap();
    let mut mcp: Value = serde_json::from_slice(&members["mcp.json"]).unwrap();
    ck["version"] = json!(version);
    portable["version"] = ck["version"].clone();
    edit_tools(&mut mcp["mcpServers"]["mail"]["extensions"]["io.cortexkit"]["tools"]);
    members.insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    members.insert("mcp.json".into(), serde_json::to_vec(&mcp).unwrap());
    SignedFolder::assemble(ck, members)
}

fn remove(tool: &mut Value, members: &[&str]) {
    for member in members {
        tool.as_object_mut().unwrap().remove(*member);
    }
}

async fn mail_update(old: &SignedFolder, next: &SignedFolder) -> Value {
    let package = old.pin["name"].as_str().unwrap();
    let store = crate::test_support::open_memory_store("email-tools-review-update");
    apply_pins_for_test(&store, &Folders(&[old]), vec![old.pin.clone()]).await;
    store
        .grant_catalog_plugin_access(
            AGENT,
            package,
            old.pin["manifest_sha256"].as_str().unwrap(),
            "first-review",
        )
        .unwrap();
    assert_eq!(
        store.catalog_plugin_access_state(AGENT, package).unwrap(),
        PluginAccessState::Granted
    );
    dispatch(
        CHECK,
        &json!({"plan_id":"agent-plugins-check","review":"compact/v2","packages":[next.pin]}),
        &Folders(&[next]),
        &store,
        &EmptyFleet,
    )
    .await
}

fn assert_disclosure(reply: &Value, sample: &str) -> usize {
    let Some(facts) = reply["result"]["facts"].as_array() else {
        return 0;
    };
    let mut updates = 0;
    for fact in facts {
        let update = &fact["update"];
        if update.is_null() {
            continue;
        }
        updates += 1;
        let rows = update["rows"].as_array().expect("update rows");
        let keeps_access = update["keeps_access"].as_bool().expect("keeps_access");
        // Retain the published, undisclosed replies as historical evidence. Their replacements
        // are checked below with the same invariant as the other current recordings.
        if matches!(
            sample,
            "plugin-review-v3.1/email-tools-update.json"
                | "plugin-check-asks-v1/skills-only-update.json"
        ) {
            assert!(!keeps_access && rows.is_empty(), "{sample}: {update}");
            continue;
        }
        if !keeps_access {
            assert!(
                !rows.is_empty()
                    || ["added_scopes", "removed_scopes"]
                        .iter()
                        .any(|key| update[*key]
                            .as_array()
                            .is_some_and(|scopes| !scopes.is_empty())),
                "{sample}: update removes access without disclosing a change: {update}"
            );
            if fact["connector"].is_null() {
                assert!(
                    rows.iter()
                        .any(|row| row["label"] == "connector" && row["change"] == "removed"),
                    "{sample}: {update}"
                );
            }
        }
        for row in rows {
            let changed_tool = row["change"] == "changed" && row["before"].get("risk").is_some();
            if let Some(reasons) = row.get("also_changed") {
                assert!(
                    changed_tool,
                    "{sample}: reason on a row other than a changed tool: {row}"
                );
                let reasons = reasons.as_array().unwrap();
                assert!(!reasons.is_empty(), "{sample}: empty also_changed: {row}");
                assert!(
                    reasons.iter().all(|reason| matches!(
                        reason.as_str(),
                        Some(
                            "destinations"
                                | "inputs"
                                | "other"
                                | "preview"
                                | "risk_source"
                                | "wording"
                        )
                    )),
                    "{sample}: {row}"
                );
                assert!(
                    reasons
                        .windows(2)
                        .all(|pair| pair[0].as_str() < pair[1].as_str()),
                    "{sample}: reasons must be sorted and unique: {row}"
                );
            } else if changed_tool {
                assert_ne!(
                    row["before"], row["after"],
                    "{sample}: changed tool with equal sides needs also_changed: {row}"
                );
            }
        }
    }
    updates
}

#[tokio::test]
async fn recorded_update_replies_disclose_changes() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = fixtures.join("plugin-review-v3.2");
    let mail = SignedFolder::from_dir(&fixtures.join("agent-plugins-v1/valid-email-tools"));
    let no_send = mail_version(&mail, "0.9.0", |tools| {
        remove(&mut tools["send_message"], &["email_send"]);
    });
    let unrestricted = mail_version(&mail, "0.9.0", |tools| {
        remove(
            &mut tools["send_message"],
            &["email_send", "args_allowed", "args_fixed"],
        );
    });
    let new_block = mail_version(&mail, "1.0.0", |tools| {
        remove(&mut tools["reply_message"], &["unavailable"]);
        tools["reply_message"]["returns_credentials"] = json!(true);
    });
    let held = mail_version(&mail, "0.9.0", |_| {});
    let fixed_input = mail_version(&mail, "0.9.0", |tools| {
        tools["send_message"]["args_fixed"]["includeSignature"] = json!(true);
    });
    let v3_1_prior = mail_version(&mail, "0.9.0", |tools| {
        for tool in tools.as_object_mut().unwrap().values_mut() {
            remove(
                tool,
                &["args_allowed", "args_fixed", "email_send", "unavailable"],
            );
        }
    });

    let same_provider = |version, auth| {
        let server = SignedFolder::server(&json!("https://mcp.example.com/mail"), auth, json!({}));
        SignedFolder::plugin(OWN_MAIL, version, "Example Mail", Some(server), |_| {})
    };
    let oauth = same_provider(
        "0.9.0",
        json!({"method":"oauth","oauth_profile":"google-workspace"}),
    );
    let api_key = same_provider(
        "1.0.0",
        json!({"method":"api_key","key_provider":"google-workspace","header":"X-API-Key","prefix":""}),
    );
    let same_provider_sign_in = mail_update(&oauth, &api_key).await;

    let regenerate =
        std::env::var("PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_2_REPLIES").as_deref() == Ok("1");
    let record = |name: &str, reply: Value| {
        let path = root.join(format!("{name}.json"));
        let actual = review_json(reply);
        if regenerate {
            if !fs::read_to_string(&path).is_ok_and(|existing| existing == actual) {
                fs::create_dir_all(&root).unwrap();
                fs::write(path, actual).unwrap();
            }
        } else {
            assert_eq!(actual, fs::read_to_string(path).unwrap(), "{name}");
        }
    };

    let block = mail_update(&held, &new_block).await;
    let inputs = mail_update(&fixed_input, &mail).await;
    for (name, reply) in [
        ("email-send-added", mail_update(&no_send, &mail).await),
        (
            "email-send-and-input-limits-added",
            mail_update(&unrestricted, &mail).await,
        ),
        ("blocked-state-changed", block.clone()),
        ("inputs-changed", inputs.clone()),
        ("scopes-widened", scope_only_update_reply().await),
        ("same-provider-sign-in-changed", same_provider_sign_in),
        ("email-tools-update", mail_update(&v3_1_prior, &mail).await),
        ("skills-only-update", skills_only_update_reply().await),
    ] {
        assert_eq!(reply["result"]["ok"], true, "{name}: {reply}");
        assert_eq!(assert_disclosure(&reply, name), 1, "{name}");
        let update = &reply["result"]["facts"][0]["update"];
        assert_eq!(
            update["keeps_access"],
            name == "skills-only-update",
            "{name}: {update}"
        );
        record(name, reply);
    }

    let mut both_blocked = block;
    both_blocked["result"]["facts"][0]["update"]["rows"][0]["after"]["unavailable"] = json!(true);
    record("reader-only-both-blocked-members", both_blocked);
    let mut unknown = inputs.clone();
    unknown["result"]["facts"][0]["update"]["rows"][0]["also_changed"] = json!(["future_reason"]);
    record("reader-only-refuse-unknown-reason", unknown);
    let mut missing = inputs;
    remove(
        &mut missing["result"]["facts"][0]["update"]["rows"][0],
        &["also_changed"],
    );
    record("reader-only-refuse-equal-sides-without-reason", missing);

    let mut count = 0;
    for dir in fs::read_dir(&fixtures).unwrap() {
        let dir = dir.unwrap();
        let name = dir.file_name();
        let name = name.to_str().unwrap();
        if !(name.starts_with("plugin-review-v") || name.starts_with("plugin-check-asks-v")) {
            continue;
        }
        for file in fs::read_dir(dir.path()).unwrap() {
            let file = file.unwrap();
            let filename = file.file_name();
            let filename = filename.to_str().unwrap();
            if filename.ends_with(".json") && !filename.starts_with("reader-only-") {
                let reply = serde_json::from_slice(&fs::read(file.path()).unwrap()).unwrap();
                count += assert_disclosure(&reply, &format!("{name}/{filename}"));
            }
        }
    }
    assert!(
        count >= 25,
        "expected the historical and current update fixtures, found {count}"
    );
}

#[tokio::test]
async fn replacement_without_an_installed_connector_has_no_access_to_disclose() {
    let mail = SignedFolder::from_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent-plugins-v1/valid-email-tools"),
    );
    let old = mail_version(&mail, "0.9.0", |_| {});
    let mut params =
        json!({"plan_id":"agent-plugins-check","review":"compact/v2","packages":[mail.pin]});
    params["packages"][0]["replaces"] = old.pin.clone();
    let store = crate::test_support::open_memory_store("email-tools-review-replaced");
    let reply = dispatch(
        CHECK,
        &params,
        &Folders(&[&old, &mail]),
        &store,
        &EmptyFleet,
    )
    .await;
    // A replacement read from the archive has no local install or grants to remove.
    assert_eq!(
        reply["result"]["facts"][0]["update"],
        json!({"from_version":"0.9.0","keeps_access":false,"rows":[]})
    );
}

#[tokio::test]
async fn agent_plugin_connectors_use_fixed_tier_and_defaults() {
    for auth in [
        json!({"method":"none"}),
        json!({"method":"oauth","oauth_profile":"mcp"}),
        json!({"method":"api_key","key_provider":"example-mail","header":"X-API-Key","prefix":""}),
    ] {
        let server = SignedFolder::server(&json!("https://example.test/mcp"), auth, json!({}));
        let folder = SignedFolder::plugin(OWN_MAIL, "1.0.0", "Example Mail", Some(server), |_| {});
        let pin: Package = serde_json::from_value(folder.pin.clone()).unwrap();
        let reviewed = review_package(&pin, &Folders(&[&folder]), |_| Ok(false), None)
            .await
            .unwrap()
            .connector
            .unwrap();
        let manifest = &reviewed.manifest.manifest;
        assert_eq!(manifest.tier, Tier::S2);
        assert_eq!(
            manifest.defaults.ask_first_risk,
            [Risk::Write, Risk::Destructive]
        );
        assert_eq!(manifest.defaults.catalog_ttl_s, DEFAULT_CATALOG_TTL_S);
        assert!(manifest.defaults.rate_limit.is_none());
    }
}

/// Publishers tell people in `CHANGELOG.md` what a version changes. The file gives
/// a plugin nothing, so an update that only adds it asks nobody anything.
#[tokio::test]
async fn notes_about_a_version_change_no_permission() {
    let plugins = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
    let old = SignedFolder::from_dir(&plugins.join("linear"));
    let mut members = old.members.clone();
    let mut ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&members["plugin.json"]).unwrap();
    ck["version"] = json!("99.0.0");
    portable["version"] = ck["version"].clone();
    members.insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    members.insert(
        "CHANGELOG.md".into(),
        b"## 99.0.0\n- The guide is shorter.\n".to_vec(),
    );
    let next = SignedFolder::assemble(ck, members);
    let reply = mail_update(&old, &next).await;
    let update = &reply["result"]["facts"][0]["update"];
    assert_eq!(update["rows"], json!([]), "{reply:#}");
    assert_eq!(update["keeps_access"], true, "{reply:#}");
}
