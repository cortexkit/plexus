use super::{
    check_without_fleet,
    signed_folder::{Folders, SignedFolder},
    CHECK,
};
use plexus_core::jcs::sha256_hex;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

use super::{dispatch, review_package, EmptyFleet, Refusal};
use crate::catalog_consumer::activation::tests::apply_pins_for_test;
use plexus_core::{
    manifest::Tools,
    storage::catalog_plugins::{
        InstallPicks, PluginAccessState, PluginCapability, PluginPackageAccess, ReviewedPlugin,
    },
    PlexusStore,
};
use std::collections::{BTreeMap, BTreeSet};

const LINEAR: &str = "@cortexkit/plugin-linear";
const AGENT: &str = "agent_0000000000000001";

fn installed_linear(store: &PlexusStore) -> Value {
    let ck = include_bytes!("../../../tests/fixtures/linear-pre-agent-plugins/ck.json");
    let connector = include_str!("../../../tests/fixtures/linear-pre-agent-plugins/connector.json");
    let manifest_sha256 = sha256_hex(ck);
    let archive_sha256 = sha256_hex(b"legacy Linear archive");
    let manifest = crate::catalog_loader::parse_catalog_manifest(connector).unwrap();
    store
        .apply_catalog_plugins_with_access(
            "old",
            &[ReviewedPlugin {
                package: LINEAR.into(),
                version: "1.0.0".into(),
                manifest_sha256: manifest_sha256.clone(),
                archive_sha256: archive_sha256.clone(),
                key_provider: None,
                scopes: BTreeSet::new(),
                manifest,
            }],
            &BTreeSet::new(),
            &BTreeMap::from([(
                LINEAR.into(),
                PluginPackageAccess {
                    capability: PluginCapability {
                        tag: "plugin:cortexkit.linear/v1".into(),
                        title: "Linear".into(),
                        summary: "Track issues and projects in Linear.".into(),
                        guide: "Previously reviewed guide".into(),
                    },
                    tool_names: BTreeSet::new(),
                    picks: Some(InstallPicks {
                        review_id: "first-review".into(),
                        agent_ids: BTreeSet::from([AGENT.into()]),
                    }),
                },
            )]),
        )
        .unwrap();
    json!({"name":LINEAR,"kind":"plugin","version":"1.0.0","manifest_sha256":manifest_sha256,"archive_sha256":archive_sha256})
}

#[tokio::test]
async fn installed_old_form_present_pin_never_reads_catalog_files() {
    let store = crate::test_support::open_memory_store("present-old-linear");
    let mut pin = installed_linear(&store);
    pin["status"] = json!("present");
    let peer =
        |method, _| -> Result<Value, Refusal> { panic!("existing installed pin read {method}") };
    let params = |pin| json!({"plan_id":"existing","review":"compact/v2","packages":[pin]});
    assert_eq!(
        dispatch(CHECK, &params(pin.clone()), &peer, &store, &EmptyFleet).await,
        json!({"result":{"ok":true,"card_section":"","facts":[]}})
    );
    for (field, wrong) in [
        ("version", json!("2.0.0")),
        ("manifest_sha256", json!("0".repeat(64))),
        ("archive_sha256", json!("0".repeat(64))),
    ] {
        let mut wrong_pin = pin.clone();
        wrong_pin[field] = wrong;
        let reply = dispatch(CHECK, &params(wrong_pin), &peer, &store, &EmptyFleet).await;
        super::assert_check_refusal(&reply, "present_package_unknown", "");
    }
}

#[tokio::test]
async fn linear_format_only_update_preserves_reviewed_authority_and_fonso_access() {
    let store = crate::test_support::open_memory_store("linear-format-update");
    let prior = installed_linear(&store);
    assert_eq!(
        store.catalog_plugin_access_state(AGENT, LINEAR).unwrap(),
        PluginAccessState::Granted
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/linear");
    let mut next = SignedFolder::from_dir(&path);
    let mut ck: Value = serde_json::from_slice(&next.members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&next.members["plugin.json"]).unwrap();
    ck["version"] = json!("1.0.1");
    portable["version"] = ck["version"].clone();
    next.members
        .insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    let next = SignedFolder::assemble(ck, next.members);
    let folders = [&next];
    let peer = Folders(&folders);
    let mut params =
        json!({"plan_id":"linear-republish","review":"compact/v2","packages":[next.pin]});
    params["packages"][0]["replaces"] = prior;
    let reply = dispatch(CHECK, &params, &peer, &store, &EmptyFleet).await;
    assert_eq!(
        reply["result"]["facts"][0]["update"],
        json!({"from_version":"1.0.0","keeps_access":true,"rows":[]}),
        "{reply}"
    );
    apply_pins_for_test(&store, &peer, vec![next.pin.clone()]).await;
    assert_eq!(
        store.catalog_plugin_access_state(AGENT, LINEAR).unwrap(),
        PluginAccessState::Granted
    );
    let installed = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(installed.connection_id, "plugin-cortexkit__linear");
    assert_eq!(
        installed.capability_guide.as_deref().unwrap().as_bytes(),
        next.members["skills/linear-guide/SKILL.md"]
    );
}

#[tokio::test]
async fn api_key_provider_uses_the_closed_vault_identifier_format() {
    let fixture = |provider: &str| {
        SignedFolder::plugin(
            "@cortexkit/plugin-reports",
            "1.0.0",
            "Reports",
            Some(SignedFolder::server(
                &json!("https://example.test/mcp"),
                json!({"method":"api_key","key_provider":provider,"header":"X-Key","prefix":""}),
                json!({}),
            )),
            |_| {},
        )
    };
    for invalid in [
        "",
        "UPPER",
        "with space",
        "provider/path",
        "café",
        &"a".repeat(65),
    ] {
        let reply = check(&fixture(invalid)).await;
        let reason = reply["result"]["refusals"][0]["reason"]
            .as_str()
            .unwrap_or_default();
        assert!(
            reason.starts_with("manifest_invalid:") && reason.contains(".auth.key_provider:"),
            "{invalid:?}: {reply}"
        );
    }
    for valid in ["x", "provider-v1.test_0", &"a".repeat(64)] {
        let reply = check(&fixture(valid)).await;
        assert_eq!(reply["result"]["ok"], true, "{valid:?}: {reply}");
        assert_eq!(reply["result"]["needs"], json!([{"provider":valid}]));
    }
}

#[tokio::test]
async fn changing_the_api_key_header_or_prefix_changes_sign_in_and_revokes_access() {
    const NAME: &str = "@cortexkit/plugin-reports";
    let fixture = |version, header, prefix| {
        SignedFolder::plugin(
            NAME,
            version,
            "Reports",
            Some(SignedFolder::server(
                &json!("https://example.test/mcp"),
                json!({"method":"api_key","key_provider":"reports","header":header,"prefix":prefix}),
                json!({}),
            )),
            |_| {},
        )
    };
    for (header, prefix) in [("X-Alternate", "Token "), ("X-Key", "Key ")] {
        let store = crate::test_support::open_memory_store("api-key-policy-update");
        let old = fixture("1.0.0", "X-Key", "Token ");
        let next = fixture("1.0.1", header, prefix);
        apply_pins_for_test(&store, &Folders(&[&old]), vec![old.pin.clone()]).await;
        store
            .grant_catalog_plugin_access(
                AGENT,
                NAME,
                old.pin["manifest_sha256"].as_str().unwrap(),
                "first-review",
            )
            .unwrap();
        assert_eq!(
            store.catalog_plugin_access_state(AGENT, NAME).unwrap(),
            PluginAccessState::Granted
        );
        let reply = dispatch(
            CHECK,
            &json!({"plan_id":"api-key-update","review":"compact/v2","packages":[next.pin]}),
            &Folders(&[&next]),
            &store,
            &EmptyFleet,
        )
        .await;
        let update = &reply["result"]["facts"][0]["update"];
        assert_eq!(update["keeps_access"], false, "{reply}");
        assert_eq!(update["rows"][0]["label"], "sign_in");
        assert_eq!(update["rows"][0]["change"], "changed");
        apply_pins_for_test(&store, &Folders(&[&next]), vec![next.pin.clone()]).await;
        assert_eq!(
            store.catalog_plugin_access_state(AGENT, NAME).unwrap(),
            PluginAccessState::None
        );
        let manifest = store.cached_manifest("cortexkit__reports").unwrap();
        assert_eq!(manifest.credential_bindings[0].key, header);
        assert_eq!(manifest.credential_bindings[0].prefix, prefix);
    }
}

#[tokio::test]
async fn partial_exceptions_translate_and_leave_the_risk_label_to_the_server() {
    let folder = SignedFolder::plugin(
        LINEAR,
        "1.0.0",
        "Linear",
        Some(SignedFolder::server(
            &json!("https://example.test/mcp"),
            json!({"method":"none"}),
            json!({
                "send": {"ask_first":true,"transient_preview":true,"returns_credentials":true,
                    "targets":[{"pointer":"/items/0","kind":"email"}],"words":{"to":"send to","does":"sends"}}
            }),
        )),
        |_| {},
    );
    let pin = serde_json::from_value(folder.pin.clone()).unwrap();
    let reviewed = review_package(&pin, &Folders(&[&folder]), |_| Ok(false), None)
        .await
        .unwrap()
        .unwrap();
    let manifest = reviewed.manifest.manifest;
    assert_eq!(manifest.tools, Some(Tools::FromServer));
    assert_eq!(manifest.tier, plexus_core::manifest::Tier::S2);
    let entry = &manifest.actions_baseline[0];
    assert!(entry.use_server_risk);
    assert!(entry.returns_credentials);
    assert_eq!(entry.ask_first, Some(true));
    assert_eq!(entry.transient_preview, Some(true));
    assert_eq!(entry.targets.as_ref().unwrap()[0].pointer, "/items/0");
    assert_eq!(entry.words.as_ref().unwrap().does, "sends");
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn vectors() -> PathBuf {
    fixtures().join("agent-plugins-v1")
}

async fn check(folder: &SignedFolder) -> Value {
    let params =
        json!({"plan_id":"agent-plugins-check","review":"compact/v2","packages":[folder.pin]});
    check_without_fleet(CHECK, &params, &Folders(&[folder])).await
}

#[tokio::test]
async fn same_display_name_from_two_publishers_gets_distinct_fonso_offers() {
    struct OneFleet;
    impl super::picks::Fleet for OneFleet {
        async fn identity(&self) -> Result<Value, Refusal> {
            Ok(json!({"agents":[{"agentId":AGENT,"displayName":"Ada"}]}))
        }
    }
    let store = crate::test_support::open_memory_store("same-display-different-publishers");
    let mut digests = BTreeSet::new();
    for (case, expected) in [
        ("valid-linear", "Linear"),
        ("valid-third-party", "Linear (@sample-labs)"),
    ] {
        let package = SignedFolder::from_dir(&vectors().join(case));
        let params = json!({"plan_id":"publisher-check","packages":[package.pin]});
        let reply = dispatch(CHECK, &params, &Folders(&[&package]), &store, &OneFleet).await;
        assert_eq!(reply["result"]["ok"], true, "{case}: {reply}");
        assert_eq!(
            reply["result"]["card_picks"]["sections"][0]["label"],
            format!("Which Fonsos may use {expected}?")
        );
        let digest = reply["result"]["picks_digest"].as_str().unwrap();
        let offer = store.catalog_plugin_pick_offer(digest).unwrap().unwrap();
        assert_eq!(offer.package, package.pin["name"]);
        assert!(digests.insert(digest.to_owned()));
    }
}

#[tokio::test]
async fn install_check_verifies_every_consumed_member_before_rendering() {
    let folder = SignedFolder::from_dir(&vectors().join("valid-linear"));
    for path in [
        "ck.json",
        "plugin.json",
        "mcp.json",
        "skills/linear-guide/SKILL.md",
    ] {
        let mut corrupt = folder.clone();
        corrupt.members.get_mut(path).unwrap()[0] ^= 1;
        let reply = check(&corrupt).await;
        super::assert_check_refusal(&reply, "sha_mismatch", "");
        assert!(
            reply["result"].get("card_section").is_none(),
            "{path}: {reply}"
        );
    }
}

#[test]
fn agent_plugins_vector_bytes_match_the_pinned_release() {
    let root = vectors();
    let sums = fs::read(root.join("SHA256SUMS")).unwrap();
    assert_eq!(
        sha256_hex(&sums),
        "f7e0132d4350eba15485421f8e32a5077c9080a3a57653fd8064a565a1423190"
    );
    for line in std::str::from_utf8(&sums).unwrap().lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        assert_eq!(
            sha256_hex(&fs::read(root.join(path)).unwrap()),
            sha,
            "{path}"
        );
    }
}

#[tokio::test]
async fn agent_plugins_vectors_pass_or_refuse_through_the_real_install_check() {
    // The registry and Agents and Projects verify skill front matter before
    // Service Connections reads the already-approved capability guide.
    let mut counts = [0; 3];
    for entry in fs::read_dir(vectors()).unwrap() {
        let entry = entry.unwrap();
        if !entry.file_type().unwrap().is_dir() {
            continue;
        }
        let case = entry.file_name();
        let case = case.to_str().unwrap();
        let folder = SignedFolder::from_dir(&entry.path());
        let expected: Value =
            serde_json::from_slice(&fs::read(entry.path().join("expected.json")).unwrap()).unwrap();
        let result = check(&folder).await;
        if expected["ok"] == true {
            counts[0] += 1;
            assert_eq!(result["result"]["ok"], true, "{case}: {result}");
            assert_eq!(
                result["result"]["facts"][0]["connector"]["tools"],
                expected["browse_entry_plugin"]["tools"],
                "{case}"
            );
        } else if case.starts_with("invalid-skill-") {
            counts[1] += 1;
            assert_eq!(result["result"]["ok"], true, "{case}: {result}");
        } else {
            counts[2] += 1;
            assert_eq!(result["result"]["ok"], false, "{case}: {result}");
            let reason = result["result"]["refusals"][0]["reason"].as_str().unwrap();
            assert!(reason.starts_with("manifest_invalid:"), "{case}: {reason}");
        }
    }
    assert_eq!(counts, [8, 11, 91]);
}

#[tokio::test]
async fn email_tool_overrides_translate_to_the_installed_manifest() {
    let folder = SignedFolder::from_dir(&vectors().join("valid-email-tools"));
    let pin = serde_json::from_value(folder.pin.clone()).unwrap();
    let reviewed = review_package(&pin, &Folders(&[&folder]), |_| Ok(false), None)
        .await
        .unwrap()
        .unwrap();
    let baseline = |name| {
        reviewed
            .manifest
            .manifest
            .actions_baseline
            .iter()
            .find(|entry| entry.name == name)
            .unwrap()
    };
    let send = baseline("send_message");
    assert_eq!(send.email_send, Some(true));
    assert_eq!(
        send.args_allowed.as_deref().unwrap(),
        ["to", "subject", "body", "includeSignature"]
    );
    assert_eq!(send.args_fixed.as_ref().unwrap()["includeSignature"], false);
    assert!(send.targets.is_none());
    let held = baseline("reply_message");
    assert_eq!(held.unavailable.as_deref(), Some("reply_held"));
    assert_eq!(held.email_send, None);
    assert_eq!(
        baseline("save_draft").args_fixed.as_ref().unwrap()["options"],
        json!({"display":{"scale":125.0}})
    );
}

#[tokio::test]
async fn agent_plugins_review_samples_match_the_real_handler() {
    let root = fixtures().join("plugin-review-v3");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_REPLIES").as_deref() == Ok("1");
    let gmail = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/google-gmail");
    for (name, dir) in [
        ("linear", vectors().join("valid-linear")),
        ("third-party", vectors().join("valid-third-party")),
        ("api-key", vectors().join("valid-api-key")),
        ("skills-only", vectors().join("valid-skills-only")),
        ("gmail", gmail),
    ] {
        let folder = SignedFolder::from_dir(&dir);
        let reply = check(&folder).await;
        assert_eq!(reply["result"]["ok"], true, "{name}: {reply}");
        let actual = serde_json::to_vec(&reply).unwrap();
        let path = root.join(format!("{name}.json"));
        if regenerate {
            fs::create_dir_all(&root).unwrap();
            fs::write(path, actual).unwrap();
        } else {
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                fs::read_to_string(path).unwrap(),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn email_tools_review_samples_match_the_real_handler() {
    const NAME: &str = "@sample-labs/plugin-example-mail";
    let next = SignedFolder::from_dir(&vectors().join("valid-email-tools"));
    let mut members = next.members.clone();
    let mut ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&members["plugin.json"]).unwrap();
    let mut mcp: Value = serde_json::from_slice(&members["mcp.json"]).unwrap();
    ck["version"] = json!("0.9.0");
    portable["version"] = ck["version"].clone();
    for tool in mcp["mcpServers"]["mail"]["extensions"]["io.cortexkit"]["tools"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        for member in ["args_allowed", "args_fixed", "email_send", "unavailable"] {
            tool.as_object_mut().unwrap().remove(member);
        }
    }
    members.insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    members.insert("mcp.json".into(), serde_json::to_vec(&mcp).unwrap());
    let old = SignedFolder::assemble(ck, members);
    let store = crate::test_support::open_memory_store("email-tools-review-update");
    apply_pins_for_test(&store, &Folders(&[&old]), vec![old.pin.clone()]).await;
    store
        .grant_catalog_plugin_access(
            AGENT,
            NAME,
            old.pin["manifest_sha256"].as_str().unwrap(),
            "first-review",
        )
        .unwrap();
    assert_eq!(
        store.catalog_plugin_access_state(AGENT, NAME).unwrap(),
        PluginAccessState::Granted
    );
    let update = dispatch(
        CHECK,
        &json!({"plan_id":"agent-plugins-check","review":"compact/v2","packages":[next.pin]}),
        &Folders(&[&next]),
        &store,
        &EmptyFleet,
    )
    .await;
    let root = fixtures().join("plugin-review-v3.1");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_PLUGIN_REVIEW_V3_1_REPLIES").as_deref() == Ok("1");
    for (name, reply) in [
        ("email-tools-first-install", check(&next).await),
        ("email-tools-update", update),
    ] {
        assert_eq!(reply["result"]["ok"], true, "{name}: {reply}");
        let actual = serde_json::to_vec(&reply).unwrap();
        let path = root.join(format!("{name}.json"));
        if regenerate {
            fs::create_dir_all(&root).unwrap();
            fs::write(path, actual).unwrap();
        } else {
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                fs::read_to_string(path).unwrap(),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn skills_only_review_keeps_the_v2_shape_and_bytes() {
    let folder = SignedFolder::plugin(
        "@cortexkit/plugin-skills-only",
        "1.0.0",
        "Skills",
        None,
        |_| {},
    );
    let actual = serde_json::to_string(&check(&folder).await).unwrap();
    assert_eq!(
        actual,
        include_str!("../../../tests/fixtures/plugin-review-v2/connectorless.json")
    );
}
