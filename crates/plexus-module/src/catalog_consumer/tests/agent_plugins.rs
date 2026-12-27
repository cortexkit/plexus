use super::{
    at_recorded_version, check_without_fleet, review_json,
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
const REPUBLISHED_SERVERS: [(&str, &str, &str); 2] = [
    ("linear", "Linear", "mcp.linear.app"),
    ("notion", "Notion", "mcp.notion.com"),
];

fn pre_agent_plugin(slug: &str) -> SignedFolder {
    // The original package members are from commit 04573168, before the format changed.
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{slug}-pre-agent-plugins"));
    let prior = SignedFolder::from_dir(&path);
    assert_eq!(prior.pin["version"], "1.0.0");
    prior
}

fn install_pre_agent_plugin(store: &PlexusStore, prior: &SignedFolder) {
    let ck: Value = serde_json::from_slice(&prior.members["ck.json"]).unwrap();
    let package = ck["name"].as_str().unwrap();
    let body = &ck["body"];
    let member =
        |path: &Value| std::str::from_utf8(&prior.members[path.as_str().unwrap()]).unwrap();
    let connector = member(&body["connector"]["manifest"]);
    let capability = &body["capability"];
    // Old-form activation stored the parsed connector and the capability guide,
    // not the package manifest that referenced those files.
    let manifest = crate::catalog_loader::parse_catalog_manifest(connector).unwrap();
    store
        .apply_catalog_plugins_with_access(
            "old",
            &[ReviewedPlugin {
                package: package.into(),
                version: prior.pin["version"].as_str().unwrap().into(),
                manifest_sha256: prior.pin["manifest_sha256"].as_str().unwrap().into(),
                archive_sha256: prior.pin["archive_sha256"].as_str().unwrap().into(),
                key_provider: None,
                scopes: BTreeSet::new(),
                manifest,
            }],
            &BTreeSet::new(),
            &BTreeMap::from([(
                package.into(),
                PluginPackageAccess {
                    capability: PluginCapability {
                        tag: capability["tag"].as_str().unwrap().into(),
                        title: capability["title"].as_str().unwrap().into(),
                        summary: capability["summary"].as_str().unwrap().into(),
                        guide: member(&capability["guide"]).into(),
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
}

#[tokio::test]
async fn installed_old_form_present_pin_never_reads_catalog_files() {
    let store = crate::test_support::open_memory_store("present-old-linear");
    let prior = pre_agent_plugin("linear");
    install_pre_agent_plugin(&store, &prior);
    let mut pin = prior.pin;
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
async fn unmarked_exact_installed_old_form_pin_passes_a_generation_check() {
    // Entorhinal checks every package of a new install generation as a plain entry.
    // On 18 Dec an unchanged old-form Linear refused every install on a computer.
    let store = crate::test_support::open_memory_store("plain-old-linear");
    let prior = pre_agent_plugin("linear");
    install_pre_agent_plugin(&store, &prior);
    for review in [None, Some("compact/v2")] {
        let mut params = json!({"plan_id":"generation","packages":[prior.pin.clone()]});
        if let Some(review) = review {
            params["review"] = json!(review);
        }
        let reply = dispatch(CHECK, &params, &Folders(&[&prior]), &store, &EmptyFleet).await;
        assert_eq!(reply["result"]["ok"], true, "{review:?}: {reply}");
        // Entorhinal refuses an `ok` check without a card line for a plain entry.
        let card = reply["result"]["card_section"].as_str().unwrap_or_default();
        assert!(
            card.ends_with(": already installed, unchanged.") && card.len() > 30,
            "{review:?}: {reply}"
        );
    }
    // Without the install record the same old-form package is still refused.
    let fresh = crate::test_support::open_memory_store("plain-old-linear-fresh");
    let params = json!({"plan_id":"fresh","packages":[prior.pin.clone()]});
    let reply = dispatch(CHECK, &params, &Folders(&[&prior]), &fresh, &EmptyFleet).await;
    super::assert_check_refusal(&reply, "manifest_invalid", "body.connector");
}

fn republished_plugin(slug: &str) -> SignedFolder {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins")
        .join(slug);
    let next = SignedFolder::from_dir(&path);
    let portable: Value = serde_json::from_slice(&next.members["plugin.json"]).unwrap();
    assert_eq!(portable["version"], next.pin["version"]);
    next
}

fn republish_params(next: &SignedFolder) -> Value {
    json!({"plan_id":"republish","review":"compact/v2","packages":[next.pin]})
}

fn expected_republish_review(slug: &str, title: &str, host: &str, version: &str) -> Value {
    let url = format!("https://{host}/mcp");
    let need = json!({"provider":"mcp","resource":url});
    json!({"result": {
        "ok": true,
        "card_section": format!("{title}\nConnects to {host}\nYou sign in on the service's own page\n\
            Its tools are listed after you connect. Each one asks you first, unless the service says that it only reads."),
        "needs": [need],
        "facts": [{
            "package": format!("@cortexkit/plugin-{slug}"),
            "version": version,
            "connector": {"name":title,"url":url,"tools":"from_server"},
            "needs": [need],
            "update": null,
            "warnings": [],
            "choices": [],
        }],
    }})
}

#[tokio::test]
async fn format_only_update_preserves_reviewed_authority_and_fonso_access() {
    for (slug, title, host) in REPUBLISHED_SERVERS {
        let store = crate::test_support::open_memory_store("format-update");
        let prior = pre_agent_plugin(slug);
        install_pre_agent_plugin(&store, &prior);
        let package = prior.pin["name"].as_str().unwrap();
        assert_eq!(
            store.catalog_plugin_access_state(AGENT, package).unwrap(),
            PluginAccessState::Granted
        );
        let next = republished_plugin(slug);
        let version = next.pin["version"].as_str().unwrap();
        // The peer serves only the new package. Trying to read either old digest fails the test.
        let peer = |method: &'static str, params: Value| next.read(method, &params);
        let mut params = republish_params(&next);
        let mut expected = expected_republish_review(slug, title, host, version);
        let fact = &mut expected["result"]["facts"][0];
        fact["asks"] = json!(false);
        fact["update"] = json!({"from_version":"1.0.0","keeps_access":true,"rows":[]});
        for replaces in [None, Some(&prior.pin)] {
            if let Some(replaces) = replaces {
                params["packages"][0]["replaces"] = replaces.clone();
            }
            let reply = dispatch(CHECK, &params, &peer, &store, &EmptyFleet).await;
            assert_eq!(reply, expected, "{slug}; replaces={replaces:?}");
        }
        apply_pins_for_test(&store, &peer, vec![next.pin.clone()]).await;
        assert_eq!(
            store.catalog_plugin_access_state(AGENT, package).unwrap(),
            PluginAccessState::Granted
        );
        let installed = store.catalog_plugin_installs().unwrap().pop().unwrap();
        assert_eq!(installed.connection_id, format!("plugin-cortexkit__{slug}"));
        assert_eq!(
            installed.capability_guide.as_deref().unwrap().as_bytes(),
            next.members[&format!("skills/{slug}-guide/SKILL.md")]
        );
    }
}

#[tokio::test]
async fn republish_without_install_refuses_the_old_form_replaces_pin() {
    for (slug, _, _) in REPUBLISHED_SERVERS {
        let prior = pre_agent_plugin(slug);
        let next = republished_plugin(slug);
        let peer = Folders(&[&next, &prior]);
        let mut params = republish_params(&next);
        params["packages"][0]["replaces"] = prior.pin.clone();
        let reply = check_without_fleet(CHECK, &params, &peer).await;
        assert_eq!(
            reply,
            json!({"result":{"ok":false,"refusals":[{
                "package": prior.pin["name"],
                "reason":"replaced_package_unavailable: could not review the replaced package (manifest_invalid: body.connector: unknown field)",
            }]}})
        );
    }
}

#[tokio::test]
async fn republish_without_install_or_replaces_passes_fresh_check() {
    for (slug, title, host) in REPUBLISHED_SERVERS {
        let next = republished_plugin(slug);
        let version = next.pin["version"].as_str().unwrap();
        let reply = check_without_fleet(CHECK, &republish_params(&next), &Folders(&[&next])).await;
        assert_eq!(reply, expected_republish_review(slug, title, host, version));
    }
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
async fn cloudflare_reviewed_reads_override_server_labels() {
    use plexus_core::{
        catalog::CatalogReconciler,
        mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport},
    };
    use std::sync::Arc;

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/cloudflare");
    let folder = SignedFolder::from_dir(&path);
    let portable: Value = serde_json::from_slice(&folder.members["plugin.json"]).unwrap();
    assert_eq!(portable["version"], folder.pin["version"]);
    let pin = serde_json::from_value(folder.pin.clone()).unwrap();
    let reviewed = review_package(&pin, &Folders(&[&folder]), |_| Ok(false), None)
        .await
        .unwrap()
        .connector
        .unwrap();
    let manifest = &reviewed.manifest.manifest;
    let store = Arc::new(crate::test_support::open_memory_store(
        "cloudflare-reviewed-reads",
    ));
    store.upsert_manifest("system", &reviewed.manifest).unwrap();
    store
        .insert_connection(
            "direct",
            "cloudflare",
            &manifest.key,
            "active",
            &json!({"required": [], "write_enabling": []}),
        )
        .unwrap();
    let reconciler = CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    );
    let tools: Vec<_> = ["docs", "search", "execute"]
        .into_iter()
        .map(|name| DiscoveredAction {
            name: name.into(),
            title: None,
            description: None,
            input_schema: json!({}),
            annotations: Some(
                json!({"readOnlyHint": false, "destructiveHint": false})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            output_schema: None,
        })
        .collect();
    reconciler
        .reconcile(
            "direct",
            &McpConnection::new("cloudflare", "https://mcp.cloudflare.com/mcp"),
            manifest,
            &tools,
        )
        .unwrap();
    for (name, risk, ask_first) in [
        ("docs", "read", false),
        ("search", "read", false),
        ("execute", "write", true),
    ] {
        let action = store
            .catalog_action("direct", "cloudflare", name)
            .unwrap()
            .unwrap();
        assert_eq!(action.risk, risk, "{name}");
        assert_eq!(action.ask_first, ask_first, "{name}");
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
        .connector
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
        let offers = store.catalog_plugin_pick_offers(digest).unwrap();
        let packages: Vec<_> = offers[0].sections[0].packages.keys().collect();
        assert_eq!(packages, [&package.pin["name"]]);
        assert!(digests.insert(digest.to_owned()));
    }
}

/// "Update all" checks several plugins at once. Each gets its own fact, and
/// nobody is asked which Fonsos may use them: one list can't belong to two
/// plugins.
#[tokio::test]
async fn several_updates_in_one_check_get_a_fact_each_and_ask_only_about_ended_access() {
    struct OneFleet;
    impl super::picks::Fleet for OneFleet {
        async fn identity(&self) -> Result<Value, Refusal> {
            Ok(json!({"agents":[{"agentId":AGENT,"displayName":"Ada"}]}))
        }
    }
    let plugin = |slug: &str, version: &str, host: &str| {
        SignedFolder::plugin(
            &format!("@cortexkit/plugin-{slug}"),
            version,
            slug,
            Some(SignedFolder::server(
                &json!(format!("https://{host}/mcp")),
                json!({"method":"oauth","oauth_profile":"mcp"}),
                json!({}),
            )),
            |_| {},
        )
    };
    let store = crate::test_support::open_memory_store("several-updates");
    let old = [
        plugin("alpha", "1.0.0", "alpha.example"),
        plugin("beta", "1.0.0", "beta.example"),
    ];
    let same_server = plugin("beta", "1.0.1", "beta.example");
    let new_server = plugin("beta", "1.0.1", "other.example");
    let alpha = plugin("alpha", "1.0.1", "alpha.example");
    apply_pins_for_test(
        &store,
        &Folders(&[&old[0], &old[1]]),
        old.iter().map(|folder| folder.pin.clone()).collect(),
    )
    .await;
    for (beta, keeps_access) in [(&same_server, true), (&new_server, false)] {
        let mut pins = [alpha.pin.clone(), beta.pin.clone()];
        for (pin, old) in pins.iter_mut().zip(&old) {
            pin["replaces"] = old.pin.clone();
        }
        let peer = Folders(&[&alpha, beta, &old[0], &old[1]]);
        let params = json!({"plan_id":"update-all","review":"compact/v2","packages":pins});
        let reply = dispatch(CHECK, &params, &peer, &store, &OneFleet).await;
        let result = &reply["result"];
        assert_eq!(result["ok"], true, "{reply}");
        let facts: Vec<_> = result["facts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|fact| (fact["package"].as_str(), &fact["update"]["keeps_access"]))
            .collect();
        assert_eq!(
            facts,
            [
                (alpha.pin["name"].as_str(), &json!(true)),
                (beta.pin["name"].as_str(), &json!(keeps_access)),
            ]
        );
        let asked: Vec<_> = result["card_picks"]["sections"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|section| section["label"].as_str().unwrap())
            .collect();
        // Nobody would keep the second plugin if the card didn't ask.
        let ended =
            "Which Fonsos may use beta after this update? Access ends for anyone not picked.";
        let expected: &[&str] = if keeps_access { &[] } else { &[ended] };
        assert_eq!(asked, expected, "{reply}");

        // Alone, an update that keeps access offers the list too.
        let alone = json!({"plan_id":"alone","review":"compact/v2","packages":[pins[1]]});
        let reply = dispatch(CHECK, &alone, &peer, &store, &OneFleet).await;
        assert!(
            reply["result"]["card_picks"]["sections"].is_array(),
            "{reply}"
        );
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
        .connector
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
    let gmail = fixtures().join("google-plugins-1.0.1/google-gmail");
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
        let actual = review_json(match name {
            "gmail" => at_recorded_version(reply),
            _ => reply,
        });
        let path = root.join(format!("{name}.json"));
        if regenerate {
            fs::create_dir_all(&root).unwrap();
            fs::write(path, actual).unwrap();
        } else {
            assert_eq!(actual, fs::read_to_string(path).unwrap(), "{name}");
        }
    }
}

#[tokio::test]
async fn email_tools_first_install_matches_the_frozen_reply() {
    let next = SignedFolder::from_dir(&vectors().join("valid-email-tools"));
    let reply = check(&next).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    assert_eq!(
        review_json(reply),
        include_str!("../../../tests/fixtures/plugin-review-v3.1/email-tools-first-install.json")
    );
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
    let actual = review_json(check(&folder).await);
    assert_eq!(
        actual,
        include_str!("../../../tests/fixtures/plugin-review-v2/connectorless.json")
    );
}

fn notes_from(scope: &str, version: &str, auth: Value, tools: Value) -> SignedFolder {
    SignedFolder::plugin(
        &format!("@{scope}/plugin-notes"),
        version,
        "Notes",
        Some(SignedFolder::server(
            &json!("https://notes.example.test/mcp"),
            auth,
            tools,
        )),
        |_| {},
    )
}

/// The package names the provider and the address, so a stored key or sign-in
/// would be sent to whoever published it.
#[tokio::test]
async fn only_cortexkits_plugins_can_ask_for_a_stored_key_or_a_named_sign_in() {
    let key = json!({"method":"api_key","key_provider":"github","header":"X-Key","prefix":""});
    let named = json!({"method":"oauth","oauth_profile":"google-workspace"});
    let general = json!({"method":"oauth","oauth_profile":"mcp"});
    for auth in [&key, &named] {
        let folder = notes_from("stranger", "1.0.0", auth.clone(), json!({}));
        assert_eq!(
            check(&folder).await,
            json!({"result":{"ok":false,"refusals":[{
                "package":"@stranger/plugin-notes",
                "reason":"plugin_sign_in_publisher: For now, only plugins from CortexKit can use this kind of sign-in.",
            }]}})
        );
    }
    for (scope, auth) in [
        ("stranger", &json!({"method":"none"})),
        ("stranger", &general),
        ("cortexkit", &key),
        ("cortexkit", &named),
    ] {
        let reply = check(&notes_from(scope, "1.0.0", auth.clone(), json!({}))).await;
        assert_eq!(reply["result"]["ok"], true, "{scope} {auth}: {reply}");
    }
}

/// Agents and Projects checks every package of a new install set. One that was
/// installed before the rule must not stop all the others.
#[tokio::test]
async fn an_installed_plugin_with_a_refused_sign_in_stops_only_its_own_update() {
    let key = json!({"method":"api_key","key_provider":"github","header":"X-Key","prefix":""});
    let old = notes_from("stranger", "1.0.0", key.clone(), json!({}));
    let new = notes_from("cortexkit", "1.0.0", json!({"method":"none"}), json!({}));
    let store = crate::test_support::open_memory_store("stranger-installed-before");
    apply_pins_for_test(&store, &Folders(&[&old]), vec![old.pin.clone()]).await;
    let check = async |pins: [&SignedFolder; 2]| {
        let params = json!({"plan_id":"set","packages":[pins[0].pin, pins[1].pin]});
        dispatch(CHECK, &params, &Folders(&pins), &store, &EmptyFleet).await
    };
    let reply = check([&old, &new]).await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let card = reply["result"]["card_section"].as_str().unwrap();
    assert!(
        card.starts_with("Notes: already installed, unchanged."),
        "{card}"
    );

    let update = notes_from("stranger", "1.0.1", key, json!({}));
    let reply = check([&update, &new]).await;
    super::assert_check_refusal(&reply, "plugin_sign_in_publisher", "For now, only plugins");
}

/// What the package says about its tools has no effect here, so the page must
/// not warn that they run without asking.
#[tokio::test]
async fn the_page_warns_about_unasked_tools_only_where_they_exist() {
    let tools = json!({
        "read_note":{"risk":"read"},
        "change_note":{"risk":"write","ask_first":false},
    });
    for (scope, warnings) in [("stranger", 0), ("cortexkit", 2)] {
        let folder = notes_from(scope, "1.0.0", json!({"method":"none"}), tools.clone());
        let reply = check(&folder).await;
        let fact = &reply["result"]["facts"][0];
        assert_eq!(
            fact["warnings"].as_array().unwrap().len(),
            warnings,
            "{reply}"
        );
        let card = reply["result"]["card_section"].as_str().unwrap();
        assert_eq!(
            card.ends_with("Each one asks you first, unless the service says that it only reads."),
            warnings == 0,
            "{card}"
        );
    }
}
