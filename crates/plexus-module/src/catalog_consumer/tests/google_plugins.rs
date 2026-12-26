//! The shipped Google packages through the install check and activation: which
//! ones may answer Google's own approval question, what an update from the
//! published versions shows and does, and which tools ask first.

use super::{
    dispatch, picks, review_package,
    signed_folder::{Folders, SignedFolder},
    Refusal, CHECK,
};
use crate::catalog_consumer::activation::tests::apply_pins_for_test;
use plexus_core::{
    catalog::CatalogReconciler,
    jcs::sha256_hex,
    manifest::{AppManifest, ApprovalChallenge},
    mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport},
    storage::catalog_plugins::{
        AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth, PluginAccessState,
    },
    test_scratch::Scratch,
    PlexusStore, CATALOG_PRINCIPAL,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

const ADA: &str = "agent_0000000000000001";
const BO: &str = "agent_0000000000000002";
const GMAIL: &str = "https://gmailmcp.googleapis.com/mcp/v1";
const CALENDAR: &str = "https://calendarmcp.googleapis.com/mcp/v1";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn shipped(slug: &str) -> SignedFolder {
    SignedFolder::from_dir(&crate_dir().join("../../plugins").join(slug))
}

/// The package as published at 1.0.1, before it moved to `/mcp/v1`. The copy
/// leaves out the icon, which the check doesn't read.
fn published(slug: &str) -> SignedFolder {
    let folder = SignedFolder::from_dir(
        &crate_dir()
            .join("tests/fixtures/google-plugins-1.0.1")
            .join(slug),
    );
    assert_eq!(folder.pin["version"], "1.0.1");
    folder
}

async fn manifest(folder: &SignedFolder) -> AppManifest {
    let pin = serde_json::from_value(folder.pin.clone()).unwrap();
    review_package(&pin, &Folders(&[folder]), |_| Ok(false), None)
        .await
        .unwrap()
        .connector
        .unwrap()
        .manifest
        .manifest
}

#[tokio::test]
async fn only_the_listed_addresses_of_signed_plugins_may_answer_googles_question() {
    let answer = Some(ApprovalChallenge {
        property: "approval_choice".into(),
        allow_once: "ALLOW_ONCE".into(),
    });
    for (slug, url, expected) in [
        ("google-gmail", GMAIL, &answer),
        ("google-calendar", CALENDAR, &answer),
        // Google says its contacts server never asks.
        (
            "google-contacts",
            "https://people.googleapis.com/mcp/v1",
            &None,
        ),
        (
            "google-drive",
            "https://drivemcp.googleapis.com/mcp/v1self",
            &None,
        ),
    ] {
        let folder = shipped(slug);
        let manifest = manifest(&folder).await;
        assert_eq!(manifest.transport.url, url, "{slug}");
        assert!(manifest.transport.approval_challenge.is_none(), "{slug}");
        assert_eq!(&registered_challenge(folder).await, expected, "{slug}");
    }
    for url in [
        "https://gmailmcp.googleapis.com/mcp/v1self",
        "https://gmailmcp.googleapis.com/mcp/v1/",
        "https://gmailmcp.googleapis.com/mcp/v1?x=1",
        "https://gmailmcp.googleapis.com:443/mcp/v1",
        "https://GMAILMCP.googleapis.com/mcp/v1",
        "https://drivemcp.googleapis.com/mcp/v1",
        "https://gmailmcp.googleapis.com.example.test/mcp/v1",
    ] {
        let folder = SignedFolder::plugin(
            "@cortexkit/plugin-near-miss",
            "1.0.0",
            "Near miss",
            Some(SignedFolder::server(
                &json!(url),
                json!({"method":"oauth","oauth_profile":"google-workspace"}),
                json!({}),
            )),
            |_| {},
        );
        assert_eq!(registered_challenge(folder).await, None, "{url}");
    }
}

async fn registered_challenge(folder: SignedFolder) -> Option<ApprovalChallenge> {
    use plexus_core::storage::catalog_plugins::OWNER;
    let store = Arc::new(crate::test_support::open_memory_store(
        "catalog-approval-policy",
    ));
    apply_pins_for_test(&store, &Folders(&[&folder]), vec![folder.pin.clone()]).await;
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    let transport = Arc::new(McpRemoteTransport::default());
    CatalogReconciler::new(store, transport.clone(), Default::default())
        .register_connection_transport(OWNER, &install.connection_id, None)
        .unwrap();
    transport.approval_challenge_for_test(&install.connection_id)
}

#[test]
fn a_server_added_by_hand_never_answers_even_at_googles_address() {
    let store = Arc::new(crate::test_support::open_memory_store(
        "added-google-address",
    ));
    let transport = Arc::new(McpRemoteTransport::default());
    let reconciler = CatalogReconciler::new(store.clone(), transport.clone(), Default::default());
    for (name, url) in [("Mail", GMAIL), ("Dates", CALENDAR)] {
        let added = store
            .add_mcp(
                AddedMcpManifest::new(name, url, McpAuth::Oauth).unwrap(),
                None,
                InstallPicks {
                    review_id: "added-test".into(),
                    agent_ids: [ADA.into()].into(),
                },
                |package| cortexkit_role_tool_provider::plugin_capability_tag(package, 1),
            )
            .unwrap();
        assert!(matches!(added, AddMcpOutcome::Added(_)));
    }
    let installs = store.catalog_plugin_installs().unwrap();
    assert_eq!(installs.len(), 2);
    for install in installs {
        reconciler
            .register_connection_transport(
                plexus_core::storage::catalog_plugins::OWNER,
                &install.connection_id,
                None,
            )
            .unwrap();
        assert_eq!(
            transport.approval_challenge_for_test(&install.connection_id),
            None
        );
        let manifest = store.cached_manifest(&install.key).unwrap();
        assert!([GMAIL, CALENDAR].contains(&manifest.transport.url.as_str()));
        assert_eq!(manifest.transport.approval_challenge, None);
        let stored = store
            .manifest_json(CATALOG_PRINCIPAL, &install.key)
            .unwrap()
            .unwrap();
        assert!(stored["transport"].get("approval_challenge").is_none());
    }
}

/// Digests of the stored manifest text, recorded before Service Connections
/// knew any approval question. A changed byte would count as a changed server
/// and end the Fonsos' access at the next update.
#[tokio::test]
async fn stored_manifests_on_the_first_address_keep_their_bytes() {
    let expected = BTreeMap::from([
        (
            "google-calendar",
            "41e38669696e24c373ce05ad4dc2e5bb53cee85fa00b59822e73aaea2c452443",
        ),
        (
            "google-chat",
            "7aba665d14dd3c6424cb7117d7ec5650b4ed3fcf06bd8e7e90ee1b5773079fa9",
        ),
        (
            "google-docs",
            "b6b67dd72999c1e054d1e315d8d2f0142fa036f0ecaa6fe395173680eb6dfe30",
        ),
        (
            "google-drive",
            "a3b37ac7ac2f3c8a36d41f75ba22bd1ca8e12d518ad7f4bbf7a8ee70b1cb6c44",
        ),
        (
            "google-gmail",
            "844864d5829412b4dc7e6d8288160144da28316c7c4600d7a233c284c93732d4",
        ),
        (
            "google-sheets",
            "4278b83fdf5f5001be4d60b6712a3936a9eeeda789d1b3a91135494475026dcb",
        ),
        (
            "google-slides",
            "8e15cad4f5aeaf59f5c0c3e7b4862e2c2e07dffb39eda83b80250884deb9a5ce",
        ),
        (
            "google-tasks",
            "30d97abf1b3ff4a07ae7fef43fb88ef5693c2865797b777cb7dd1ca6770b3c03",
        ),
    ]);
    let mut actual = BTreeMap::new();
    for slug in expected.keys().copied() {
        let folder = match slug {
            "google-gmail" | "google-calendar" => published(slug),
            _ => shipped(slug),
        };
        let scratch = Scratch::database("google-stored-manifest");
        let store = plexus_core::test_scratch::open_store(
            &plexus_core::storage::plexus_store_descriptor(scratch.to_str().unwrap()),
        )
        .unwrap();
        apply_pins_for_test(&store, &Folders(&[&folder]), vec![folder.pin.clone()]).await;
        let text: String = rusqlite::Connection::open(scratch.path())
            .unwrap()
            .query_row(
                "SELECT manifest_json FROM app_manifests WHERE key=?1",
                [store.catalog_plugin_installs().unwrap().pop().unwrap().key],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            text.contains("googleapis.com/mcp/v1self\""),
            "{slug}: {text}"
        );
        actual.insert(slug, sha256_hex(text.as_bytes()));
    }
    let actual: BTreeMap<_, _> = actual.iter().map(|(k, v)| (*k, v.as_str())).collect();
    assert_eq!(actual, expected);
}

struct TwoFonsos;

impl picks::Fleet for TwoFonsos {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[
            {"agentId":ADA,"displayName":"Ada"},
            {"agentId":BO,"displayName":"Bo"},
        ]}))
    }
}

/// Install the published version with access for Ada, check the update as
/// Agents and Projects does, then apply it with no Fonso picked.
async fn update_from_published(slug: &str) -> Value {
    let store = crate::test_support::open_memory_store("google-update");
    let (old, next) = (published(slug), shipped(slug));
    let package = old.pin["name"].as_str().unwrap();
    apply_pins_for_test(&store, &Folders(&[&old]), vec![old.pin.clone()]).await;
    store
        .grant_catalog_plugin_access(
            ADA,
            package,
            old.pin["manifest_sha256"].as_str().unwrap(),
            "first-review",
        )
        .unwrap();
    let access = |agent| store.catalog_plugin_access_state(agent, package).unwrap();
    assert_eq!(access(ADA), PluginAccessState::Granted);
    let mut pin = next.pin.clone();
    pin["replaces"] = old.pin.clone();
    let reply = dispatch(
        CHECK,
        &json!({"plan_id":"google-update","review":"compact/v2","packages":[pin],
            "accepts":["picks.preselected"]}),
        &Folders(&[&next, &old]),
        &store,
        &TwoFonsos,
    )
    .await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    assert_eq!(
        access(ADA),
        PluginAccessState::Granted,
        "a check changes nothing"
    );

    apply_pins_for_test(&store, &Folders(&[&next]), vec![next.pin.clone()]).await;
    assert_eq!(access(ADA), PluginAccessState::None);
    assert_eq!(access(BO), PluginAccessState::None);
    reply["result"].clone()
}

/// Access ends with the update, and the update's own card asks again which
/// Fonsos may use the plugin, starting from the ones that had access.
fn assert_asks_who_may_use_it(result: &Value, title: &str) {
    let section = &result["card_picks"]["sections"][0];
    assert_eq!(
        section["label"],
        format!(
            "Which Fonsos may use {title} after this update? Access ends for anyone not picked."
        )
    );
    assert_eq!(section["preselected"], json!([ADA]));
    assert_eq!(section["options"].as_array().unwrap().len(), 2);
    // Only an update that needs nothing new from the person says `asks: false`.
    assert!(result["facts"][0].get("asks").is_none());
}

#[tokio::test]
async fn gmail_update_from_the_published_version_names_every_change_and_ends_access() {
    let result = update_from_published("google-gmail").await;
    assert_asks_who_may_use_it(&result, "Gmail");
    let held = |title: &str| json!({"risk":"write","ask_first":true,"targets":[],"unavailable":true,"title":title});
    assert_eq!(
        result["facts"][0]["update"],
        json!({"from_version":"1.0.1","keeps_access":false,"rows":[
            {"change":"changed","label":"url","before":format!("{GMAIL}self"),"after":GMAIL},
            {"change":"added","label":"forward","after":held("Forward email")},
            {"change":"added","label":"reply","after":held("Reply")},
            {"change":"added","label":"send_message","after":{
                "risk":"write","ask_first":true,"targets":[],"email_send":true,
                "limited_inputs":true,"title":"Send email"}},
        ]})
    );
}

#[tokio::test]
async fn calendar_update_from_the_published_version_names_every_change_and_ends_access() {
    let result = update_from_published("google-calendar").await;
    assert_asks_who_may_use_it(&result, "Google Calendar");
    assert_eq!(
        result["facts"][0]["update"],
        json!({"from_version":"1.0.1","keeps_access":false,"rows":[
            {"change":"changed","label":"url","before":format!("{CALENDAR}self"),"after":CALENDAR},
            {"change":"added","label":"delete_event","after":{
                "risk":"write","ask_first":true,"targets":[],"title":"Delete calendar event"}},
        ]})
    );
}

/// Tool name to (label, asks first), after discovering the tools Google's
/// reference lists for the package's address.
async fn discovered(
    folder: &SignedFolder,
    tools_file: &str,
    self_mode: bool,
) -> BTreeMap<String, (String, bool)> {
    let listed: Value = serde_json::from_slice(
        &std::fs::read(
            crate_dir()
                .join("tests/fixtures/google-mcp-tools-v1")
                .join(tools_file),
        )
        .unwrap(),
    )
    .unwrap();
    let tools: Vec<_> = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tool| !self_mode || tool["self_mode"] == true)
        .map(|tool| DiscoveredAction {
            name: tool["name"].as_str().unwrap().into(),
            title: None,
            description: None,
            input_schema: tool["inputSchema"].clone(),
            annotations: tool["annotations"].as_object().cloned(),
            output_schema: None,
        })
        .collect();
    let store: Arc<PlexusStore> = Arc::new(crate::test_support::open_memory_store("google-tools"));
    apply_pins_for_test(&store, &Folders(&[folder]), vec![folder.pin.clone()]).await;
    let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
    let manifest = store.cached_manifest(&install.key).unwrap();
    CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    )
    .reconcile(
        plexus_core::storage::catalog_plugins::OWNER,
        &McpConnection::from_manifest(&install.connection_id, &manifest),
        &manifest,
        &tools,
    )
    .unwrap();
    tools
        .iter()
        .map(|tool| {
            let action = store
                .catalog_action(
                    plexus_core::storage::catalog_plugins::OWNER,
                    &install.connection_id,
                    &tool.name,
                )
                .unwrap()
                .unwrap_or_else(|| panic!("{} was not listed", tool.name));
            (
                tool.name.clone(),
                (action.tool_label.unwrap(), action.ask_first),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_second_address_adds_only_its_own_tools_and_changes_no_other() {
    for (slug, tools_file, added) in [
        (
            "google-gmail",
            "gmail.json",
            vec![
                ("apply_sensitive_message_label", "destructive"),
                ("apply_sensitive_thread_label", "destructive"),
                ("forward", "write"),
                ("reply", "write"),
                ("send_message", "write"),
            ],
        ),
        (
            "google-calendar",
            "calendar.json",
            vec![("delete_event", "destructive")],
        ),
    ] {
        let before = discovered(&published(slug), tools_file, true).await;
        let mut after = discovered(&shipped(slug), tools_file, false).await;
        for (name, label) in added {
            assert_eq!(after.remove(name), Some((label.into(), true)), "{name}");
        }
        assert_eq!(after, before, "{slug}");
        let unasked: BTreeSet<_> = after
            .iter()
            .filter(|(_, (label, asks))| label != "read" && !asks)
            .map(|(name, _)| name.as_str())
            .collect();
        let expected: &[&str] = match slug {
            "google-gmail" => &["create_draft", "update_draft"],
            _ => &[],
        };
        assert_eq!(unasked, expected.iter().copied().collect(), "{slug}");
    }
}

#[tokio::test]
async fn contacts_offers_only_reads_and_none_of_them_asks() {
    let tools = discovered(&shipped("google-contacts"), "contacts.json", false).await;
    let read = || ("read".to_owned(), false);
    assert_eq!(
        tools,
        BTreeMap::from([
            ("get_user_profile".to_owned(), read()),
            ("search_contacts".to_owned(), read()),
            ("search_directory_people".to_owned(), read()),
        ])
    );
}
