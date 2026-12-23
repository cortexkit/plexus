use super::*;
use crate::storage::catalog_plugins::{AddedMcpManifest, InstallPicks, McpAuth};
use crate::storage::plexus_store_descriptor;
use crate::test_scratch::{open_store, Scratch};

const ID: &str = "plugin-added__cloudflare";
const RESOURCE: &str = "https://mcp.example.test/mcp";

fn store(name: &str) -> (Scratch, PlexusStore) {
    let scratch = Scratch::database(name);
    let store = open_store(&plexus_store_descriptor(scratch.to_str().unwrap())).unwrap();
    store
        .add_mcp(
            AddedMcpManifest::new("Cloudflare", RESOURCE, McpAuth::Oauth).unwrap(),
            None,
            InstallPicks {
                review_id: "lists-test".into(),
                agent_ids: ["ada"].map(String::from).into(),
            },
            |_| Some("plugin:local.cloudflare/v1".into()),
        )
        .unwrap();
    (scratch, store)
}

fn bind(store: &PlexusStore, credential: Option<&str>) {
    let install = store.catalog_plugin_installs().unwrap().remove(0);
    store
        .set_catalog_plugin_credential(&install, credential)
        .unwrap();
}

fn sign_in(at: i64) -> PersonSignIn {
    PersonSignIn {
        credential_id: "oauth:mcp:one".into(),
        signed_in_at_ms: Some(at),
    }
}

fn read(store: &PlexusStore, at: i64, new: bool) {
    store
        .tool_list_read(ID, RESOURCE, &sign_in(at), new, &BTreeSet::new())
        .unwrap();
}

#[test]
fn only_a_list_read_with_the_present_sign_in_counts() {
    let (_scratch, store) = store("lists-present");
    let list_read = |address: &str| {
        let service = store.service_tools(ID, address).unwrap();
        service.map(|service| service.list_read)
    };
    assert_eq!(list_read(RESOURCE), None, "no sign-in yet");
    bind(&store, Some("oauth:mcp:one"));
    assert_eq!(list_read(RESOURCE), Some(false));
    let plugins = store.listed_plugins().unwrap();
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].address, RESOURCE);
    assert_eq!(plugins[0].known, None);
    // Nobody has said yet which sign-in this is.
    read(&store, 1, false);
    assert_eq!(list_read(RESOURCE), Some(false));
    read(&store, 1, true);
    assert_eq!(list_read(RESOURCE), Some(true));
    assert_eq!(list_read("https://mcp.example.test/other"), Some(false));
    assert_eq!(store.listed_plugins().unwrap()[0].known, Some(sign_in(1)));

    // The list for a newer sign-in failed. One that was still being read with
    // the older sign-in doesn't stand in for it.
    store.sign_in_without_list(ID, &sign_in(2)).unwrap();
    assert_eq!(list_read(RESOURCE), Some(false));
    read(&store, 1, false);
    assert_eq!(list_read(RESOURCE), Some(false));
    read(&store, 2, false);
    assert_eq!(list_read(RESOURCE), Some(true));

    bind(&store, None);
    assert_eq!(list_read(RESOURCE), None);
}

/// Every list is read once a minute, so an unchanged one must not write.
#[test]
fn the_same_list_again_wakes_nobody() {
    let (_scratch, store) = store("lists-same");
    bind(&store, Some("oauth:mcp:one"));
    read(&store, 1, true);
    let structure = || store.subscribe_connections_overview().borrow().structure;
    let before = structure();
    read(&store, 1, false);
    read(&store, 1, true);
    assert_eq!(structure(), before);
}
