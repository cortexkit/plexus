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

fn access(store: &PlexusStore) -> ListAccess {
    store.list_access(OWNER, ID).unwrap()
}

/// The server's list arrives. Whether the store took it.
fn read(store: &PlexusStore, began_with: &ListAccess, sign_in: Option<&PersonSignIn>) -> bool {
    let read = ListRead {
        access: began_with,
        sign_in,
    };
    store
        .reconcile_server_tools(OWNER, ID, RESOURCE, Some(&read), &[], false)
        .is_ok()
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
    let unknown = access(&store);
    assert!(read(&store, &unknown, None));
    assert_eq!(list_read(RESOURCE), Some(false));
    assert!(read(&store, &unknown, Some(&sign_in(1))));
    assert_eq!(list_read(RESOURCE), Some(true));
    assert_eq!(list_read("https://mcp.example.test/other"), Some(false));
    assert_eq!(store.listed_plugins().unwrap()[0].known, Some(sign_in(1)));

    // The list for a newer sign-in failed. One that was still being read with
    // the older sign-in doesn't stand in for it.
    let earlier = access(&store);
    store.sign_in_without_list(ID, &sign_in(2)).unwrap();
    assert_eq!(list_read(RESOURCE), Some(false));
    assert!(!read(&store, &earlier, Some(&sign_in(1))));
    assert_eq!(list_read(RESOURCE), Some(false));
    let present = access(&store);
    assert!(read(&store, &present, Some(&sign_in(2))));
    assert_eq!(list_read(RESOURCE), Some(true));

    bind(&store, None);
    assert_eq!(list_read(RESOURCE), None);
    assert!(!read(&store, &present, Some(&sign_in(2))), "signed out");
}

/// A server that is slow to refuse can do so after the person signed out or in
/// again. That must not hide that the connection needs a sign-in now, or that
/// the new one works.
#[test]
fn a_failure_of_an_earlier_sign_in_changes_nothing() {
    let (_scratch, store) = store("lists-late-failure");
    bind(&store, Some("oauth:mcp:one"));
    store.sign_in_without_list(ID, &sign_in(1)).unwrap();
    let status = || store.connection(OWNER, ID).unwrap().unwrap().status;
    let fails = |began_with: &ListAccess, address: Option<&str>| {
        store
            .mark_tool_listing_failed(OWNER, ID, address, Some(began_with), &serde_json::json!({}))
            .unwrap()
    };
    let earlier = access(&store);
    store.sign_in_without_list(ID, &sign_in(2)).unwrap();
    for address in [Some(RESOURCE), None] {
        assert!(!fails(&earlier, address));
        assert_eq!(status(), "active");
    }

    let present = access(&store);
    bind(&store, None);
    for address in [Some(RESOURCE), None] {
        assert!(!fails(&present, address));
        assert_eq!(status(), "auth_required");
    }

    bind(&store, Some("oauth:mcp:one"));
    assert!(fails(&access(&store), Some(RESOURCE)));
    assert_eq!(status(), "degraded");
}

/// Lists are read again and again, so an unchanged one must not write.
#[test]
fn the_same_list_again_wakes_nobody() {
    let (_scratch, store) = store("lists-same");
    bind(&store, Some("oauth:mcp:one"));
    assert!(read(&store, &access(&store), Some(&sign_in(1))));
    let structure = || store.subscribe_connections_overview().borrow().structure;
    let before = structure();
    assert!(read(&store, &access(&store), Some(&sign_in(1))));
    assert_eq!(structure(), before);
}
