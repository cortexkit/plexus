//! A local server's record: the digest the person reviewed when adding it,
//! grants that need a readable record, and the checks that keep any other
//! connection from loading as `mcp_stdio`.

use super::*;
use crate::catalog::{CatalogError, CatalogReconciler, LocalMcpTransport};
use crate::credentials::StubCredentialSource;
use crate::mcp_remote::McpRemoteTransport;
use crate::mcp_route::{
    McpManagementReply, McpRouteError, McpRouteFrame, McpRoutePeer, McpRouteServedFrom,
    McpRouteTransport,
};
use crate::test_scratch::Scratch;
use serde_json::Value;
use std::sync::{Arc, Mutex};

const SERVER: &str = "acme-files";
const PACKAGE: &str = "@local/plugin-acme-files";
const ID: &str = "plugin-added__acme_files";

fn adapter_entry(args: &[&str]) -> Value {
    json!({"command":"npx","args":args,"env":{"MODE":{"value":"fixture-plain"}}})
}

fn digest(entry: &Value) -> String {
    crate::jcs::sha256_hex(&crate::jcs::canonicalize(entry).unwrap())
}

fn entry(adapter: &Value) -> LocalServerEntry {
    LocalServerEntry {
        server: SERVER.into(),
        command: "npx".into(),
        args: adapter["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap().to_owned())
            .collect(),
        server_digest: digest(adapter),
    }
}

fn open(label: &str) -> (Scratch, Arc<PlexusStore>) {
    let scratch = Scratch::database(label);
    let store =
        crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
            .unwrap();
    (scratch, Arc::new(store))
}

fn tag(package: &str) -> Option<String> {
    Some(format!(
        "plugin:local.{}/v1",
        package.strip_prefix("@local/plugin-")?.replace('-', "_")
    ))
}

fn add_local(store: &PlexusStore, entry: &LocalServerEntry, reviewed: &str) -> AddLocalMcpOutcome {
    store
        .add_local_mcp(
            AddedLocalMcpManifest::new("Files", SERVER).unwrap(),
            entry,
            reviewed,
            InstallPicks {
                review_id: "local-test-review".into(),
                agent_ids: Default::default(),
            },
            tag,
        )
        .unwrap()
}

#[test]
fn adding_refuses_an_entry_that_is_not_the_reviewed_one() {
    let (_scratch, store) = open("local-add-changed");
    let read = entry(&adapter_entry(&["--changed"]));
    let reviewed = digest(&adapter_entry(&[]));
    assert!(matches!(
        add_local(&store, &read, &reviewed),
        AddLocalMcpOutcome::ServerChanged
    ));
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    let read = entry(&adapter_entry(&[]));
    assert!(matches!(
        add_local(&store, &read, &reviewed),
        AddLocalMcpOutcome::Added(_)
    ));
    let LocalServer::Record(record) = store.local_server(OWNER, ID).unwrap() else {
        panic!("local record");
    };
    assert!(record.reviewed());
    assert_eq!(record.reviewed_digest, reviewed);
    // The person's own server has no entry in the Catalog, so no logo either.
    assert_eq!(store.catalog_package_of(ID), None);
}

#[test]
fn a_local_grant_needs_a_readable_record_and_the_seen_digest() {
    let (_scratch, store) = open("local-grant-record");
    let read = entry(&adapter_entry(&[]));
    add_local(&store, &read, &read.server_digest);
    let sha = store
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package == PACKAGE)
        .unwrap()
        .manifest_sha256;
    for seen in [None, Some("0".repeat(64))] {
        assert_eq!(
            store
                .grant_catalog_plugin_access_at("ada", PACKAGE, &sha, seen.as_deref(), "r")
                .unwrap(),
            PluginGrantOutcome::ServerChanged,
            "{seen:?}"
        );
    }
    for forged in ["not json", "{}", r#"{"server":"acme-files"}"#] {
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE connections SET transport_config=?1 WHERE connection_id=?2",
                (forged, ID),
            )
        });
        assert_eq!(
            store.local_server(OWNER, ID).unwrap(),
            LocalServer::Unreadable,
            "{forged}"
        );
        assert_eq!(
            store
                .grant_catalog_plugin_access_at(
                    "ada",
                    PACKAGE,
                    &sha,
                    Some(&read.server_digest),
                    "r"
                )
                .unwrap(),
            PluginGrantOutcome::ServerChanged,
            "{forged}"
        );
    }
}

/// A stand-in adapter whose entry the test sets; it lists one tool.
#[derive(Default)]
struct Adapter {
    entry: Mutex<Option<Value>>,
}

impl McpRoutePeer for Adapter {
    fn call(&self, _request: Value) -> Result<McpRouteFrame, McpRouteError> {
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Live,
            observed_at_ms: 1,
            spawn_elapsed_ms: None,
            payload: json!({"tools":[
                {"name":"read_note","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}
            ]}),
        })
    }

    fn management(&self, request: Value) -> Result<McpManagementReply, McpRouteError> {
        let entry = self
            .entry
            .lock()
            .unwrap()
            .clone()
            .ok_or(McpRouteError::NotSent)?;
        Ok(McpManagementReply::Response(json!({
            "server": request["server"], "entry": entry, "server_digest": digest(&entry)
        })))
    }
}

fn with_adapter(
    store: &Arc<PlexusStore>,
    adapter: &Arc<Adapter>,
) -> (CatalogReconciler, Arc<LocalMcpTransport>) {
    let route: Arc<LocalMcpTransport> = Arc::new(McpRouteTransport::new(
        Arc::clone(adapter) as Arc<dyn McpRoutePeer>
    ));
    let reconciler = CatalogReconciler::new(
        Arc::clone(store),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    )
    .with_route_transport(Arc::clone(&route));
    (reconciler, route)
}

fn tool_status(store: &PlexusStore) -> String {
    store
        .catalog_action(OWNER, ID, "read_note")
        .unwrap()
        .unwrap()
        .status
}

#[test]
fn boot_registers_a_local_server_only_after_its_entry_is_read() {
    let (_scratch, store) = open("local-boot-register");
    let first = adapter_entry(&[]);
    add_local(&store, &entry(&first), &digest(&first));
    let adapter = Arc::new(Adapter::default());
    *adapter.entry.lock().unwrap() = Some(first.clone());
    let (reconciler, _) = with_adapter(&store, &adapter);
    reconciler
        .health_probe_connection(OWNER, ID, &StubCredentialSource::default())
        .unwrap();
    assert_eq!(tool_status(&store), "active");

    // The entry matches: registered.
    let (boot, route) = with_adapter(&store, &adapter);
    assert_eq!(boot.register_transports(OWNER), 1);
    assert!(route.has_connection(ID));

    // The adapter cannot be reached: not registered, so calls fail closed.
    *adapter.entry.lock().unwrap() = None;
    let (boot, route) = with_adapter(&store, &adapter);
    assert_eq!(boot.register_transports(OWNER), 0);
    assert!(!route.has_connection(ID));
    assert_eq!(
        store.connection(OWNER, ID).unwrap().unwrap().status,
        "degraded"
    );

    // The entry changed while Plexus was down: registered with every tool held.
    *adapter.entry.lock().unwrap() = Some(adapter_entry(&["--changed"]));
    let (boot, route) = with_adapter(&store, &adapter);
    assert_eq!(boot.register_transports(OWNER), 1);
    assert!(route.has_connection(ID));
    assert_eq!(tool_status(&store), "quarantined");
}

/// A catalog plugin's connection given a forged `mcp_stdio` manifest and a
/// forged transport record never loads on the adapter's route.
#[test]
fn a_forged_record_never_loads_a_catalog_connection_as_mcp_stdio() {
    let (_scratch, store) = open("local-forged-record");
    let manifest = ingest_value(json!({
        "schema_version":1, "key":"ck__docs", "name":"Docs", "description":"fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"fixture",
        "transport":{"kind":"mcp_remote", "url":"https://docs.example.test/mcp"},
        "auth":{"mode":"none"}, "credential_bindings":[], "tools":"from_server",
        "actions_baseline":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    }))
    .unwrap();
    store
        .apply_catalog_plugins(
            "v1",
            &[ReviewedPlugin {
                package: "@cortexkit/plugin-docs".into(),
                version: "v1".into(),
                manifest_sha256: "docs".into(),
                archive_sha256: "docs".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &Default::default(),
        )
        .unwrap();
    let first = adapter_entry(&[]);
    let record = serde_json::to_string(&record_for(&entry(&first), &digest(&first))).unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE app_manifests SET manifest_json=json_set(manifest_json,
                '$.transport', json('{\"kind\":\"mcp_stdio\",\"server\":\"acme-files\"}'))
             WHERE key='ck__docs'",
            [],
        )?;
        conn.execute(
            "UPDATE connections SET transport_config=?1 WHERE connection_id='plugin-ck__docs'",
            [&record],
        )
    });
    assert_eq!(
        store.local_server(OWNER, "plugin-ck__docs").unwrap(),
        LocalServer::NotLocal
    );
    let adapter = Arc::new(Adapter::default());
    *adapter.entry.lock().unwrap() = Some(first);
    let (reconciler, route) = with_adapter(&store, &adapter);
    assert_eq!(
        reconciler.register_connection_transport(OWNER, "plugin-ck__docs", None),
        Err(CatalogError::Manifest)
    );
    assert!(!route.has_connection("plugin-ck__docs"));
}

/// Catalog installs can neither take an `@local/` package nor carry the
/// adapter transport, so neither path can install a program to run.
#[test]
fn catalog_installs_refuse_local_packages_and_the_adapter_transport() {
    let (_scratch, store) = open("local-catalog-refusal");
    let local = crate::manifest::ingest_added_local_value(json!({
        "schema_version":1, "key":"ck__files", "name":"Files", "description":"fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"fixture",
        "transport":{"kind":"mcp_stdio", "server":SERVER}, "auth":{"mode":"none"},
        "credential_bindings":[], "tools":"from_server", "actions_baseline":[],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    }));
    // The manifest's key is not an added server's, so even this path refuses it.
    assert!(local.is_err());
    let local = || {
        crate::manifest::ingest_added_local_value(json!({
            "schema_version":1, "key":"added__files", "name":"Files", "description":"fixture",
            "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"fixture",
            "transport":{"kind":"mcp_stdio", "server":SERVER}, "auth":{"mode":"none"},
            "credential_bindings":[], "tools":"from_server", "actions_baseline":[],
            "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
            "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
        }))
        .unwrap()
    };
    for package in ["@cortexkit/plugin-files", PACKAGE] {
        let plugin = ReviewedPlugin {
            package: package.into(),
            version: "v1".into(),
            manifest_sha256: "files".into(),
            archive_sha256: "files".into(),
            key_provider: None,
            scopes: Default::default(),
            manifest: local(),
        };
        assert!(
            store
                .apply_catalog_plugins("v1", &[plugin], &Default::default())
                .is_err(),
            "{package}"
        );
    }
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
}

fn reviewed_digest(store: &PlexusStore) -> String {
    let LocalServer::Record(record) = store.local_server(OWNER, ID).unwrap() else {
        panic!("local record");
    };
    record.reviewed_digest
}

fn revision(store: &PlexusStore) -> crate::storage::ToolRevision {
    let tools = store.server_tools(OWNER, ID).unwrap().unwrap();
    crate::storage::ToolRevision {
        name: "read_note".into(),
        revision: tools[0].revision.clone(),
    }
}

/// Accepting a changed local program needs the caller to be this computer's
/// desktop app, and only an approval that activates a held revision records
/// the new digest as reviewed.
#[test]
fn only_an_activating_approval_from_this_computer_accepts_a_changed_program() {
    let (_scratch, store) = open("local-approve-review");
    let first = adapter_entry(&[]);
    add_local(&store, &entry(&first), &digest(&first));
    let adapter = Arc::new(Adapter::default());
    *adapter.entry.lock().unwrap() = Some(first.clone());
    let (reconciler, _) = with_adapter(&store, &adapter);
    reconciler
        .health_probe_connection(OWNER, ID, &StubCredentialSource::default())
        .unwrap();
    let stale = "0".repeat(64);
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET transport_config=json_set(transport_config,'$.reviewed_digest',?1)
             WHERE connection_id=?2",
            (&stale, ID),
        )
    });
    // The tool is active, so approving it activates nothing.
    assert_eq!(
        store
            .approve_server_tools_as(OWNER, ID, &[revision(&store)], true)
            .unwrap(),
        Ok(())
    );
    assert_eq!(reviewed_digest(&store), stale);
    assert!(store
        .hold_local_server(OWNER, ID, "server_changed")
        .unwrap());
    assert_eq!(
        store
            .approve_server_tools_as(OWNER, ID, &[revision(&store)], false)
            .unwrap(),
        Err(crate::storage::ToolRefusal::LocalChangeNeedsThisComputer)
    );
    assert_eq!(reviewed_digest(&store), stale);
    assert_eq!(tool_status(&store), "quarantined");
    assert_eq!(
        store
            .approve_server_tools_as(OWNER, ID, &[revision(&store)], true)
            .unwrap(),
        Ok(())
    );
    assert_eq!(reviewed_digest(&store), digest(&first));
    assert_eq!(tool_status(&store), "active");
}
