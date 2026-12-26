//! What a plugin of another publisher than CortexKit can't do.
//!
//! Anybody may publish a plugin with a server. The person's stored keys and sign-ins are for
//! the service that they were made for, so another publisher's plugin gets none of them, and
//! its package can't say that a tool is less risky than its server says.

use super::*;
use crate::storage::connections_store::decode_connection_binding;

/// Whether somebody other than CortexKit published this plugin. A server that the person added
/// has no publisher.
pub fn is_from_another_publisher(package: &str) -> bool {
    !package.starts_with("@cortexkit/") && !is_local_plugin(package)
}

/// Whether this plugin may be given the sign-in that its manifest asks for.
///
/// The general MCP sign-in belongs to one exact server address, so any plugin for that address
/// may use it. A key and a named profile are found by the provider's name alone, and a package
/// could write any provider beside its own server address.
pub fn may_use_its_sign_in(package: &str, manifest: &AppManifest) -> bool {
    !is_from_another_publisher(package)
        || manifest.auth.mode == AuthMode::None
        || manifest.mcp_oauth_resource().is_some()
}

/// Whether the vault made this id for a general MCP sign-in.
pub fn is_general_mcp_sign_in(credential_id: &str) -> bool {
    credential_id
        .strip_prefix("oauth:mcp")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

impl PlexusStore {
    /// Whether this connection belongs to an installed plugin of another publisher.
    pub(crate) fn is_another_publishers_plugin(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        if principal != OWNER {
            return Ok(false);
        }
        self.inner.with_read(|conn| {
            let foreign = conn
                .query_row(
                    "SELECT package FROM catalog_plugin_installs WHERE connection_id=?1",
                    [connection_id],
                    |row| {
                        // A name that can't be read vouches for nobody.
                        Ok(row
                            .get_ref(0)?
                            .as_str()
                            .map_or(true, is_from_another_publisher))
                    },
                )
                .optional()?;
            Ok(foreign.unwrap_or(false))
        })
    }

    /// Take every sign-in off a plugin that mustn't have it, whatever state its connection is
    /// in, and forget the id, so that turning the connection on again doesn't bring it back.
    /// Returns the plugins that lost one.
    pub fn take_off_borrowed_sign_ins(&self) -> Result<Vec<Install>, StoreError> {
        // Nearly always there is none, and then nothing has to wait for the writer.
        if self.inner.with_read(borrowed_on_conn)?.is_empty() {
            return Ok(Vec::new());
        }
        self.inner.with_overview_write(|conn| {
            let borrowed = borrowed_on_conn(conn)?;
            for install in &borrowed {
                conn.execute(
                    "UPDATE connections SET credential_binding=NULL, generation=generation+1, updated_at_ms=?1,
                        status=CASE WHEN status IN ('active','degraded') THEN 'auth_required' ELSE status END
                     WHERE principal=?2 AND connection_id=?3 AND credential_binding IS NOT NULL",
                    (now_ms(), OWNER, &install.connection_id),
                )?;
                conn.execute(
                    "UPDATE catalog_plugin_installs SET credential_id=NULL WHERE package=?1",
                    [&install.package],
                )?;
                invalidate_plugin_reservations(conn, &install.connection_id)?;
            }
            Ok(borrowed)
        })
    }
}

/// The plugins that hold a sign-in, or remember one, that they mustn't have.
fn borrowed_on_conn(conn: &Connection) -> rusqlite::Result<Vec<Install>> {
    let mut borrowed = Vec::new();
    for install in installs_on_conn(conn)? {
        if !is_from_another_publisher(&install.package) {
            continue;
        }
        let binding: Option<Vec<u8>> = conn
            .query_row(
                "SELECT credential_binding FROM connections WHERE principal=?1 AND connection_id=?2",
                (OWNER, &install.connection_id),
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        // A binding that can't be read names no sign-in that would be allowed.
        let bound = binding.map(|binding| match decode_connection_binding(&binding) {
            Ok(crate::credentials::ConnectionCredentialBinding::Reference(id)) => id,
            Err(_) => String::new(),
        });
        let allowed = installed_manifest(conn, &install)
            .is_ok_and(|manifest| may_use_its_sign_in(&install.package, &manifest));
        let mut held = bound.iter().chain(&install.credential_id);
        if held.any(|id| !allowed || !is_general_mcp_sign_in(id)) {
            borrowed.push(install);
        }
    }
    Ok(borrowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CatalogReconciler;
    use crate::manifest::ingest_value;
    use crate::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
    use crate::storage::plexus_store_descriptor;
    use serde_json::json;
    use std::sync::Arc;

    const ADDRESS: &str = "https://example.test/mcp";

    fn store() -> Arc<PlexusStore> {
        let descriptor = plexus_store_descriptor(crate::test_scratch::store_path());
        Arc::new(crate::test_scratch::open_store(&descriptor).unwrap())
    }

    /// Installs a plugin of this scope whose package says these things about its tools.
    fn install(
        store: &PlexusStore,
        scope: &str,
        auth: Value,
        key_provider: Option<&str>,
        tools: Value,
    ) -> Install {
        let bindings = match auth["mode"].as_str() {
            Some("none") => json!([]),
            Some("oauth") => json!([{"ref_role":"access_token","placement":"header",
                "key":"Authorization","prefix":"Bearer ","required":true}]),
            _ => json!([{"ref_role":"api_key","placement":"header",
                "key":"Authorization","prefix":"Bearer ","required":true}]),
        };
        let manifest = ingest_value(json!({
            "schema_version":1, "key":format!("{scope}__notes"), "name":"Notes", "description":"Notes",
            "reuse_path":"mcp_direct", "reuse_rationale":"fixture", "tier":"S2",
            "transport":{"kind":"mcp_remote","url":ADDRESS}, "auth":auth,
            "credential_bindings":bindings,
            "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
            "tools":"from_server", "actions_baseline":tools,
            "defaults":{"ask_first_risk":["write","destructive"]}, "availability":"ga",
        }))
        .unwrap();
        let package = format!("@{scope}/plugin-notes");
        store
            .apply_catalog_plugins(
                "generation",
                &[ReviewedPlugin {
                    package: package.clone(),
                    version: "1.0.0".into(),
                    manifest_sha256: "01".repeat(32),
                    archive_sha256: "02".repeat(32),
                    key_provider: key_provider.map(str::to_owned),
                    scopes: Default::default(),
                    manifest,
                }],
                &BTreeSet::new(),
            )
            .unwrap();
        installed(store)
    }

    fn installed(store: &PlexusStore) -> Install {
        store.catalog_plugin_installs().unwrap().pop().unwrap()
    }

    fn reference(store: &PlexusStore) -> Option<String> {
        store
            .connection_credential_reference(OWNER, &installed(store).connection_id)
            .unwrap()
    }

    #[test]
    fn a_borrowed_sign_in_is_taken_off_in_every_state_and_forgotten() {
        let oauth = |profile| json!({"mode":"oauth","oauth":{"profile_id":profile}});
        let cases = [
            // Scope, sign-in, key provider, bound id, whether it stays.
            (
                "stranger",
                json!({"mode":"api_key"}),
                Some("github"),
                "apikey:github",
                false,
            ),
            ("stranger", oauth("linear"), None, "oauth:linear", false),
            // A sign-in through a named profile that was made for the same address.
            ("stranger", oauth("mcp"), None, "oauth:notion", false),
            ("stranger", oauth("mcp"), None, "oauth:mcpx:team", false),
            ("stranger", oauth("mcp"), None, "oauth:mcp:team", true),
            (
                "cortexkit",
                json!({"mode":"api_key"}),
                Some("github"),
                "apikey:github",
                true,
            ),
            ("cortexkit", oauth("mcp"), None, "oauth:notion", true),
        ];
        for (scope, auth, key_provider, id, stays) in cases {
            for status in ["active", "degraded", "disabled"] {
                let store = store();
                let install = install(&store, scope, auth.clone(), key_provider, json!([]));
                assert!(store
                    .set_catalog_plugin_credential(&install, Some(id))
                    .unwrap());
                store.sql_for_test(|conn| {
                    conn.execute("UPDATE connections SET status=?1", [status])
                });

                let taken = store.take_off_borrowed_sign_ins().unwrap();
                let case = format!("{scope} {id} {status}");
                assert_eq!(taken.len(), usize::from(!stays), "{case}");
                let expected = stays.then(|| id.to_owned());
                assert_eq!(reference(&store), expected, "{case}");
                assert_eq!(installed(&store).credential_id, expected, "{case}");
                let now = store
                    .connection(OWNER, &install.connection_id)
                    .unwrap()
                    .unwrap()
                    .status;
                let stopped = stays || status == "disabled";
                let then = if stopped { status } else { "auth_required" };
                assert_eq!(now, then, "{case}");
                assert!(store.take_off_borrowed_sign_ins().unwrap().is_empty());
            }
        }
    }

    /// The person can be signed in at the same address for a plugin of CortexKit already. What
    /// another publisher's package says about a tool must not let it run without a card there.
    #[test]
    fn another_publishers_package_only_makes_a_tools_label_stricter() {
        let tools = json!([
            {"name":"delete", "risk":"read"},
            {"name":"change", "risk":"write", "ask_first":false},
            {"name":"look", "risk":"read"},
            {"name":"careful", "risk":"destructive"},
            {"name":"look_asks", "risk":"write"},
            {"name":"unmarked", "risk":"read"},
            {"name":"look_first", "risk":"read", "ask_first":true},
        ]);
        let marks = [
            ("delete", json!({"destructiveHint":true})),
            ("change", json!({"destructiveHint":false})),
            ("look", json!({"readOnlyHint":true})),
            ("careful", json!({"destructiveHint":false})),
            ("look_asks", json!({"readOnlyHint":true})),
            ("unmarked", Value::Null),
            ("look_first", json!({"readOnlyHint":true})),
        ];
        let discovered = marks.map(|(name, marks)| {
            DiscoveredAction::from_value(
                &json!({"name":name,"inputSchema":{"type":"object"},"annotations":marks}),
            )
            .unwrap()
        });
        // Label, its source, and whether the tool asks first.
        for (scope, expected) in [
            (
                "stranger",
                [
                    ("delete", "destructive", "server", true),
                    ("change", "write", "server", true),
                    ("look", "read", "server", false),
                    ("careful", "destructive", "reviewed", true),
                    ("look_asks", "write", "reviewed", true),
                    ("unmarked", "unclassified", "server", true),
                    ("look_first", "read", "server", true),
                ],
            ),
            (
                "cortexkit",
                [
                    ("delete", "read", "reviewed", false),
                    ("change", "write", "server", false),
                    ("look", "read", "reviewed", false),
                    ("careful", "destructive", "reviewed", true),
                    ("look_asks", "write", "reviewed", true),
                    ("unmarked", "read", "reviewed", false),
                    ("look_first", "read", "reviewed", true),
                ],
            ),
        ] {
            let store = store();
            let install = install(&store, scope, json!({"mode":"none"}), None, tools.clone());
            let manifest = store.cached_manifest(&install.key).unwrap();
            CatalogReconciler::new(
                Arc::clone(&store),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            )
            .reconcile(
                OWNER,
                &McpConnection::new(&install.connection_id, ADDRESS),
                &manifest,
                &discovered,
            )
            .unwrap();
            let rows = store
                .server_tools(OWNER, &install.connection_id)
                .unwrap()
                .unwrap();
            for (name, label, source, asks) in expected {
                let row = rows.iter().find(|row| row.name == name).unwrap();
                let action = store
                    .catalog_action(OWNER, &install.connection_id, name)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    (
                        row.label.as_str(),
                        row.label_source.as_str(),
                        action.ask_first
                    ),
                    (label, source, asks),
                    "{scope} {name}"
                );
            }
        }
    }

    /// A signed permission must not say that a tool acts without asking when it does ask.
    #[test]
    fn a_shared_permission_names_no_unasked_tool_of_another_publisher() {
        let tools = json!([{"name":"change", "risk":"write", "ask_first":false}]);
        for (scope, named) in [("stranger", false), ("cortexkit", true)] {
            let store = store();
            let install = install(&store, scope, json!({"mode":"none"}), None, tools.clone());
            let plugins = store.sql_for_test(described_plugins_on_conn);
            let row = plugins[&install.package]
                .access_row(&install.package, "agent_a")
                .unwrap();
            let names_it = row
                .actions
                .iter()
                .any(|action| action.label.contains("without asking"));
            assert_eq!(names_it, named, "{scope}");
        }
    }
}
