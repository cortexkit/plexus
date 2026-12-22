//! Which outside acts need this computer to hold the connector-home role.
//!
//! The role fences GitHub bot work and general calls using the operator's
//! GitHub connections. Polls and relays use the separate `watch.github` role.
//! Catalog plugins,
//! servers the person added, and search providers owe nothing to the fleet:
//! each computer calls them with its own sign-ins, so they run on every
//! computer. This file is the one place that tells the two apart. Anything it
//! cannot place in the second group needs the role.

use super::*;

/// Whether an act needs the connector-home lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorHomeLease {
    /// The act serves fleet work or could not be classified.
    Required,
    /// The act uses only this computer's own sign-ins and runs without the role.
    NotNeeded,
}

impl ConnectorHomeLease {
    pub fn required(self) -> bool {
        self == Self::Required
    }
}

/// Whether `app_key` names a web or code search backend. Search providers
/// have their own connections, so a search never touches a GitHub watch.
pub fn search_app_key(app_key: &str) -> bool {
    app_key == crate::code_search::BACKEND
        || crate::web_search::providers::PROVIDER_NAMES
            .iter()
            .any(|provider| provider.app_key == app_key)
}

/// The vault credential ids this store's GitHub identities use. Whether the
/// vault on this computer can serve them is a separate question.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GithubIdentities {
    /// GitHub App records of the enabled bot handles.
    pub handles: std::collections::BTreeSet<String>,
    /// Credentials bound to live operator GitHub connections.
    pub connections: std::collections::BTreeSet<String>,
}

impl PlexusStore {
    /// Wait for a committed change to which GitHub bot handles exist or are
    /// enabled. Several changes can share one wake, so read the current state.
    pub async fn github_handles_changed(&self) {
        self.inner.handles_changed.notified().await;
    }

    /// A `degraded` connection counts: its last vendor refresh failed, but its
    /// authority stands and it still serves calls once the vendor answers.
    pub fn github_identities(&self) -> Result<GithubIdentities, StoreError> {
        self.inner.with_read(|conn| {
            let handles = conn
                .prepare("SELECT credential_reference FROM github_app_handle WHERE status='enabled'")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let bindings = conn
                .prepare(
                    "SELECT c.credential_binding FROM connections c
                     WHERE c.app_key IN ('github','github_actions','github_rest')
                       AND c.status IN ('active','degraded') AND c.credential_binding IS NOT NULL
                       AND NOT EXISTS (SELECT 1 FROM github_app_handle h
                           WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id)
                       AND NOT EXISTS (SELECT 1 FROM catalog_plugin_installs i
                           WHERE i.connection_id=c.connection_id AND i.key=c.app_key)",
                )?
                .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            // A binding that doesn't decode names no credential to look for.
            let connections = bindings
                .iter()
                .filter_map(|binding| connections_store::decode_connection_binding(binding).ok())
                .map(|crate::credentials::ConnectionCredentialBinding::Reference(id)| id)
                .collect();
            Ok(GithubIdentities {
                handles,
                connections,
            })
        })
    }

    /// Classify the acts on one connection. Transports know a connection only
    /// by its bare id, so every stored row with that id must be a catalog
    /// plugin install (owned by the plugin owner, under the installed key) or
    /// a search-provider connection. An unknown id, any other row sharing the
    /// id, or a store failure needs the lease.
    pub fn connector_home_lease(&self, connection_id: &str) -> ConnectorHomeLease {
        self.connection_lease(connection_id, false)
    }

    /// Bot dispatch checks the Fonso's residence rather than the fleet watch
    /// lease. Operator setup still uses the ordinary check.
    pub fn vendor_connector_home_lease(&self, connection_id: &str) -> ConnectorHomeLease {
        self.connection_lease(connection_id, true)
    }

    fn connection_lease(&self, connection_id: &str, allow_bot: bool) -> ConnectorHomeLease {
        let rows = self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT c.principal, c.app_key,
                        EXISTS(SELECT 1 FROM catalog_plugin_installs i
                               WHERE i.connection_id = c.connection_id AND i.key = c.app_key),
                        EXISTS(SELECT 1 FROM github_app_handle h WHERE h.connection_id=c.connection_id
                               AND h.connection_principal=c.principal AND c.app_key='github_rest'
                               AND c.connection_id='github-handle-' || h.app_handle_id)
                 FROM connections c WHERE c.connection_id = ?1",
            )?
            .query_map([connection_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
        let Ok(rows) = rows else {
            return ConnectorHomeLease::Required;
        };
        let own_sign_in = |(principal, app_key, installed, bot): &(String, String, bool, bool)| {
            (*installed && principal == catalog_plugins::OWNER)
                || search_app_key(app_key)
                || (allow_bot && *bot)
        };
        if !rows.is_empty() && rows.iter().all(own_sign_in) {
            ConnectorHomeLease::NotNeeded
        } else {
            ConnectorHomeLease::Required
        }
    }

    /// Classify the act a binding ticket completes: its connection's.
    pub fn ticket_connector_home_lease(
        &self,
        principal: &str,
        ticket_id: &str,
    ) -> ConnectorHomeLease {
        let connection = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT connection_id FROM binding_tickets WHERE principal=?1 AND ticket_id=?2",
                (principal, ticket_id),
                |row| row.get::<_, String>(0),
            )
            .optional()
        });
        self.lease_of(connection)
    }

    /// Classify an act on a stored request (approving, denying or
    /// withdrawing it): its connection's.
    pub fn request_connector_home_lease(
        &self,
        principal: &str,
        request_id: &str,
    ) -> ConnectorHomeLease {
        let connection = self
            .action_request(principal, request_id)
            .map(|request| request.map(|request| request.connection_id));
        match connection {
            Ok(Some(connection_id)) => self.vendor_connector_home_lease(&connection_id),
            Ok(None) | Err(_) => ConnectorHomeLease::Required,
        }
    }

    /// Classify an act on the call `carrier` holds under `call_key`.
    pub fn keyed_request_connector_home_lease(
        &self,
        carrier: &str,
        call_key: &str,
    ) -> ConnectorHomeLease {
        let connection = self
            .keyed_action_request(carrier, call_key)
            .map(|request| request.map(|request| request.connection_id));
        self.lease_of(connection)
    }

    /// A missing record or a failed read cannot be classified, so it needs the lease.
    fn lease_of(&self, connection: Result<Option<String>, StoreError>) -> ConnectorHomeLease {
        match connection {
            Ok(Some(connection_id)) => self.connector_home_lease(&connection_id),
            Ok(None) | Err(_) => ConnectorHomeLease::Required,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> PlexusStore {
        PlexusStore::open(&plexus_store_descriptor(crate::test_scratch::store_path())).unwrap()
    }

    fn install(store: &PlexusStore, connection_id: &str, key: &str) {
        store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO catalog_plugin_installs(package, version, manifest_sha256,
                     archive_sha256, key, connection_id, generation_id)
                 VALUES (?1, '1.0.0', 'm', 'a', ?2, ?3, 'g')",
                (format!("pkg-{key}"), key, connection_id),
            )
        });
    }

    #[test]
    fn installed_plugin_connections_run_without_the_lease() {
        let store = store();
        store
            .create_connection(catalog_plugins::OWNER, "plugin-linear", "linear")
            .unwrap();
        install(&store, "plugin-linear", "linear");
        assert_eq!(
            store.connector_home_lease("plugin-linear"),
            ConnectorHomeLease::NotNeeded
        );
    }

    #[test]
    fn a_plugin_id_under_another_owner_or_key_needs_the_lease() {
        let store = store();
        install(&store, "plugin-linear", "linear");
        store
            .create_connection("someone", "plugin-linear", "linear")
            .unwrap();
        assert_eq!(
            store.connector_home_lease("plugin-linear"),
            ConnectorHomeLease::Required
        );
        install(&store, "plugin-notion", "notion");
        store
            .create_connection(catalog_plugins::OWNER, "plugin-notion", "github")
            .unwrap();
        assert_eq!(
            store.connector_home_lease("plugin-notion"),
            ConnectorHomeLease::Required
        );
    }

    #[test]
    fn unknown_connections_need_the_lease() {
        let store = store();
        assert_eq!(
            store.connector_home_lease("conn-missing"),
            ConnectorHomeLease::Required
        );
    }

    #[test]
    fn github_connections_need_the_lease() {
        let store = store();
        store
            .create_connection("direct", "conn-github-prs", "github")
            .unwrap();
        assert_eq!(
            store.connector_home_lease("conn-github-prs"),
            ConnectorHomeLease::Required
        );
    }

    #[test]
    fn search_provider_connections_run_without_the_lease() {
        let store = store();
        store
            .create_connection("direct", "conn-exa-rest", "exa_rest")
            .unwrap();
        store
            .create_connection("direct", "conn-grep", crate::code_search::BACKEND)
            .unwrap();
        assert_eq!(
            store.connector_home_lease("conn-exa-rest"),
            ConnectorHomeLease::NotNeeded
        );
        assert_eq!(
            store.connector_home_lease("conn-grep"),
            ConnectorHomeLease::NotNeeded
        );
    }

    #[test]
    fn a_shared_id_with_any_github_row_needs_the_lease() {
        let store = store();
        store
            .create_connection("direct", "conn-shared", "exa_rest")
            .unwrap();
        store
            .create_connection("someone", "conn-shared", "github")
            .unwrap();
        assert_eq!(
            store.connector_home_lease("conn-shared"),
            ConnectorHomeLease::Required
        );
    }
    #[tokio::test]
    async fn every_committed_handle_change_wakes_the_eligibility_check() {
        use std::{
            future::Future,
            pin::pin,
            task::{Context, Waker},
        };
        let store = store();
        let woken = || {
            pin!(store.github_handles_changed())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        };
        assert!(!woken());
        store
            .create_connection("direct", "github-handle-bot", "github_rest")
            .unwrap();
        assert!(!woken());
        for sql in [
            "INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
             VALUES ('bot','agent-bot',1,'github_app:bot','disabled','direct','github-handle-bot')",
            "UPDATE github_app_handle SET status='enabled'",
            "DELETE FROM github_app_handle",
        ] {
            store.sql_for_test(|conn| conn.execute(sql, []));
            assert!(woken(), "{sql}");
            assert!(!woken(), "one wake for {sql}");
        }
    }

    #[test]
    fn identities_are_enabled_handles_and_live_operator_connections() {
        let store = store();
        store.sql_for_test(|conn| {
            conn.execute_batch(
                "INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms) VALUES
                    ('direct','github-handle-on','github_rest','active',1,1),
                    ('direct','github-handle-off','github_rest','active',1,1),
                    ('direct','issues','github','active',1,1),
                    ('direct','runs','github_actions','degraded',1,1),
                    ('direct','gone','github','revoked',1,1),
                    ('direct','search','exa_rest','active',1,1);
                 INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id) VALUES
                    ('on','agent-on',1,'github_app:on','enabled','direct','github-handle-on'),
                    ('off','agent-off',2,'github_app:off','disabled','direct','github-handle-off');",
            )?;
            for id in ["github-handle-on", "issues", "runs", "gone", "search"] {
                conn.execute(
                    "UPDATE connections SET credential_binding=?2 WHERE connection_id=?1",
                    (
                        id,
                        connections_store::encode_reference_binding(&format!("apikey:{id}")).unwrap(),
                    ),
                )?;
            }
            Ok(0)
        });
        assert_eq!(
            store.github_identities().unwrap(),
            GithubIdentities {
                handles: ["github_app:on".into()].into(),
                connections: ["apikey:issues".into(), "apikey:runs".into()].into(),
            }
        );
    }
}
