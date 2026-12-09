//! A single read transaction for the app's non-secret connection facts.

use super::{
    connections_store::decode_connection_binding, web_search_store as web_search, PlexusStore,
};
use crate::credentials::ConnectionCredentialBinding;
use crate::web_search::{connection_status_can_search, providers};
use cortexkit_store::StoreError;
use rusqlite::Connection;
use serde::Serialize;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct OverviewChanges {
    pub structure: u64,
    pub counts: u64,
}

#[derive(Serialize)]
pub struct ConnectionsOverview {
    connections: Vec<ConnectionRow>,
    bots: Vec<BotRow>,
    search: Vec<SearchRow>,
    #[serde(skip)]
    pub month_starts_again_ms: i64,
}

#[derive(Serialize)]
struct ConnectionRow {
    connection_id: String,
    app_key: String,
    owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    plugin: Option<String>,
    credential: Option<String>,
    state: String,
}

#[derive(Serialize)]
struct BotRow {
    agent_id: String,
    app: String,
    credential: String,
    enabled: bool,
    proved_at_ms: Option<i64>,
    repositories: Vec<String>,
}

#[derive(Serialize)]
struct SearchRow {
    provider: &'static str,
    connection_id: Option<String>,
    credential: String,
    connected: bool,
    monthly_limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_this_month: Option<u32>,
    month_starts_again_ms: i64,
}

impl PlexusStore {
    /// Subscribe before reading the initial snapshot so a concurrent commit
    /// is either in that read or wakes the shared updater for another read.
    pub fn subscribe_connections_overview(&self) -> tokio::sync::watch::Receiver<OverviewChanges> {
        self.inner.overview_changes.subscribe()
    }

    pub fn connections_overview(
        &self,
        at_ms: i64,
        include_counts: bool,
    ) -> Result<ConnectionsOverview, StoreError> {
        // The store opens one deferred read transaction around this closure.
        self.inner.with_read(|conn| {
            let connections = read_connections(conn)?;
            let bots = read_bots(conn)?;
            let month_starts_again_ms = conn.query_row(
                "SELECT unixepoch(?1 / 1000.0, 'unixepoch', 'start of month', '+1 month') * 1000",
                [at_ms],
                |row| row.get(0),
            )?;
            let search = read_search(
                conn,
                &connections,
                at_ms,
                month_starts_again_ms,
                include_counts,
            )?;
            Ok(ConnectionsOverview {
                connections,
                bots,
                search,
                month_starts_again_ms,
            })
        })
    }
}

fn read_connections(conn: &Connection) -> rusqlite::Result<Vec<ConnectionRow>> {
    let mut statement = conn.prepare(
        "SELECT c.connection_id, c.app_key, c.principal, p.package, c.credential_binding, c.status
         FROM connections c
         LEFT JOIN catalog_plugin_installs p ON c.principal = 'direct'
             AND p.connection_id = c.connection_id AND p.key = c.app_key
         WHERE NOT EXISTS (SELECT 1 FROM github_app_handle h
             WHERE h.connection_principal = c.principal AND h.connection_id = c.connection_id)
         ORDER BY c.principal, c.connection_id",
    )?;
    let rows = statement.query_map([], |row| {
        let binding: Option<Vec<u8>> = row.get(4)?;
        let credential = binding.and_then(|binding| match decode_connection_binding(&binding) {
            Ok(ConnectionCredentialBinding::Reference(id)) => Some(id),
            // Legacy/invalid binding bytes are not a vault reference and must
            // not be exposed, including for a revoked connection.
            Err(_) => None,
        });
        Ok(ConnectionRow {
            connection_id: row.get(0)?,
            app_key: row.get(1)?,
            owner: row.get(2)?,
            plugin: row.get(3)?,
            credential,
            state: row.get(5)?,
        })
    })?;
    rows.collect()
}

fn read_bots(conn: &Connection) -> rusqlite::Result<Vec<BotRow>> {
    let mut statement = conn.prepare(
        "SELECT app_handle_id, agent_id, credential_reference, status = 'enabled', proven_at
         FROM github_app_handle ORDER BY agent_id",
    )?;
    let mut repos = conn.prepare(
        "SELECT repository FROM github_repo_binding WHERE app_handle_id = ?1 ORDER BY repository",
    )?;
    let rows = statement.query_map([], |row| {
        let handle_id: String = row.get(0)?;
        let credential: String = row.get(2)?;
        let app = credential
            .strip_prefix("github_app:")
            .filter(|_| crate::credentials::valid_credential_id(&credential))
            .ok_or(rusqlite::Error::InvalidQuery)?
            .to_owned();
        let repositories = repos
            .query_map([handle_id], |repo| repo.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(BotRow {
            agent_id: row.get(1)?,
            app,
            credential,
            enabled: row.get(3)?,
            proved_at_ms: row.get(4)?,
            repositories,
        })
    })?;
    rows.collect()
}

fn read_search(
    conn: &Connection,
    connections: &[ConnectionRow],
    at_ms: i64,
    month_starts_again_ms: i64,
    include_counts: bool,
) -> rusqlite::Result<Vec<SearchRow>> {
    let month = include_counts
        .then(|| web_search::month_on_conn(conn, at_ms))
        .transpose()?;
    let routed = providers::SEARCH_ROUTES
        .iter()
        .filter_map(|(name, _, _)| providers::provider_named(name));
    let unrouted = providers::PROVIDER_NAMES
        .iter()
        .filter(|provider| providers::search_route(provider.name).is_none());
    let mut rows = Vec::new();
    for provider in routed.chain(unrouted) {
        let monthly_limit = web_search::allowance_on_conn(conn, provider.name)?;
        let fallback = match provider.credential {
            providers::VaultCredential::Required(id) | providers::VaultCredential::Optional(id) => {
                id
            }
        };
        let first = rows.len();
        for connection in connections.iter().filter(|row| {
            row.app_key == provider.app_key && connection_status_can_search(&row.state)
        }) {
            let used_this_month = month
                .as_ref()
                .map(|month| {
                    web_search::allowance_used_on_conn(
                        conn,
                        provider.name,
                        &connection.owner,
                        month,
                    )
                })
                .transpose()?;
            rows.push(SearchRow {
                provider: provider.name,
                connection_id: Some(connection.connection_id.clone()),
                credential: connection.credential.as_deref().unwrap_or(fallback).into(),
                connected: true,
                monthly_limit,
                used_this_month,
                month_starts_again_ms,
            });
        }
        if first == rows.len() && monthly_limit.is_some() {
            rows.push(SearchRow {
                provider: provider.name,
                connection_id: None,
                credential: fallback.into(),
                connected: false,
                monthly_limit,
                used_this_month: include_counts.then_some(0),
                month_starts_again_ms,
            });
        }
    }
    Ok(rows)
}
