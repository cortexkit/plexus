//! A single read transaction for the app's non-secret connection facts.

use super::{
    connections_store::decode_connection_binding,
    granted_scopes::{split_scopes, Scopes},
    web_search_store as web_search, ConnectionRecord, PlexusStore, CATALOG_PRINCIPAL,
};
use crate::connect_problem::ConnectProblem;
use crate::credentials::ConnectionCredentialBinding;
use crate::scope_labels::scope_label;
use crate::text::bounded_label;
use crate::web_search::{connection_status_can_search, providers};
use cortexkit_causes::Causes;
use cortexkit_store::StoreError;
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct OverviewChanges {
    pub structure: u64,
    /// Monthly search limits. They change the overview and its digest, but
    /// never which tools Plexus offers, so only the connections page follows them.
    pub limits: u64,
    pub counts: u64,
}

#[derive(Serialize)]
pub struct ConnectionsOverview {
    connections: Vec<ConnectionRow>,
    bots: Vec<BotRow>,
    search: Vec<SearchRow>,
    /// CortexKit's GitHub app; absent without a sign-in for its relay.
    #[serde(skip_serializing_if = "Option::is_none")]
    github_app: Option<super::github_app::AppOverview>,
    #[serde(skip)]
    pub month_starts_again_ms: i64,
    #[serde(skip)]
    pub server_tools_fingerprint: Option<String>,
    /// Which rules have no effect, and which "Don't allow" and "Always allow" count on several
    /// computers. An app reads a plugin's rules again when the digest moves.
    #[serde(skip)]
    pub stopped_rules_fingerprint: Option<String>,
    /// Which Fonsos have a plugin from a permission for several computers. The rows only count
    /// Fonsos, but an app reads the access list again when the digest moves.
    #[serde(skip)]
    pub shared_access_fingerprint: Option<String>,
    /// The adapter servers that a local connection already uses, read in the
    /// same transaction as the rows.
    #[serde(skip)]
    pub added_local_servers: std::collections::BTreeSet<String>,
}

#[derive(Serialize)]
struct ConnectionRow {
    connection_id: String,
    app_key: String,
    name: String,
    /// Only where several connections share `name` and `credential`.
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<&'static str>,
    owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
    credential: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    state: String,
    /// Why the service couldn't be reached at the last health check, while the
    /// connection is degraded for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<ProblemRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    causes: Option<Causes>,
    /// How many agents the plugin is granted to; only on plugin installs.
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled_for: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<ToolCounts>,
    #[serde(flatten)]
    local: Option<LocalServerFacts>,
    /// Only on plugin connections whose sign-in can get more access by a card.
    #[serde(flatten)]
    access: Option<super::access_requests::AccessFacts>,
    /// The permissions that the plugin declares and its sign-in doesn't have.
    /// Absent when there are none, and when the vault doesn't say what the
    /// sign-in has.
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_scopes: Option<Scopes>,
    /// The same permissions in the same order, for a person to read.
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_access: Option<Vec<MissingAccess>>,
}

/// A client may know the `code`; the `text` is finished and can be shown as it is.
#[derive(Serialize)]
struct ProblemRow {
    code: &'static str,
    text: &'static str,
}

#[derive(Serialize)]
struct MissingAccess {
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'static str>,
}

#[derive(Serialize)]
struct ToolCounts {
    usable: i64,
    held: i64,
    /// Absent while the list is still the one first found.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_change: Option<super::ToolListChange>,
}

/// What an added local server's row adds: the adapter server and the program
/// it runs, from the settings entry recorded at the last read. The entry's
/// environment is never copied here, except the names of its variables in
/// `change`.
#[derive(Serialize)]
struct LocalServerFacts {
    kind: &'static str,
    server: String,
    command: String,
    args: Vec<String>,
    server_digest: String,
    /// Only while the entry isn't the one the person reviewed.
    #[serde(skip_serializing_if = "Option::is_none")]
    change: Option<super::catalog_plugins::LocalServerChange>,
    /// Why the program did not start at the last discovery, while the
    /// connection is degraded.
    #[serde(skip_serializing_if = "Option::is_none")]
    start_error: Option<String>,
    /// The variable whose vault value could not be read, by name only.
    #[serde(skip_serializing_if = "Option::is_none")]
    env_var: Option<String>,
}

fn local_server_facts(
    transport_config: &str,
    health_state: &str,
    status: &str,
) -> Option<LocalServerFacts> {
    let entry: crate::mcp_route::LocalServerEntry = serde_json::from_str(transport_config).ok()?;
    let health: serde_json::Value = serde_json::from_str(health_state).unwrap_or_default();
    let degraded = status == "degraded";
    let text = |field: &str| {
        degraded
            .then(|| health.get(field).and_then(serde_json::Value::as_str))
            .flatten()
            .map(str::to_owned)
    };
    Some(LocalServerFacts {
        kind: "local",
        server: entry.server,
        command: entry.command,
        args: entry.args,
        server_digest: entry.server_digest,
        change: None,
        start_error: text("start_error"),
        env_var: text("env_var"),
    })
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
        // Copied before the read: a change after this wakes the watches again.
        let granted = self.all_granted_scopes();
        let app_sign_in = self.github_app_sign_in();
        // The store opens one deferred read transaction around this closure.
        let (mut overview, counts) = self.inner.with_read(|conn| {
            let connections = read_connections(conn, &granted)?;
            let counts = self.plugin_grant_counts_on_conn(conn)?;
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
            Ok((
                ConnectionsOverview {
                    connections,
                    bots,
                    search,
                    github_app: super::github_app::overview(conn, app_sign_in)?,
                    month_starts_again_ms,
                    server_tools_fingerprint: server_tools_fingerprint(conn)?,
                    stopped_rules_fingerprint: stopped_rules_fingerprint(conn)?,
                    shared_access_fingerprint: shared_access_fingerprint(conn)?,
                    added_local_servers: added_local_servers(conn)?,
                },
                counts,
            ))
        })?;
        let counts = self.without_recovering_plugin_counts(counts);
        for row in &mut overview.connections {
            row.enabled_for = row
                .plugin
                .as_ref()
                .map(|package| counts.get(package).copied().unwrap_or(0));
        }
        Ok(overview)
    }

    /// The connections that can't reach their service because of the computer's
    /// proxy or the certificate, by the names of the overview.
    pub fn connection_problems(&self) -> Result<Vec<(String, ConnectProblem)>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT c.app_key,
                    CASE WHEN json_valid(m.manifest_json)
                          AND json_type(m.manifest_json,'$.name')='text'
                         THEN json_extract(m.manifest_json,'$.name') END,
                    c.health_state
                 FROM connections c
                 LEFT JOIN app_manifests m ON m.principal = ?1 AND m.key = c.app_key
                 WHERE c.status = 'degraded'
                 ORDER BY c.principal, c.connection_id",
            )?;
            let mut found = Vec::new();
            for row in statement.query_map([CATALOG_PRINCIPAL], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })? {
                let (app_key, name, health) = row?;
                if let Some(problem) = health_problem(&health) {
                    let row = (connection_display_name(&app_key, name.as_deref()), problem);
                    if !found.contains(&row) {
                        found.push(row);
                    }
                }
            }
            Ok(found)
        })
    }

    /// The names under which the MCP adapter's settings have to have the local
    /// programs that are connected here.
    pub fn local_servers_in_use(&self) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(local_servers_in_use)
    }

    /// Connection names for health messages, keyed as `principal/connection_id`.
    pub fn connection_display_names(&self) -> Result<BTreeMap<String, String>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT c.principal, c.connection_id, c.app_key,
                    CASE WHEN json_valid(m.manifest_json) THEN
                        CASE WHEN json_type(m.manifest_json,'$.name')='text' THEN json_extract(m.manifest_json,'$.name') END
                    END
                 FROM connections c
                 LEFT JOIN app_manifests m ON m.principal = ?1 AND m.key = c.app_key
                 WHERE c.status <> 'revoked'",
            )?;
            let rows = statement.query_map([CATALOG_PRINCIPAL], |row| {
                let principal: String = row.get(0)?;
                let connection: String = row.get(1)?;
                let app: String = row.get(2)?;
                let name: Option<String> = row.get(3)?;
                Ok((format!("{principal}/{connection}"), connection_display_name(&app, name.as_deref())))
            })?;
            rows.collect()
        })
    }

    /// The Overview name and account, joined for display in a single label.
    pub fn connection_name_with_account(
        &self,
        connection: &ConnectionRecord,
        manifest_name: Option<&str>,
    ) -> Result<String, StoreError> {
        self.inner.with_read(|conn| {
            Self::connection_name_with_account_on_conn(conn, connection, manifest_name)
        })
    }

    pub(crate) fn connection_name_with_account_on_conn(
        conn: &Connection,
        connection: &ConnectionRecord,
        manifest_name: Option<&str>,
    ) -> rusqlite::Result<String> {
        let name = connection_display_name(&connection.app_key, manifest_name);
        let row = conn
            .query_row(
                "SELECT c.credential_binding,
                        CASE WHEN json_valid(m.manifest_json)
                              AND json_type(m.manifest_json,'$.transport.url')='text'
                             THEN json_extract(m.manifest_json,'$.transport.url') END
                     FROM connections c
                     LEFT JOIN app_manifests m ON m.principal = ?3 AND m.key = c.app_key
                     WHERE c.principal = ?1 AND c.connection_id = ?2",
                [
                    &connection.principal,
                    &connection.connection_id,
                    CATALOG_PRINCIPAL,
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<Vec<u8>>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()?;
        let (binding, url) = row.unwrap_or_default();
        let credential = display_credential(binding);
        let account = credential
            .as_deref()
            .and_then(|reference| credential_account(reference, url.as_deref()));
        Ok(match account {
            Some(account) => format!("{name} ({account})"),
            None => name,
        })
    }
}

/// The adapter servers of the local programs that are still connected, by name.
pub(crate) fn local_servers_in_use(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare(
        "SELECT DISTINCT json_extract(c.transport_config, '$.server') AS name
         FROM connections c JOIN catalog_plugin_installs i
           ON i.connection_id=c.connection_id AND i.key=c.app_key
         WHERE c.status<>'revoked' AND i.package GLOB '@local/*'
           AND CASE WHEN json_valid(c.transport_config)
               THEN json_type(c.transport_config, '$.server')='text' ELSE 0 END
         ORDER BY name",
    )?
    .query_map([], |row| row.get(0))?
    .collect()
}

/// Every adapter server a local connection uses, matched the way adding one
/// refuses `server_already_added`.
fn added_local_servers(conn: &Connection) -> rusqlite::Result<std::collections::BTreeSet<String>> {
    let mut query = conn.prepare(
        "SELECT json_extract(c.transport_config,'$.server') FROM catalog_plugin_installs i
         JOIN connections c ON c.principal=?1 AND c.connection_id=i.connection_id AND c.app_key=i.key
         WHERE i.package GLOB '@local/*' AND json_valid(c.transport_config)
           AND json_type(c.transport_config,'$.server')='text'",
    )?;
    let servers = query
        .query_map([super::catalog_plugins::OWNER], |row| row.get(0))?
        .collect();
    servers
}

fn shared_access_fingerprint(conn: &Connection) -> rusqlite::Result<Option<String>> {
    let shared = super::catalog_plugins::shared_pairs_on_conn(conn)?;
    let mut facts = match catching_up(conn)? {
        Some(paused) => serde_json::json!({"shared": shared, "catching_up": paused}),
        None if shared.is_empty() => serde_json::Value::Null,
        None => serde_json::json!(shared),
    };
    // The Permissions page also lists what a person has to confirm here first.
    let waiting = super::fleet_guard::catching_up::waiting_on_conn(conn, super::now_ms())?;
    if !waiting.access.is_empty() || !waiting.allows.is_empty() {
        let grants: std::collections::BTreeSet<_> = waiting
            .access
            .iter()
            .map(|access| &access.fleet)
            .chain(waiting.allows.iter().map(|(_, fleet, _)| fleet))
            .map(|fleet| (&fleet.grant_id, &fleet.row_key))
            .collect();
        facts = serde_json::json!({"facts": facts, "waiting": grants});
    }
    if facts.is_null() {
        return Ok(None);
    }
    super::jcs_sqlite_hash(&facts).map(Some)
}

/// The Permissions page also lists what counts again once this computer has caught up with the
/// others.
fn catching_up(conn: &Connection) -> rusqlite::Result<Option<serde_json::Value>> {
    let paused = super::fleet_guard::catching_up::catching_up_on_conn(conn, super::now_ms())?;
    if paused.access.is_empty() && paused.allows.is_empty() {
        return Ok(None);
    }
    let access: Vec<_> = paused
        .access
        .iter()
        .map(|access| (&access.agent_id, &access.package, &access.fleet))
        .collect();
    let allows = paused.allows.iter().map(|(allow, ..)| allow);
    let ids: Vec<_> = allows.clone().map(|allow| allow.id()).collect();
    let stopped = super::target_rules::stopped_while_paused_on_conn(conn, "direct", allows)?;
    Ok(Some(
        serde_json::json!({"access": access, "allows": ids, "stopped": stopped}),
    ))
}

fn stopped_rules_fingerprint(conn: &Connection) -> rusqlite::Result<Option<String>> {
    let stopped = super::target_rules::stopped_rules_on_conn(conn, "direct", None)?;
    let shared: Vec<_> = super::fleet_denies::read_on_conn(conn, None)?
        .into_iter()
        .map(|deny| deny.record_digest)
        .collect();
    let allows: Vec<_> = super::fleet_allows::read_on_conn(conn)?
        .iter()
        .map(super::fleet_allows::SharedAllow::id)
        .collect();
    let mut facts = match (stopped.is_empty(), shared.is_empty()) {
        (true, true) if allows.is_empty() => return Ok(None),
        (_, true) => serde_json::json!(stopped),
        (_, false) => serde_json::json!({"stopped": stopped, "shared_denies": shared}),
    };
    if !allows.is_empty() {
        facts = serde_json::json!({"rules": facts, "shared_allows": allows});
    }
    super::jcs_sqlite_hash(&facts).map(Some)
}

fn server_tools_fingerprint(conn: &Connection) -> rusqlite::Result<Option<String>> {
    let mut query = conn.prepare(
        "SELECT a.principal, a.connection_id, a.name, a.status, a.tool_label, a.tool_label_source,
             a.schema_hash, a.tool_annotations_hash, COALESCE(t.off, 0), a.title, a.tool_description
         FROM catalog_actions a JOIN connections c USING(principal,connection_id)
         JOIN app_manifests m ON m.principal=?1 AND m.key=c.app_key
         LEFT JOIN connection_tool_choices t ON t.principal=a.principal
             AND t.connection_id=a.connection_id AND t.action=a.name
         WHERE a.tool_annotations_hash IS NOT NULL AND a.status<>'disabled' AND c.status<>'revoked'
           AND m.status='active' AND json_extract(m.manifest_json,'$.tools')='from_server'
         ORDER BY a.principal, a.connection_id, a.name",
    )?;
    let mut rows = query
        .query_map([CATALOG_PRINCIPAL], |row| {
            let fields = (0..11)
                .map(|index| {
                    if index == 8 {
                        row.get::<_, bool>(index).map(serde_json::Value::Bool)
                    } else {
                        row.get::<_, Option<String>>(index)
                            .map(|field| serde_json::json!(field))
                    }
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(serde_json::Value::Array(fields))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // Include connections with no tool rows: an accepted empty listing changes
    // what the app should show even when the overview and inventory don't move.
    let mut listings = conn.prepare(
        "SELECT c.principal, c.connection_id, c.tool_listing
         FROM connections c JOIN app_manifests m ON m.principal=?1 AND m.key=c.app_key
         WHERE c.status<>'revoked' AND m.status='active'
           AND json_extract(m.manifest_json,'$.tools')='from_server'
         ORDER BY c.principal, c.connection_id",
    )?;
    for listing in listings.query_map([CATALOG_PRINCIPAL], |row| {
        Ok(serde_json::json!([
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ]))
    })? {
        rows.push(listing?);
    }
    (!rows.is_empty())
        .then(|| super::jcs_sqlite_hash(&serde_json::Value::Array(rows)))
        .transpose()
}

// Start with completed listings so an empty result has two known zeroes.
const TOOL_COUNTS_SQL: &str = "
    SELECT c.principal, c.connection_id,
           COUNT(*) FILTER (WHERE a.status='active' AND COALESCE(t.off, 0)=0),
           COUNT(*) FILTER (WHERE a.status='quarantined' AND COALESCE(t.off, 0)=0
               AND a.quarantine_reason IS NOT ?2 AND a.quarantine_reason IS NOT ?3)
    FROM connections c
    JOIN app_manifests m ON m.principal=?1 AND m.key=c.app_key
    LEFT JOIN catalog_actions a ON a.principal=c.principal AND a.connection_id=c.connection_id
         AND a.tool_annotations_hash IS NOT NULL AND a.status<>'disabled'
    LEFT JOIN connection_tool_choices t ON t.principal=a.principal
         AND t.connection_id=a.connection_id AND t.action=a.name
    WHERE c.status<>'revoked' AND c.tool_listing='listed' AND m.status='active'
      AND json_extract(m.manifest_json,'$.tools')='from_server'
    GROUP BY c.principal, c.connection_id";

const TOOL_COUNTS_ARGS: [&str; 3] = [
    CATALOG_PRINCIPAL,
    crate::manifest::CREDENTIAL_TOOL_HOLD,
    crate::targets::SCHEMA_REVIEW_REASON,
];

fn tool_counts(conn: &Connection) -> rusqlite::Result<BTreeMap<(String, String), ToolCounts>> {
    let mut changes = super::catalog_store::latest_tool_list_changes(conn)?;
    let mut statement = conn.prepare(TOOL_COUNTS_SQL)?;
    let rows = statement.query_map(TOOL_COUNTS_ARGS, |row| {
        let key = (row.get(0)?, row.get(1)?);
        let last_change = changes.remove(&key);
        Ok((
            key,
            ToolCounts {
                usable: row.get(2)?,
                held: row.get(3)?,
                last_change,
            },
        ))
    })?;
    rows.collect()
}

fn read_connections(
    conn: &Connection,
    granted: &BTreeMap<String, Scopes>,
) -> rusqlite::Result<Vec<ConnectionRow>> {
    let mut tool_counts = tool_counts(conn)?;
    let mut statement = conn.prepare(
        "SELECT c.connection_id, c.app_key, c.principal, p.package, c.credential_binding, c.status,
            CASE WHEN json_valid(m.manifest_json) THEN
                CASE WHEN json_type(m.manifest_json,'$.name')='text' THEN json_extract(m.manifest_json,'$.name') END
            END,
            CASE WHEN p.package IS NOT NULL AND json_valid(m.manifest_json) THEN
                CASE WHEN json_extract(m.manifest_json,'$.tools')='from_server'
                      AND json_type(m.manifest_json,'$.transport.url')='text'
                     THEN json_extract(m.manifest_json,'$.transport.url') END
            END,
            CASE WHEN json_valid(m.manifest_json) THEN json_extract(m.manifest_json,'$.transport.kind') END,
            c.transport_config, c.health_state, p.oauth_scopes
         FROM connections c
         LEFT JOIN catalog_plugin_installs p ON c.principal = 'direct'
             AND p.connection_id = c.connection_id AND p.key = c.app_key
         LEFT JOIN app_manifests m ON m.principal = ?1 AND m.key = c.app_key
         WHERE NOT EXISTS (SELECT 1 FROM github_app_handle h
             WHERE h.connection_principal = c.principal AND h.connection_id = c.connection_id)
           -- What a removed bot leaves behind for the audit trail.
           AND NOT (c.connection_id GLOB 'github-handle-*' AND c.status = 'disabled')
           -- A search connection that ended with its key, or that the person
           -- removed before storing the key again. It names the same vault record
           -- as the working one, and an app would call that key switched off.
           AND NOT (c.status = 'revoked' AND EXISTS (
               SELECT 1 FROM web_search_auto_connections a
               WHERE a.principal = c.principal AND a.connection_id = c.connection_id
                 AND (a.ended_reason IN ('key_removed', 'legacy_key_removed') OR EXISTS (
                   SELECT 1 FROM web_search_auto_connections later
                   WHERE later.principal = a.principal AND later.provider = a.provider
                     AND later.credential_id = a.credential_id
                     AND later.revoked_at_ms IS NULL))))
         ORDER BY c.principal, c.connection_id",
    )?;
    let rows = statement.query_map([CATALOG_PRINCIPAL], |row| {
        let credential = display_credential(row.get(4)?);
        let url: Option<String> = row.get(7)?;
        let account = credential
            .as_deref()
            .and_then(|reference| credential_account(reference, url.as_deref()))
            .map(str::to_owned);
        let app_key: String = row.get(1)?;
        let name: Option<String> = row.get(6)?;
        let name = connection_display_name(&app_key, name.as_deref());
        let plugin: Option<String> = row.get(3)?;
        let origin = plugin
            .as_deref()
            .filter(|package| super::catalog_plugins::is_local_plugin(package))
            .map(|_| "added");
        let state: String = row.get(5)?;
        let problem = (state == "degraded")
            .then(|| row.get::<_, String>(10))
            .transpose()?
            .and_then(|health| health_problem(&health));
        let kind: Option<String> = row.get(8)?;
        let key: (String, String) = (row.get(2)?, row.get(0)?);
        let mut local = None;
        if origin.is_some() && kind.as_deref() == Some("mcp_stdio") {
            let config: String = row.get(9)?;
            local = local_server_facts(&config, &row.get::<_, String>(10)?, &state);
            if let Some(local) = &mut local {
                local.change =
                    super::catalog_plugins::change_on_conn(conn, (&key.0, &key.1), &config)?;
            }
        }
        let tools = tool_counts.remove(&key);
        let access = plugin
            .as_ref()
            .map(|_| super::access_requests::facts_on_conn(conn, &key.1, credential.as_deref()))
            .transpose()?
            .flatten();
        let declared = super::catalog_plugins::map_scopes(row.get(11)?)?;
        let missing_scopes = credential
            .as_ref()
            .and_then(|id| granted.get(id))
            .map(|granted| split_scopes(&declared, granted).1)
            .filter(|missing| !missing.is_empty());
        let missing_access = missing_scopes.as_ref().map(|missing| {
            let provider = credential.as_deref().and_then(credential_provider);
            missing
                .iter()
                .map(|scope| MissingAccess {
                    scope: scope.clone(),
                    label: scope_label(provider, scope),
                })
                .collect()
        });
        let purpose = (app_key == "github")
            .then(|| crate::github_watch::connection_purpose(&key.0, &key.1))
            .flatten();
        Ok(ConnectionRow {
            connection_id: key.1,
            app_key,
            name,
            purpose,
            owner: key.0,
            plugin,
            url,
            origin,
            credential,
            account,
            state,
            problem: problem.map(|problem| ProblemRow {
                code: problem.code(),
                text: problem.text(),
            }),
            causes: problem
                .and_then(|problem| problem.why(None).cause())
                .map(Causes::from),
            enabled_for: None,
            tools,
            local,
            access,
            missing_scopes,
            missing_access,
        })
    })?;
    rows.collect()
}

/// The problem that a connection's stored health names.
fn health_problem(health_state: &str) -> Option<ConnectProblem> {
    let health: serde_json::Value = serde_json::from_str(health_state).ok()?;
    ConnectProblem::from_code(health["problem"].as_str()?)
}

fn display_credential(binding: Option<Vec<u8>>) -> Option<String> {
    binding.and_then(|binding| match decode_connection_binding(&binding) {
        Ok(ConnectionCredentialBinding::Reference(id)) => Some(id),
        // Legacy/invalid binding bytes are not a vault reference and must
        // not be exposed, including for a revoked connection.
        Err(_) => None,
    })
}

/// The vault provider that a credential reference names.
fn credential_provider(reference: &str) -> Option<&str> {
    reference.split(':').nth(1)
}

/// The account a credential reference names, for a person to read.
fn credential_account<'a>(reference: &'a str, url: Option<&str>) -> Option<&'a str> {
    // Decoding has already checked the vault reference grammar, including
    // that only OAuth and API key references can have a third segment.
    let mut parts = reference.split(':').skip(1);
    let (service, label) = (parts.next()?, parts.next()?);
    let names_server = matches!(service, "mcp" | "mcp-remote")
        && url.is_some_and(|url| label_names_server(label, url));
    (!names_server).then_some(label)
}

/// Whether a label only repeats the server's address. When the person names no
/// account, the vault labels an MCP sign-in with the host, and the app labels a
/// sign-in or header key with the host and the first eight digits of the
/// address hash. Neither says whose account it is.
fn label_names_server(label: &str, url: &str) -> bool {
    let hash = crate::jcs::sha256_hex(url.as_bytes());
    if label.ends_with(&format!("-{}", &hash[..8])) {
        return true;
    }
    let Some(host) = reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
    else {
        return false;
    };
    let host = host.replace(
        |ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '_' | '-'),
        "-",
    );
    label.eq_ignore_ascii_case(&host)
}

pub fn connection_display_name(app_key: &str, manifest_name: Option<&str>) -> String {
    manifest_name
        .and_then(|name| bounded_label(name, 200))
        .or_else(|| bounded_label(app_key, 200))
        .unwrap_or_else(|| "Unknown connection".into())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_made_from_the_server_address_is_no_account() {
        const URL: &str = "https://mcp.linear.app/mcp";
        for (reference, url, account) in [
            ("oauth:mcp:mcp.linear.app", Some(URL), None),
            ("oauth:mcp:mcp.linear.app-fb39103c", Some(URL), None),
            ("apikey:mcp-remote:mcp.linear.app-fb39103c", Some(URL), None),
            ("oauth:mcp:---1-", Some("http://[::1]:8080/mcp"), None),
            ("oauth:mcp:work", Some(URL), Some("work")),
            // Another server's address, or none to compare with, proves nothing.
            (
                "oauth:mcp:mcp.notion.com",
                Some(URL),
                Some("mcp.notion.com"),
            ),
            ("oauth:mcp:mcp.linear.app", None, Some("mcp.linear.app")),
            // Only the general MCP services are labelled by address.
            (
                "apikey:exa:mcp.linear.app",
                Some(URL),
                Some("mcp.linear.app"),
            ),
            ("oauth:linear", Some(URL), None),
        ] {
            assert_eq!(credential_account(reference, url), account, "{reference}");
        }
    }

    #[test]
    fn tool_counts_seek_actions_and_choices_by_connection() {
        let scratch = crate::test_scratch::Scratch::database("overview-tool-counts");
        let descriptor = super::super::plexus_store_descriptor(scratch.to_string_lossy());
        let store = crate::test_scratch::open_store(&descriptor).unwrap();
        let plan = store
            .inner
            .with_read(|conn| {
                let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {TOOL_COUNTS_SQL}"))?;
                let rows = query.query_map(TOOL_COUNTS_ARGS, |row| row.get::<_, String>(3))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        println!("{}", plan.join("\n"));
        assert!(plan.iter().any(|line| line.contains("SEARCH a USING INDEX sqlite_autoindex_catalog_actions_1 (principal=? AND connection_id=?)")), "{plan:?}");
        assert!(plan.iter().any(|line| line.contains("SEARCH t USING INDEX sqlite_autoindex_connection_tool_choices_1 (principal=? AND connection_id=? AND action=?)")), "{plan:?}");
    }
}
