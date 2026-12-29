use super::*;
use crate::label_journal::Narrowing;
use crate::manifest::{ingest_added_local_value, ingest_value, transport_url_is_acceptable};
use crate::mcp_route::{LocalServerEntry, LocalServerSettings};
use crate::storage::catalog_store::release_tools_of_returned_program;
use crate::storage::history_reports::{self, Press, PressBy, RuleNames};
use serde_json::json;

pub fn is_local_plugin(package: &str) -> bool {
    package.starts_with("@local/")
}

fn valid_added_name(name: &str) -> bool {
    name.chars().count() <= 64
        && crate::text::bounded_label(name, 64).as_deref() == Some(name.trim())
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

const ADDED_NAME_REFUSAL: &str = "name must contain 1 to 64 plain text characters";

pub enum McpAuth<'a> {
    None,
    Oauth,
    Key { header_name: &'a str },
}

/// A checked server address and manifest, without the key that the store assigns.
pub struct AddedMcpManifest(IngestedManifest);

impl AddedMcpManifest {
    pub fn new(name: &str, url: &str, auth: McpAuth<'_>) -> Result<Self, &'static str> {
        if !valid_added_name(name) {
            return Err(ADDED_NAME_REFUSAL);
        }
        if url.len() > 2048 {
            return Err("url must be at most 2048 bytes");
        }
        // Check the literal authority as well as the parsed URL. An empty
        // userinfo marker is lost by the parser, as are some malformed slashes.
        let authority = url
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
        if authority.is_none_or(|a| a.is_empty() || a.contains('@'))
            || url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            || !transport_url_is_acceptable(url)
        {
            return Err("url must use HTTPS or loopback HTTP, with no userinfo or fragment");
        }
        let parsed = reqwest::Url::parse(url).map_err(|_| "invalid url")?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err("url must not contain userinfo or a fragment");
        }
        let header = |role, key, prefix| {
            json!([{
                "ref_role":role,"placement":"header","key":key,"prefix":prefix,"required":true
            }])
        };
        let (auth, bindings) = match auth {
            McpAuth::None => (json!({"mode":"none"}), json!([])),
            McpAuth::Oauth => (
                json!({"mode":"oauth","oauth":{"profile_id":"mcp"}}),
                header("access_token", "Authorization", "Bearer "),
            ),
            McpAuth::Key { header_name } => {
                if reqwest::header::HeaderName::from_bytes(header_name.as_bytes()).is_err() {
                    return Err("header_name must be an HTTP header token");
                }
                (
                    json!({"mode":"api_key"}),
                    header("api_key", header_name, ""),
                )
            }
        };
        ingest_value(json!({
            "schema_version":1,"key":"added__server","name":name,"tier":"S2",
            "description":"Remote MCP server added by the operator.","reuse_path":"mcp_direct",
            "reuse_rationale":"Connect to the address supplied by the operator.",
            "transport":{"kind":"mcp_remote","url":url},"auth":auth,
            "credential_bindings":bindings,"tools":"from_server","actions_baseline":[],
            "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
            "defaults":{"ask_first_risk":["write","destructive"]},"availability":"ga",
        }))
        .map(Self)
        .map_err(|_| "invalid MCP connector settings")
    }

    pub fn name(&self) -> &str {
        &self.0.manifest.name
    }

    pub fn url(&self) -> &str {
        &self.0.manifest.transport.url
    }
}

/// The end of the vault's name for the key of the server at `url`, as the
/// desktop app makes it: the first 55 characters of the host, with `-` for
/// everything but ASCII letters, digits, dots, underscores and hyphens, then `-`
/// and the first 8 lowercase hex digits of the SHA-256 of the address as written.
/// The digits alone don't tie a key to its server: another address with the same
/// ones can be found within minutes.
pub fn mcp_remote_key_label(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host: String = parsed
        .host_str()?
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(55)
        .collect();
    let digest = crate::jcs::sha256_hex(url.as_bytes());
    Some(format!("{host}-{}", digest.get(..8)?))
}

pub enum AddMcpOutcome {
    Duplicate(String),
    Added(CatalogPluginApply),
}

/// The manifest for a program on this computer that the person added: tools
/// come from the local MCP adapter's server named in the manifest.
pub struct AddedLocalMcpManifest(IngestedManifest);

impl AddedLocalMcpManifest {
    pub fn new(name: &str, server: &str) -> Result<Self, &'static str> {
        if !valid_added_name(name) {
            return Err(ADDED_NAME_REFUSAL);
        }
        if !crate::manifest::valid_local_server_name(server) {
            return Err("server must be lowercase words of letters and digits joined by single hyphens, at most 64 characters");
        }
        ingest_added_local_value(json!({
            "schema_version":1,"key":"added__server","name":name,"tier":"S2",
            "description":"Program on this computer added by the operator.","reuse_path":"mcp_direct",
            "reuse_rationale":"Run the program the operator approved in the local MCP adapter's settings.",
            "transport":{"kind":"mcp_stdio","server":server},"auth":{"mode":"none"},
            "credential_bindings":[],"tools":"from_server","actions_baseline":[],
            "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
            "defaults":{"ask_first_risk":["write","destructive"]},"availability":"ga",
        }))
        .map(Self)
        .map_err(|_| "invalid local MCP connector settings")
    }

    pub fn name(&self) -> &str {
        &self.0.manifest.name
    }

    pub fn server(&self) -> &str {
        &self.0.manifest.transport.server
    }
}

pub enum AddLocalMcpOutcome {
    /// A connection already uses this adapter server.
    Duplicate(String),
    /// Another added server already holds the `@local/plugin-<server>` package.
    NameInUse(String),
    /// The entry read from the adapter is not the one the person reviewed.
    ServerChanged,
    Added(CatalogPluginApply),
}

/// What a local server's connection records about the adapter's settings
/// entry. The entry's environment is never kept.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalServerRecord {
    pub server: String,
    pub command: String,
    pub args: Vec<String>,
    /// The digest of the adapter's entry when it was last read.
    pub server_digest: String,
    /// The digest the person last reviewed: the one they added the server
    /// at, then the one of each changed program that they accepted.
    pub reviewed_digest: String,
}

impl LocalServerRecord {
    /// Whether the entry last read is the one the person reviewed.
    pub fn reviewed(&self) -> bool {
        self.server_digest == self.reviewed_digest
    }

    pub(crate) fn tool_listing_address(&self) -> String {
        format!(
            "mcp_stdio:{}#{}@{}",
            self.server, self.server_digest, self.reviewed_digest
        )
    }
}

/// Whether a connection is a local server, and if so what it records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalServer {
    /// Not a local server: no connection, a catalog plugin, or a remote
    /// server the person added.
    NotLocal,
    /// A local server whose record is missing or cannot be read. Grants and
    /// loading it are refused.
    Unreadable,
    Record(LocalServerRecord),
}

/// What reading the adapter's entry again did to a local connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEntryObservation {
    /// The connection is gone or is not a local server.
    Missing,
    Unchanged,
    /// The digest changed: every tool is held again for review.
    Changed,
    /// The digest changed back to the reviewed one: each tool that was in use
    /// with it is active again.
    Restored,
}

pub struct AddedMcpTarget {
    pub name: String,
    pub install: Install,
}

/// A removal is kept the way a built-in connection keeps its decision: as the
/// revocation of a grant that never existed. The journal beside the database
/// then replays it into a restored older store. The creation time tells the
/// removed server from one that is added again later, which can get its id.
fn removal_id(connection_id: &str, created_at_ms: i64) -> String {
    format!("lg_added-server:{created_at_ms}:{connection_id}")
}

/// The added servers that are here although the person removed them. Only a
/// restored older store has any.
fn removed_before_on_conn(conn: &Connection) -> rusqlite::Result<Vec<Install>> {
    let mut removed = Vec::new();
    for install in installs_on_conn(conn)? {
        if !is_local_plugin(&install.package) {
            continue;
        }
        let Some(created_at_ms) = created_at_on_conn(conn, &install.connection_id)? else {
            continue;
        };
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
            (OWNER, removal_id(&install.connection_id, created_at_ms)),
            |row| row.get(0),
        )? {
            removed.push(install);
        }
    }
    Ok(removed)
}

fn created_at_on_conn(conn: &Connection, connection_id: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT created_at_ms FROM connections WHERE principal=?1 AND connection_id=?2",
        (OWNER, connection_id),
        |row| row.get(0),
    )
    .optional()
}

fn duplicate_on_conn(conn: &Connection, url: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT i.connection_id FROM catalog_plugin_installs i
         JOIN app_manifests m ON m.principal=?1 AND m.key=i.key AND m.plugin_package=i.package
         JOIN connections c ON c.principal=?2 AND c.connection_id=i.connection_id AND c.app_key=i.key
         WHERE i.package GLOB '@local/*' AND json_extract(m.manifest_json,'$.transport.url')=?3",
        (CATALOG_PRINCIPAL, OWNER, url),
        |r| r.get(0),
    ).optional()
}

fn local_conflict_on_conn(
    conn: &Connection,
    server: &str,
) -> rusqlite::Result<Option<AddLocalMcpOutcome>> {
    let duplicate: Option<String> = conn
        .query_row(
            "SELECT i.connection_id FROM catalog_plugin_installs i
             JOIN connections c ON c.principal=?1 AND c.connection_id=i.connection_id AND c.app_key=i.key
             WHERE i.package GLOB '@local/*' AND json_valid(c.transport_config)
               AND json_extract(c.transport_config,'$.server')=?2",
            (OWNER, server),
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = duplicate {
        return Ok(Some(AddLocalMcpOutcome::Duplicate(id)));
    }
    Ok(
        install_for_package(conn, &format!("@local/plugin-{server}"))?
            .map(|install| AddLocalMcpOutcome::NameInUse(install.connection_id)),
    )
}

/// Only a connection installed as an `@local/` package can be a local
/// server. It is one when its manifest names `mcp_stdio` or it carries a
/// transport record; a remote server the person added has neither.
pub(super) fn local_server_on_conn(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
) -> rusqlite::Result<LocalServer> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT c.transport_config,
                CASE WHEN json_valid(m.manifest_json) THEN json_extract(m.manifest_json,'$.transport.kind') END
             FROM connections c
             JOIN catalog_plugin_installs i ON i.connection_id=c.connection_id AND i.key=c.app_key
             LEFT JOIN app_manifests m ON m.principal=?3 AND m.key=c.app_key
             WHERE c.principal=?1 AND c.connection_id=?2 AND c.status<>'revoked'
               AND i.package GLOB '@local/*'",
            (principal, connection_id, CATALOG_PRINCIPAL),
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((raw, kind)) = row else {
        return Ok(LocalServer::NotLocal);
    };
    if kind.as_deref() != Some("mcp_stdio") && raw.trim() == "{}" {
        return Ok(LocalServer::NotLocal);
    }
    Ok(serde_json::from_str(&raw).map_or(LocalServer::Unreadable, LocalServer::Record))
}

fn record_for(entry: &LocalServerEntry, reviewed_digest: &str) -> LocalServerRecord {
    LocalServerRecord {
        server: entry.server.clone(),
        command: entry.command.clone(),
        args: entry.args.clone(),
        server_digest: entry.server_digest.clone(),
        reviewed_digest: reviewed_digest.to_owned(),
    }
}

fn encode_record(record: &LocalServerRecord) -> rusqlite::Result<String> {
    serde_json::to_string(record)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
}

/// The connection key for a local server. The package is fixed by the
/// adapter's server name; the key and connection id take a numeric suffix
/// when a removed connection's id is still in the audit history.
fn choose_local_key(
    conn: &Connection,
    server: &str,
    audited: &AuditedIds,
) -> rusqlite::Result<String> {
    let stem = local_key_stem(server);
    for suffix in 1_u64.. {
        let key = if suffix == 1 {
            stem.clone()
        } else {
            format!("{stem}{suffix}")
        };
        let id = format!("plugin-{key}");
        let taken: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM app_manifests WHERE key=?1)
                 OR EXISTS(SELECT 1 FROM connections WHERE connection_id=?2 OR app_key=?1)
                 OR EXISTS(SELECT 1 FROM catalog_plugin_installs WHERE key=?1)",
            (&key, &id),
            |r| r.get(0),
        )?;
        if !taken && !audited.contains(conn, &id)? {
            return Ok(key);
        }
    }
    Err(rusqlite::Error::InvalidQuery)
}

fn local_key_stem(server: &str) -> String {
    format!("added__{}", server.replace('-', "_"))
}

/// The connection ids with one name's stem that the audit history knows. They
/// are read before the write that adds the server, and the write reads only
/// the rows added since.
struct AuditedIds {
    ids: BTreeSet<String>,
    last_row: i64,
}

/// The `+` keeps SQLite from choosing the owner's index, which would read all
/// of the owner's rows instead of the few new ones.
const AUDITED_SINCE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM audit_journal
     WHERE journal_id>?1 AND +principal=?2 AND connection_id=?3)";

/// Every added server's id begins like the second pattern. It says nothing new
/// about the ids, but SQLite uses the index `idx_audit_added_servers` only for
/// a query that repeats the index's own condition. The history can have
/// millions of rows, and hardly any of them are in that index.
const AUDITED_IDS_SQL: &str = "SELECT DISTINCT connection_id FROM audit_journal
     WHERE principal=?1 AND connection_id GLOB ?2 AND connection_id GLOB 'plugin-added__*'";

impl AuditedIds {
    fn read(store: &PlexusStore, key_stem: &str) -> Result<Self, StoreError> {
        store.inner.with_read(|conn| {
            let last_row = conn.query_row(
                "SELECT COALESCE(MAX(journal_id),0) FROM audit_journal",
                [],
                |row| row.get(0),
            )?;
            // A stem holds only letters, digits and underscores.
            let ids = conn
                .prepare(AUDITED_IDS_SQL)?
                .query_map((OWNER, format!("plugin-{key_stem}*")), |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Self { ids, last_row })
        })
    }

    fn contains(&self, conn: &Connection, id: &str) -> rusqlite::Result<bool> {
        if self.ids.contains(id) {
            return Ok(true);
        }
        conn.query_row(AUDITED_SINCE_SQL, (self.last_row, OWNER, id), |row| {
            row.get(0)
        })
    }
}

fn stem(name: &str) -> String {
    // The tool-provider tag codec translates package hyphens to underscores.
    // Alphanumeric slugs spell the local package and capability the same way.
    let stem: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(40)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match stem.as_bytes().first() {
        None => "server".into(),
        Some(b'0'..=b'9') => format!("server{stem}"),
        Some(_) => stem,
    }
}

fn choose_key(
    conn: &Connection,
    name: &str,
    audited: &AuditedIds,
    tag_for_package: impl Fn(&str) -> Option<String>,
) -> rusqlite::Result<(String, String, String)> {
    let stem = stem(name);
    for suffix in 1_u64.. {
        let slug = if suffix == 1 {
            stem.clone()
        } else {
            format!("{stem}{suffix}")
        };
        let key = format!("added__{slug}");
        let package = format!("@local/plugin-{slug}");
        let tag = tag_for_package(&package).ok_or(rusqlite::Error::InvalidQuery)?;
        let id = format!("plugin-{key}");
        let taken: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM app_manifests WHERE key=?1)
                 OR EXISTS(SELECT 1 FROM connections WHERE connection_id=?2 OR app_key=?1)
                 OR EXISTS(SELECT 1 FROM catalog_plugin_installs WHERE package=?3 OR capability_tag=?4)",
            (&key, &id, &package, &tag),
            |r| r.get(0),
        )?;
        if !taken && !audited.contains(conn, &id)? {
            return Ok((key, package, tag));
        }
    }
    Err(rusqlite::Error::InvalidQuery)
}

/// Who may use a server from the start. With `by`, a person picked them on a
/// page, and the history hears about it.
pub struct PagePicks {
    pub picks: InstallPicks,
    pub by: Option<PressBy>,
}

impl From<InstallPicks> for PagePicks {
    fn from(picks: InstallPicks) -> Self {
        Self { picks, by: None }
    }
}

/// Queue the press that added a server and picked these Fonsos for it.
fn report_picks_on_conn(
    conn: &Connection,
    package: &str,
    pairs: &PairInstances,
    by: PressBy,
    now: i64,
) -> rusqlite::Result<bool> {
    let Some(install) = install_for_package(conn, package)? else {
        return Ok(false);
    };
    let agents = pairs.keys().map(|(_, agent)| agent.as_str());
    report_access_on_conn(conn, &install, agents, Press::ServerAdded, by, now)
}

impl PlexusStore {
    pub fn added_mcp_duplicate(&self, url: &str) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| duplicate_on_conn(conn, url))
    }

    /// The connection that already uses this adapter server, or the one that
    /// holds its `@local/plugin-<server>` package, checked before the adapter
    /// is asked anything.
    pub fn added_local_mcp_conflict(
        &self,
        server: &str,
    ) -> Result<Option<AddLocalMcpOutcome>, StoreError> {
        self.inner
            .with_read(|conn| local_conflict_on_conn(conn, server))
    }

    /// Whether a connection is a local server, and what it records.
    pub fn local_server(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<LocalServer, StoreError> {
        self.inner
            .with_read(|conn| local_server_on_conn(conn, principal, connection_id))
    }

    /// The connection id installed as `package` and whether it is a local
    /// server, or `None` when the package is not installed.
    pub fn local_server_for_package(
        &self,
        package: &str,
    ) -> Result<Option<(String, LocalServer)>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(install) = install_for_package(conn, package)? else {
                return Ok(None);
            };
            let local = local_server_on_conn(conn, OWNER, &install.connection_id)?;
            Ok(Some((install.connection_id, local)))
        })
    }

    /// Hold every tool of a local connection and mark it degraded with
    /// `start_error`, when the program can no longer be shown to be the one
    /// the person reviewed.
    pub fn hold_local_server(
        &self,
        principal: &str,
        connection_id: &str,
        start_error: &str,
    ) -> Result<bool, StoreError> {
        self.hold_local_server_inner(principal, connection_id, start_error, None)
    }

    pub(crate) fn hold_local_server_after_failed_listing(
        &self,
        principal: &str,
        connection_id: &str,
        address: &str,
        start_error: &str,
    ) -> Result<bool, StoreError> {
        self.hold_local_server_inner(principal, connection_id, start_error, Some(address))
    }

    fn hold_local_server_inner(
        &self,
        principal: &str,
        connection_id: &str,
        start_error: &str,
        failed_listing_address: Option<&str>,
    ) -> Result<bool, StoreError> {
        let health =
            json!({"reason": "catalog_refresh_failed", "start_error": start_error}).to_string();
        self.inner.with_overview_write(|conn| {
            if !matches!(
                local_server_on_conn(conn, principal, connection_id)?,
                LocalServer::Record(_) | LocalServer::Unreadable
            ) {
                return Ok(false);
            }
            if failed_listing_address.is_some()
                && crate::storage::catalog_store::listing_address(conn, principal, connection_id)?
                    .as_deref().ok() != failed_listing_address
            {
                return Ok(false);
            }
            let now = now_ms();
            hold_tools_for_url_change(conn, principal, connection_id, now)?;
            super::invalidate_plugin_reservations(conn, connection_id)?;
            conn.execute(
                "UPDATE connections SET status='degraded', health_state=?1,
                    generation=generation+1, updated_at_ms=?2,
                    tool_listing=CASE WHEN ?5 AND tool_listing='pending' THEN 'failed' ELSE tool_listing END
                 WHERE principal=?3 AND connection_id=?4 AND status<>'revoked'",
                (&health, now, principal, connection_id, failed_listing_address.is_some()),
            )?;
            Ok(true)
        })
    }

    /// Record the adapter's current entry for a local connection. When its
    /// digest differs from the recorded one, the program the person reviewed
    /// has changed: every tool is held again, open reservations are dropped,
    /// and tool approvals for the old digest no longer match. When the entry
    /// is the reviewed one again, the tools that were in use with it are active
    /// again.
    pub fn observe_local_server_entry(
        &self,
        principal: &str,
        connection_id: &str,
        settings: &LocalServerSettings,
    ) -> Result<LocalEntryObservation, StoreError> {
        let entry = settings.entry();
        self.inner.with_overview_write(|conn| {
            let LocalServer::Record(recorded) =
                local_server_on_conn(conn, principal, connection_id)?
            else {
                return Ok(LocalEntryObservation::Missing);
            };
            if recorded.server != entry.server {
                return Ok(LocalEntryObservation::Missing);
            }
            let next = record_for(entry, &recorded.reviewed_digest);
            local_reviews::follow_entry(conn, (principal, connection_id), &recorded, settings)?;
            if recorded == next {
                return Ok(LocalEntryObservation::Unchanged);
            }
            let now = now_ms();
            conn.execute(
                "UPDATE connections SET transport_config=?1, generation=generation+1, updated_at_ms=?2
                 WHERE principal=?3 AND connection_id=?4",
                (encode_record(&next)?, now, principal, connection_id),
            )?;
            if recorded.server_digest == entry.server_digest {
                return Ok(LocalEntryObservation::Unchanged);
            }
            conn.execute(
                "UPDATE connections SET tool_listing='pending' WHERE principal=?1 AND connection_id=?2",
                (principal, connection_id),
            )?;
            hold_tools_for_url_change(conn, principal, connection_id, now)?;
            super::invalidate_plugin_reservations(conn, connection_id)?;
            if next.reviewed() {
                release_tools_of_returned_program(
                    conn,
                    principal,
                    connection_id,
                    &next.reviewed_digest,
                )?;
                return Ok(LocalEntryObservation::Restored);
            }
            Ok(LocalEntryObservation::Changed)
        })
    }

    /// Add a local server at `reviewed_digest`, the digest the person
    /// reviewed. `settings` is the adapter's entry as the caller last read it;
    /// it must have that digest, checked in the same write that adds it.
    pub fn add_local_mcp(
        &self,
        manifest: AddedLocalMcpManifest,
        settings: &LocalServerSettings,
        reviewed_digest: &str,
        picks: impl Into<PagePicks>,
        tag_for_package: impl Fn(&str) -> Option<String>,
    ) -> Result<AddLocalMcpOutcome, StoreError> {
        let entry = settings.entry();
        if entry.server != manifest.server() {
            return Err(StoreError::Backend(
                "local server entry names another server".into(),
            ));
        }
        let audited = AuditedIds::read(self, &local_key_stem(manifest.server()))?;
        let PagePicks { picks, by } = picks.into();
        let mut reported = false;
        let outcome = self.plugin_write(true, |conn| {
            if entry.server_digest != reviewed_digest {
                return Ok(AddLocalMcpOutcome::ServerChanged);
            }
            let encoded = encode_record(&record_for(entry, reviewed_digest))?;
            if let Some(conflict) = local_conflict_on_conn(conn, manifest.server())? {
                return Ok(conflict);
            }
            let package = format!("@local/plugin-{}", manifest.server());
            let tag = tag_for_package(&package).ok_or(rusqlite::Error::InvalidQuery)?;
            let key = choose_local_key(conn, manifest.server(), &audited)?;
            let mut document = manifest.0.json;
            document["key"] = json!(key);
            let manifest = ingest_added_local_value(document)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
            let capability = PluginCapability {
                tag,
                title: manifest.manifest.name.clone(),
                summary: "Provides tools from a program on this computer added by the operator.".into(),
                guide: "This MCP server is a program on this computer that the operator added. Tools and their descriptions come from the program.".into(),
            };
            let local = ReviewedPlugin {
                package,
                version: "1.0.0".into(),
                manifest_sha256: manifest.content_hash.clone(),
                archive_sha256: String::new(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            };
            let id = install_on_conn(conn, &picks.review_id, &local, None)?
                .ok_or(rusqlite::Error::InvalidQuery)?;
            set_capability_on_conn(conn, &local.package, Some(&capability))?;
            conn.execute(
                "UPDATE connections SET transport_config=?1 WHERE principal=?2 AND connection_id=?3",
                (&encoded, OWNER, &id),
            )?;
            local_reviews::remember_added(conn, (OWNER, &id), settings)?;
            let key = &local.manifest.manifest.key;
            let now = now_ms();
            if !picks.agent_ids.is_empty() {
                let journal = JournalIds::read(self)?;
                let guard = Guard { conn, journal: &journal };
                let served = Served::new(&local.manifest.manifest).ok_or(rusqlite::Error::InvalidQuery)?;
                let mut plan = GrantPlan::new(&id, Grants::read(conn, &id, false)?);
                for agent in &picks.agent_ids {
                    plan.pair(&guard, &served, now, Source::InstallReview(&picks.review_id), agent)?;
                }
                plan.mint(conn, key)?;
            }
            append_audit_on_conn(conn, &AuditRecord::ceremony(OWNER, Some(key), Some(&id),
                "add_mcp", "read", None), None, None, None, None)?;
            let after = current_pairs(conn, [&local.package], now)?;
            if let Some(by) = by {
                reported = report_picks_on_conn(conn, &local.package, &after, by, now)?;
            }
            let names = labels_on_conn(conn, [&local.package])?;
            Ok(AddLocalMcpOutcome::Added(CatalogPluginApply {
                changed_connections: vec![id],
                pair_changes: pair_changes(&PairInstances::new(), &after, &names),
                skill_agents: BTreeSet::new(),
            }))
        })?;
        self.wake_history_reports(reported);
        Ok(outcome)
    }

    pub fn add_mcp(
        &self,
        manifest: AddedMcpManifest,
        key_id: Option<&str>,
        picks: impl Into<PagePicks>,
        tag_for_package: impl Fn(&str) -> Option<String>,
    ) -> Result<AddMcpOutcome, StoreError> {
        if (manifest.0.manifest.auth.mode == AuthMode::ApiKey) != key_id.is_some() {
            return Err(StoreError::Backend(
                "MCP key auth requires exactly one key reference".into(),
            ));
        }
        let binding = key_id
            .map(encode_reference_binding)
            .transpose()
            .map_err(StoreError::Backend)?;
        let audited = AuditedIds::read(self, &format!("added__{}", stem(manifest.name())))?;
        let PagePicks { picks, by } = picks.into();
        let mut reported = false;
        let outcome = self.plugin_write(true, |conn| {
            if let Some(id) = duplicate_on_conn(conn, manifest.url())? {
                return Ok(AddMcpOutcome::Duplicate(id));
            }
            let (key, package, tag) = choose_key(conn, manifest.name(), &audited, tag_for_package)?;
            let mut document = manifest.0.json;
            document["key"] = json!(key);
            let manifest = ingest_value(document)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
            let capability = PluginCapability {
                tag,
                title: manifest.manifest.name.clone(),
                summary: "Provides tools from an MCP server added by the operator.".into(),
                guide: "This MCP server was added by the operator. Tools and their descriptions come from the server.".into(),
            };
            let local = ReviewedPlugin {
                package,
                version: "1.0.0".into(),
                manifest_sha256: manifest.content_hash.clone(),
                archive_sha256: String::new(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            };
            let id = install_on_conn(conn, &picks.review_id, &local, None)?
                .ok_or(rusqlite::Error::InvalidQuery)?;
            set_capability_on_conn(conn, &local.package, Some(&capability))?;
            let now = now_ms();
            if let Some(binding) = binding {
                conn.execute(
                    "UPDATE connections SET status='active', credential_binding=?1
                     WHERE principal=?2 AND connection_id=?3",
                    (binding, OWNER, &id),
                )?;
                conn.execute("UPDATE catalog_plugin_installs SET credential_id=?1 WHERE package=?2",
                    (key_id, &local.package))?;
            }
            if !picks.agent_ids.is_empty() {
                let journal = JournalIds::read(self)?;
                let guard = Guard { conn, journal: &journal };
                let served = Served::new(&local.manifest.manifest).ok_or(rusqlite::Error::InvalidQuery)?;
                let mut plan = GrantPlan::new(&id, Grants::read(conn, &id, false)?);
                for agent in &picks.agent_ids {
                    plan.pair(&guard, &served, now, Source::InstallReview(&picks.review_id), agent)?;
                }
                plan.mint(conn, &key)?;
            }
            append_audit_on_conn(conn, &AuditRecord::ceremony(OWNER, Some(&key), Some(&id),
                "add_mcp", "read", None), None, None, None, None)?;
            let after = current_pairs(conn, [&local.package], now)?;
            if let Some(by) = by {
                reported = report_picks_on_conn(conn, &local.package, &after, by, now)?;
            }
            let names = labels_on_conn(conn, [&local.package])?;
            Ok(AddMcpOutcome::Added(CatalogPluginApply {
                changed_connections: vec![id],
                pair_changes: pair_changes(&PairInstances::new(), &after, &names),
                skill_agents: BTreeSet::new(),
            }))
        })?;
        self.wake_history_reports(reported);
        Ok(outcome)
    }

    pub fn added_mcp_target(&self, id: &str) -> Result<Option<AddedMcpTarget>, StoreError> {
        self.inner.with_read(|conn| {
            let install = conn.query_row(
                &format!("SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs i
                 WHERE i.connection_id=?1 AND i.package GLOB '@local/*'
                   AND EXISTS (SELECT 1 FROM connections c
                       WHERE c.principal=?2 AND c.connection_id=i.connection_id AND c.app_key=i.key)"),
                (id, OWNER), map_install,
            ).optional()?;
            install.map(|install| Ok(AddedMcpTarget {
                name: installed_manifest(conn, &install)?.name,
                install,
            })).transpose()
        })
    }

    pub fn remove_mcp(
        &self,
        target: &AddedMcpTarget,
        actor: &str,
    ) -> Result<Option<CatalogPluginApply>, StoreError> {
        self.remove_mcp_with_history(target, actor, None)
    }

    pub fn remove_mcp_with_history(
        &self,
        target: &AddedMcpTarget,
        actor: &str,
        history: Option<(PressBy, &RuleNames)>,
    ) -> Result<Option<CatalogPluginApply>, StoreError> {
        let (applied, reported) = self.plugin_write(true, |conn| {
            let expected = &target.install;
            let Some(current) = install_for_package(conn, &expected.package)? else {
                return Ok((None, false));
            };
            // A vault relink is not a new server, but a new install is not the
            // server the operator confirmed removing.
            if !is_local_plugin(&current.package)
                || current.connection_id != expected.connection_id
                || current.generation_id != expected.generation_id
            {
                return Ok((None, false));
            }
            let created_at_ms = created_at_on_conn(conn, &current.connection_id)?;
            let mut reported = false;
            if let Some((by, names)) = history {
                let now = now_ms();
                if let Some(rows) = history_reports::snapshot(|| {
                    crate::permissions::connection_removal_rows(
                        self,
                        conn,
                        OWNER,
                        &current.connection_id,
                        now,
                        names,
                        None,
                    )
                }) {
                    reported =
                        history_reports::enqueue(conn, now, Press::ServerRemoved, by, false, rows)?;
                }
            }
            let applied = self.remove_added_on_conn(conn, &current, actor)?;
            // Last, because the journal is outside the database: nothing after
            // it may fail and leave it ahead of the store.
            if let Some(created_at_ms) = created_at_ms {
                self.journal_label_narrowing(
                    conn,
                    &Narrowing::RevokeGrant {
                        principal: OWNER.into(),
                        grant_id: removal_id(&current.connection_id, created_at_ms),
                        at_ms: now_ms(),
                    },
                )?;
            }
            Ok((Some(applied), reported))
        })?;
        self.wake_history_reports(reported);
        Ok(applied)
    }

    /// Remove the added servers that a restored backup brought back although
    /// the person had removed them. Returns their connection ids.
    pub fn remove_restored_servers(&self) -> Result<Vec<String>, StoreError> {
        // Nearly always there is none, and then nothing has to wait for the writer.
        if self.inner.with_read(removed_before_on_conn)?.is_empty() {
            return Ok(Vec::new());
        }
        self.plugin_write(true, |conn| {
            let removed = removed_before_on_conn(conn)?;
            for install in &removed {
                self.remove_added_on_conn(conn, install, "plexus")?;
            }
            Ok(removed
                .into_iter()
                .map(|install| install.connection_id)
                .collect())
        })
    }

    fn remove_added_on_conn(
        &self,
        conn: &Connection,
        current: &Install,
        actor: &str,
    ) -> rusqlite::Result<CatalogPluginApply> {
        let now = now_ms();
        self.remove_plugin_on_conn(conn, current, false, now)?;
        let before = current_pairs(conn, [&current.package], now)?;
        let id = &current.connection_id;
        let grants = Grants::read(conn, id, true)?;
        let mut plan = GrantPlan::new(id, grants);
        plan.revoke_all();
        self.plugin_recovery.begin(
            BTreeMap::from([(id.clone(), current.package.clone())]),
            before.clone(),
        );
        plan.journal_and_revoke(self, conn, actor, now)?;
        self.remove_plugin_on_conn(conn, current, true, now)?;
        conn.execute(
            "DELETE FROM app_manifests WHERE principal=?1 AND key=?2 AND plugin_package=?3",
            (CATALOG_PRINCIPAL, &current.key, &current.package),
        )?;
        Ok(CatalogPluginApply {
            changed_connections: vec![id.clone()],
            pair_changes: pair_changes(&before, &PairInstances::new(), &labels([current])),
            skill_agents: BTreeSet::new(),
        })
    }
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod local_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::history_reports::ReportKind;
    use crate::{grant_journal, test_scratch::Scratch};

    const KEY: &str = "added__teamdocs";
    const ID: &str = "plugin-added__teamdocs";

    fn add(store: &PlexusStore, url: &str, picks: &[&str]) -> Result<AddMcpOutcome, StoreError> {
        store.add_mcp(
            AddedMcpManifest::new("Team docs", url, McpAuth::None).unwrap(),
            None,
            InstallPicks {
                review_id: "local-test-review".into(),
                agent_ids: picks.iter().map(|id| (*id).into()).collect(),
            },
            |package| {
                Some(format!(
                    "plugin:local.{}/v1",
                    package.strip_prefix("@local/plugin-")?
                ))
            },
        )
    }

    #[test]
    fn the_history_names_the_fonsos_picked_for_an_added_server() {
        let store = crate::test_scratch::open_store(&plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let add = |name: &str, picks: &[&str]| {
            let url = format!("https://{name}.example.com/mcp");
            let picks = PagePicks {
                picks: InstallPicks {
                    review_id: format!("review-{name}"),
                    agent_ids: picks.iter().map(|id| (*id).into()).collect(),
                },
                by: Some(PressBy::new(
                    crate::storage::history_reports::PressPlace::PairedComputer(None),
                    false,
                )),
            };
            let manifest = AddedMcpManifest::new(name, &url, McpAuth::None).unwrap();
            let tag = |package: &str| {
                let name = package.strip_prefix("@local/plugin-")?;
                Some(format!("plugin:local.{name}/v1"))
            };
            store.add_mcp(manifest, None, picks, tag).unwrap();
            store
                .first_history_report(ReportKind::Given, now_ms())
                .unwrap()
        };
        assert!(add("docs", &[]).is_none());
        let pending = add("notes", &["A", "B"]).unwrap();
        let report: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
        assert_eq!(report["pressed"], "server_added");
        assert_eq!(report["by"], json!({"place":"paired_computer"}));
        let expected: Vec<_> = crate::permissions::list(&store, None, now_ms())
            .unwrap()
            .iter()
            .map(|row| history_reports::as_reported(row.to_wire()))
            .collect();
        assert_eq!(expected.len(), 2);
        assert_eq!(report["rows"], json!(expected));
    }

    #[test]
    fn failed_add_rolls_back_the_manifest_connection_and_grants() {
        let scratch = Scratch::database("added-mcp-rollback");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
                .unwrap();
        store.sql_for_test(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_added_audit BEFORE INSERT ON audit_journal
          WHEN NEW.action='add_mcp' BEGIN SELECT RAISE(ABORT,'test add failure'); END;",
            )
        });
        assert!(add(&store, "https://docs.example.test/MCP", &["ada"]).is_err());
        assert!(store
            .manifest_json(CATALOG_PRINCIPAL, KEY)
            .unwrap()
            .is_none());
        assert!(store.connection(OWNER, ID).unwrap().is_none());
        assert!(store.catalog_plugin_installs().unwrap().is_empty());
        assert!(store.list_all_grants(OWNER).unwrap().is_empty());
    }

    #[test]
    fn remove_journals_both_grants_and_cleans_connection_keyed_choices_and_rules() {
        use crate::storage::target_rules::{
            NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
        };

        let scratch = Scratch::database("added-mcp-delete");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
                .unwrap();
        let AddMcpOutcome::Added(applied) =
            add(&store, "https://docs.example.test/MCP", &["ada"]).unwrap()
        else {
            panic!("expected a new server")
        };
        assert_eq!(applied.changed_connections, [ID]);
        assert_eq!(
            store
                .catalog_plugin_call_access(ID, Some("ada"), true)
                .unwrap(),
            (Some(PluginAccessState::Granted), None)
        );
        assert_eq!(
            store
                .catalog_plugin_call_access(ID, Some("bo"), true)
                .unwrap(),
            (Some(PluginAccessState::None), None)
        );
        assert_eq!(
            store.catalog_plugin_call_access(ID, None, true).unwrap(),
            (Some(PluginAccessState::None), None)
        );
        store
            .add_target_rule(
                OWNER,
                ID,
                &NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "*".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Deny,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        assert_eq!(store.list_target_rules(OWNER, Some(ID)).unwrap().len(), 1);
        store.sql_for_test(|conn| conn.execute("INSERT INTO connection_tool_choices
            (principal, connection_id, action, off, set_at_ms, set_by) VALUES (?1,?2,'read',1,0,?1)", (OWNER, ID)));
        let live: BTreeSet<_> = store
            .list_all_grants(OWNER)
            .unwrap()
            .into_iter()
            .map(|g| g.grant_id)
            .collect();
        assert_eq!(live.len(), 2);
        let target = store.added_mcp_target(ID).unwrap().unwrap();
        let removed = store.remove_mcp(&target, OWNER).unwrap().unwrap();
        assert_eq!(removed.pair_changes[0].state, PluginAccessState::None);
        assert!(store.list_target_rules(OWNER, Some(ID)).unwrap().is_empty());
        assert!(!store.sql_for_test(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM connection_tool_choices)",
            [],
            |row| row.get::<_, bool>(0)
        )));
        assert!(store
            .manifest_json(CATALOG_PRINCIPAL, KEY)
            .unwrap()
            .is_none());
        let journaled: BTreeSet<_> =
            grant_journal::read(&scratch.with_file_name(grant_journal::NAME))
                .unwrap()
                .into_iter()
                .map(|entry| entry.grant_id)
                .collect();
        assert_eq!(live, journaled);
    }

    #[test]
    fn removal_history_server_removal_keeps_its_access_and_denial_rows() {
        use crate::storage::history_reports::RuleNames;
        use crate::storage::target_rules::{
            NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
        };
        let scratch = Scratch::database("reported-server-removal");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
                .unwrap();
        add(&store, "https://docs.example.test/MCP", &["ada"]).unwrap();
        store
            .add_target_rule(
                OWNER,
                ID,
                &NewTargetRule {
                    holder: RuleHolder::Agent("ada".into()),
                    action: "*".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Deny,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        let now = now_ms();
        let access = crate::permissions::list(&store, Some("ada"), now).unwrap()[0].to_wire();
        let rules = crate::permissions::list_connection_rules(&store, ID, now).unwrap();
        let mut names = RuleNames::default();
        names.agents.insert("ada".into(), "Ada".into());
        let target = store.added_mcp_target(ID).unwrap().unwrap();
        store
            .remove_mcp_with_history(&target, OWNER, Some((PressBy::command(false), &names)))
            .unwrap()
            .unwrap();
        let pending = store
            .first_history_report(ReportKind::Removed, now_ms())
            .unwrap()
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
        assert_eq!(body["pressed"], "server_removed");
        assert_eq!(
            body["rows"],
            serde_json::json!([access, rules[0].to_wire(Some("Ada"), None)])
        );
        assert_eq!(body["rows"][1]["effect"], "deny");
    }

    #[test]
    fn removal_history_command_delete_reports_a_rule_but_not_its_preview() {
        use crate::storage::history_reports::RuleNames;
        use crate::storage::target_rules::{
            NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
        };
        let scratch = Scratch::database("reported-command-delete");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
                .unwrap();
        add(&store, "https://docs.example.test/MCP", &[]).unwrap();
        store
            .add_target_rule(
                OWNER,
                ID,
                &NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "*".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        let now = now_ms();
        let rows = crate::permissions::list_connection_rules(&store, ID, now).unwrap();
        let crate::storage::LooseningWrite::NeedsCheck(ending) = store
            .plan_delete_connection_confirmation(OWNER, ID)
            .unwrap()
        else {
            panic!("expected a confirmation")
        };
        assert!(store
            .first_history_report(ReportKind::Removed, now_ms())
            .unwrap()
            .is_none());
        store
            .delete_connection_checked(
                OWNER,
                ID,
                Some(&ending),
                &RuleNames::default(),
                PressBy::command(false),
            )
            .unwrap();
        let pending = store
            .first_history_report(ReportKind::Removed, now_ms())
            .unwrap()
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
        assert_eq!(body["pressed"], "command_line");
        assert_eq!(
            body["rows"],
            serde_json::json!([rows[0].to_wire(None, None)])
        );
    }

    #[test]
    fn a_restored_backup_does_not_bring_a_removed_server_back() {
        const ADDRESS: &str = "https://docs.example.test/MCP";
        let scratch = Scratch::directory("added-mcp-restore");
        let path = scratch.join("store.db");
        let descriptor = plexus_store_descriptor(path.to_str().unwrap());
        let back_up = |store: &PlexusStore, name: &str| {
            let backup = scratch.join(name);
            store
                .inner
                .with_conn(|conn| conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]))
                .unwrap();
            backup
        };
        let restore = |backup: &std::path::Path| {
            for sidecar in ["store.db-wal", "store.db-shm"] {
                let _ = std::fs::remove_file(scratch.join(sidecar));
            }
            std::fs::copy(backup, &path).unwrap();
            PlexusStore::open(&descriptor).unwrap()
        };
        let store = PlexusStore::open(&descriptor).unwrap();
        let empty = back_up(&store, "empty.db");
        add(&store, ADDRESS, &["ada"]).unwrap();
        let monday = back_up(&store, "monday.db");
        assert!(store.remove_restored_servers().unwrap().is_empty());
        let target = store.added_mcp_target(ID).unwrap().unwrap();
        store.remove_mcp(&target, OWNER).unwrap().unwrap();
        drop(store);

        let store = restore(&monday);
        assert!(store.connection(OWNER, ID).unwrap().is_some());
        assert_eq!(store.remove_restored_servers().unwrap(), [ID]);
        assert!(store.connection(OWNER, ID).unwrap().is_none());
        assert!(store.catalog_plugin_installs().unwrap().is_empty());
        assert!(store
            .manifest_json(CATALOG_PRINCIPAL, KEY)
            .unwrap()
            .is_none());
        assert!(store
            .list_all_grants(OWNER)
            .unwrap()
            .iter()
            .all(|grant| grant.revoked_at_ms.is_some()));
        assert!(store.remove_restored_servers().unwrap().is_empty());
        drop(store);

        // This store knows nothing of the first server, so the same address
        // gets the same id. It was added anew, and stays.
        let store = restore(&empty);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let AddMcpOutcome::Added(applied) = add(&store, ADDRESS, &[]).unwrap() else {
            panic!("expected a new server")
        };
        assert_eq!(applied.changed_connections, [ID]);
        drop(store);
        let store = PlexusStore::open(&descriptor).unwrap();
        assert!(store.remove_restored_servers().unwrap().is_empty());
        assert!(store.connection(OWNER, ID).unwrap().is_some());
    }

    /// A removed server's connection id is never used again, because the
    /// history still tells about it. Both halves count: what was there before
    /// the write that adds the server, and what came after that read.
    #[test]
    fn an_id_in_the_audit_history_is_not_reused() {
        let store = crate::test_scratch::open_store(&plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let note = |id: &str| {
            store.sql_for_test(|conn| {
                conn.execute(
                    "INSERT INTO audit_journal(ts,principal,actor,acting_principal,connection_id,action,decision,reason_code)
                     VALUES (1,?1,'direct','direct',?2,'delete_connection','allow','ok')",
                    (OWNER, id),
                )
            })
        };
        note(ID);
        let audited = AuditedIds::read(&store, KEY).unwrap();
        note("plugin-added__teamdocs2");
        let key = store.sql_for_test(|conn| {
            choose_key(conn, "Team docs", &audited, |package| Some(package.into()))
        });
        assert_eq!(key.0, "added__teamdocs3");
        let plan: Vec<String> = store.sql_for_test(|conn| {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {AUDITED_SINCE_SQL}"))?
                .query_map((1, OWNER, ID), |row| row.get(3))?
                .collect()
        });
        let search = "SEARCH audit_journal USING INTEGER PRIMARY KEY (rowid>?)";
        assert!(plan.iter().any(|line| line == search), "{plan:?}");
        let plan: Vec<String> = store.sql_for_test(|conn| {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {AUDITED_IDS_SQL}"))?
                .query_map((OWNER, format!("{ID}*")), |row| row.get(3))?
                .collect()
        });
        assert_eq!(
            plan,
            ["SEARCH audit_journal USING COVERING INDEX idx_audit_added_servers (principal=? AND connection_id>? AND connection_id<?)"],
            "adding a server must not read the whole history"
        );
    }
}
