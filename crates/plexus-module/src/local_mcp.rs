//! Shared checks for local MCP servers: programs on this computer that the
//! person added through Service Connections and that the stdio adapter runs.
//!
//! Adding a local server, and giving an Alfonso use of one later, both carry
//! the settings digest the person reviewed. These helpers read the adapter's
//! current entry and turn each way that can fail into the refusal the apps
//! show.

use plexus_core::catalog::{check_local_server_entry, CatalogError, LocalEntryCheck};
use plexus_core::causes::Why;
use plexus_core::storage::catalog_plugins::LocalServerRecord;
use plexus_core::{
    LocalServerEntry, LocalServerListing, LocalServerSettings, ServerEntryError, ServerListError,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

use crate::ModuleState;

/// A refusal about a local server, before it is shaped for one reply format.
#[derive(Debug, Clone)]
pub(crate) struct LocalRefusal {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    pub(crate) retryable: Option<bool>,
    pub(crate) why: &'static Why,
}

impl LocalRefusal {
    pub(crate) fn detail(&self) -> Option<Value> {
        self.retryable
            .map(|retryable| json!({"retryable": retryable}))
    }
}

pub(crate) const SERVER_NOT_CONFIGURED: LocalRefusal = LocalRefusal {
    code: "server_not_configured",
    message: "this local server is not in this computer's settings",
    retryable: None,
    why: &Why::LocalProgramGone,
};

pub(crate) const SERVER_CHANGED: LocalRefusal = LocalRefusal {
    code: "server_changed",
    message: "this local server's settings changed after they were reviewed",
    retryable: None,
    why: &Why::LocalProgramChanged,
};

pub(crate) const ADAPTER_UNAVAILABLE: LocalRefusal = LocalRefusal {
    code: "adapter_unavailable",
    message: "the program that runs local servers on this computer could not be reached",
    retryable: Some(true),
    why: &Why::LocalProgramsUnavailable,
};

pub(crate) const ADAPTER_PROTOCOL_ERROR: LocalRefusal = LocalRefusal {
    code: "adapter_protocol_error",
    message: "the program that runs local servers on this computer sent an invalid reply",
    retryable: Some(false),
    why: &Why::LocalProgramsFailed,
};

/// A local program's command line for a presence-check summary: the
/// program and its arguments, bounded to 72 characters. Never its environment.
pub(crate) fn program_line(command: &str, args: &[String]) -> String {
    let line = std::iter::once(command)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    plexus_core::text::bounded_label(&line, 72).unwrap_or_default()
}

/// True for a lowercase SHA-256 hex digest, the form the adapter reports.
pub(crate) fn valid_server_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Read the adapter's entry for `server` and require the digest the person
/// reviewed. Blocks on the adapter's route.
pub(crate) fn reviewed_entry(
    state: &ModuleState,
    server: &str,
    reviewed_digest: &str,
) -> Result<LocalServerSettings, LocalRefusal> {
    let settings = present_entry(state, server)?;
    if settings.entry().server_digest != reviewed_digest {
        return Err(SERVER_CHANGED);
    }
    Ok(settings)
}

/// Read the adapter's entry for `server`, whatever its digest. Blocks on the
/// adapter's route.
pub(crate) fn present_entry(
    state: &ModuleState,
    server: &str,
) -> Result<LocalServerSettings, LocalRefusal> {
    state
        .runtime
        .local_mcp
        .server_settings(server)
        .map_err(|error| match error {
            ServerEntryError::NotConfigured => SERVER_NOT_CONFIGURED,
            ServerEntryError::Unavailable => ADAPTER_UNAVAILABLE,
            ServerEntryError::Protocol(reason) => {
                tracing::warn!(
                    target: "wire",
                    %server,
                    error = %reason,
                    "local MCP adapter entry refused"
                );
                ADAPTER_PROTOCOL_ERROR
            }
        })
}

/// Check that an added local server is still the program the person saw:
/// the recorded digest must be `seen_digest`, and the adapter's current entry
/// must match it. A changed entry is recorded, which holds every tool again.
/// Blocks on the store and the adapter's route.
pub(crate) fn still_reviewed(
    state: &ModuleState,
    connection_id: &str,
    recorded: &LocalServerRecord,
    seen_digest: &str,
) -> Result<(), LocalRefusal> {
    if recorded.server_digest != seen_digest {
        return Err(SERVER_CHANGED);
    }
    match check_local_server_entry(
        state.store(),
        &state.runtime.local_mcp,
        plexus_core::storage::catalog_plugins::OWNER,
        connection_id,
    ) {
        Ok(LocalEntryCheck::Unchanged) => Ok(()),
        Ok(LocalEntryCheck::Changed) => Err(SERVER_CHANGED),
        Err(CatalogError::LocalServer(cause)) => Err(match cause.as_str() {
            "server_not_configured" => SERVER_NOT_CONFIGURED,
            "adapter_protocol_error" => ADAPTER_PROTOCOL_ERROR,
            "record_unreadable" => SERVER_CHANGED,
            _ => ADAPTER_UNAVAILABLE,
        }),
        Err(error) => {
            tracing::warn!(target: "wire", %connection_id, %error, "local MCP server check failed");
            Err(ADAPTER_UNAVAILABLE)
        }
    }
}

/// How long one read of the adapter's server list is reused. An open overview
/// watch reads the list again as soon as it is older, so a server added to or
/// removed from the adapter's settings shows within this time.
pub(crate) const ADAPTER_LIST_MAX_AGE: Duration = Duration::from_secs(60);

/// The servers in the local MCP adapter's settings that no connection uses
/// yet, for the overview's `not_added` rows. The adapter sends no notice when
/// its settings change, so the list is read again once it is older than the
/// refresh interval. Each server's program comes from its `mcp.server_entry`
/// read, which is kept while the list reports the same digest.
pub(crate) struct AdapterServers {
    state: Mutex<ListState>,
    refresh: Duration,
}

impl Default for AdapterServers {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            refresh: ADAPTER_LIST_MAX_AGE,
        }
    }
}

#[derive(Default)]
struct ListState {
    read_at: Option<Instant>,
    /// The enabled servers from the last read; empty after a failed read.
    listed: Vec<LocalServerListing>,
    /// Entries read for listed servers, by server, each at its listed digest.
    entries: HashMap<String, LocalServerEntry>,
    /// Server and digest pairs whose entry read failed since the last list
    /// read; they are tried again after the next one.
    tried: HashSet<(String, String)>,
    /// Server and digest pairs whose failure was already logged.
    warned: HashSet<(String, String)>,
    /// The last list failure logged, so a lasting failure is logged once.
    list_failure: Option<String>,
}

impl AdapterServers {
    /// A list that is read again after `refresh` instead of the usual
    /// interval, so tests need not wait a minute.
    #[cfg(test)]
    pub(crate) fn with_refresh(refresh: Duration) -> Self {
        Self {
            state: Mutex::default(),
            refresh,
        }
    }

    /// How long the list that was read last is still reused.
    pub(crate) fn expires_in(&self) -> Duration {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let age = state.read_at.map_or(self.refresh, |at| at.elapsed());
        self.refresh.saturating_sub(age)
    }

    /// The listed, enabled servers outside `added`, each with the program
    /// its entry names, in server-name order. The list is read again when the
    /// last read is older than the refresh interval.
    /// An unreachable adapter, an adapter without `mcp.server_list`, or a
    /// refused or invalid reply gives no servers; a server whose entry cannot
    /// be read, or whose entry's digest is not the listed one, is left out.
    /// Never fails. Blocks on the adapter's route.
    pub(crate) fn not_added(
        &self,
        transport: &plexus_core::catalog::LocalMcpTransport,
        added: &BTreeSet<String>,
    ) -> Vec<LocalServerEntry> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        let now = Instant::now();
        if state
            .read_at
            .is_none_or(|at| now.saturating_duration_since(at) >= self.refresh)
        {
            state.read_at = Some(now);
            state.listed = match transport.server_list() {
                Ok(listed) => {
                    state.list_failure = None;
                    listed
                        .into_iter()
                        .filter(|server| !server.disabled)
                        .collect()
                }
                Err(error) => {
                    note_list_failure(&mut state.list_failure, &error);
                    Vec::new()
                }
            };
            let listed: HashMap<&str, &str> = state
                .listed
                .iter()
                .map(|server| (server.server.as_str(), server.server_digest.as_str()))
                .collect();
            state.entries.retain(|server, entry| {
                listed.get(server.as_str()) == Some(&entry.server_digest.as_str())
            });
            state
                .warned
                .retain(|(server, digest)| listed.get(server.as_str()) == Some(&digest.as_str()));
            state.tried.clear();
        }
        let mut servers = Vec::new();
        for listing in &state.listed {
            if added.contains(&listing.server)
                || !plexus_core::manifest::valid_local_server_name(&listing.server)
            {
                continue;
            }
            if let Some(entry) = state.entries.get(&listing.server) {
                servers.push(entry.clone());
                continue;
            }
            let key = (listing.server.clone(), listing.server_digest.clone());
            if !state.tried.insert(key.clone()) {
                continue;
            }
            match listed_entry(transport, listing) {
                Ok(entry) => {
                    state.entries.insert(listing.server.clone(), entry.clone());
                    servers.push(entry);
                }
                Err(code) => {
                    if state.warned.insert(key) {
                        tracing::warn!(
                            target: "wire",
                            server = %listing.server,
                            refusal = %code,
                            "local MCP server left out of the overview"
                        );
                    }
                }
            }
        }
        servers
    }
}

/// Read the entry for a listed server and require the listed digest. The
/// error is the refusal code the overview log names.
fn listed_entry(
    transport: &plexus_core::catalog::LocalMcpTransport,
    listing: &LocalServerListing,
) -> Result<LocalServerEntry, &'static str> {
    let entry = transport
        .server_entry(&listing.server)
        .map_err(|error| match error {
            ServerEntryError::NotConfigured => SERVER_NOT_CONFIGURED.code,
            ServerEntryError::Unavailable => ADAPTER_UNAVAILABLE.code,
            ServerEntryError::Protocol(_) => ADAPTER_PROTOCOL_ERROR.code,
        })?;
    if entry.server_digest != listing.server_digest {
        return Err(SERVER_CHANGED.code);
    }
    Ok(entry)
}

/// Log a failed list read once until the failure changes or a read succeeds.
/// An adapter that cannot be reached is common (it may not be installed), so
/// it is logged at debug level.
fn note_list_failure(last: &mut Option<String>, error: &ServerListError) {
    let code = match error {
        ServerListError::Refused(code) => plexus_core::text::refusal_echo(code).into_owned(),
        ServerListError::Unavailable => ADAPTER_UNAVAILABLE.code.to_owned(),
        ServerListError::Protocol(_) => ADAPTER_PROTOCOL_ERROR.code.to_owned(),
    };
    if last.as_deref() == Some(code.as_str()) {
        return;
    }
    match error {
        ServerListError::Unavailable => {
            tracing::debug!(
                target: "wire",
                %code,
                "local MCP adapter server list not read: the adapter is unavailable"
            );
        }
        ServerListError::Refused(_) => {
            tracing::warn!(
                target: "wire",
                refusal = %code,
                "local MCP adapter refused its server list"
            );
        }
        ServerListError::Protocol(reason) => {
            tracing::warn!(
                target: "wire",
                %code,
                error = %reason,
                "local MCP adapter server list not read: its reply is invalid"
            );
        }
    }
    *last = Some(code);
}
