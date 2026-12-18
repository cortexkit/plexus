//! Shared checks for local MCP servers: programs on this computer that the
//! person added through Service Connections and that the stdio adapter runs.
//!
//! Adding a local server, and giving an Alfonso use of one later, both carry
//! the settings digest the person reviewed. These helpers read the adapter's
//! current entry and turn each way that can fail into the refusal the apps
//! show.

use plexus_core::catalog::{check_local_server_entry, CatalogError, LocalEntryCheck};
use plexus_core::storage::catalog_plugins::LocalServerRecord;
use plexus_core::{LocalServerEntry, ServerEntryError};
use serde_json::{json, Value};

use crate::ModuleState;

/// A refusal about a local server, before it is shaped for one reply format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalRefusal {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    pub(crate) retryable: Option<bool>,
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
};

pub(crate) const SERVER_CHANGED: LocalRefusal = LocalRefusal {
    code: "server_changed",
    message: "this local server's settings changed after they were reviewed",
    retryable: None,
};

pub(crate) const ADAPTER_UNAVAILABLE: LocalRefusal = LocalRefusal {
    code: "adapter_unavailable",
    message: "the program that runs local servers on this computer could not be reached",
    retryable: Some(true),
};

pub(crate) const ADAPTER_PROTOCOL_ERROR: LocalRefusal = LocalRefusal {
    code: "adapter_protocol_error",
    message: "the program that runs local servers on this computer sent an invalid reply",
    retryable: Some(false),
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
) -> Result<LocalServerEntry, LocalRefusal> {
    let entry = state
        .runtime
        .local_mcp
        .server_entry(server)
        .map_err(|error| match error {
            ServerEntryError::NotConfigured => SERVER_NOT_CONFIGURED,
            ServerEntryError::Unavailable => ADAPTER_UNAVAILABLE,
            ServerEntryError::Protocol(reason) => {
                plexus_core::diag!(warn wire: "local MCP adapter entry for {server} refused: {reason}");
                ADAPTER_PROTOCOL_ERROR
            }
        })?;
    if entry.server_digest != reviewed_digest {
        return Err(SERVER_CHANGED);
    }
    Ok(entry)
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
            plexus_core::diag!(warn wire: "local MCP server check for {connection_id} failed: {error}");
            Err(ADAPTER_UNAVAILABLE)
        }
    }
}
