//! Which of the person's sign-ins a plugin's tool list was read with.
//!
//! Some services leave out the tools that the person didn't allow at sign-in.
//! Whether a tool is missing for that reason can only be said by a complete
//! list that was read with the present sign-in. So the store keeps, for each
//! plugin connection, the newest sign-in it was seen with and the server
//! address whose list was read with it.

use super::access_requests::{
    asks_on_conn, names_listed_on_conn, names_switched_off_on_conn, tools_listed_on_conn,
    MCP_SIGN_IN_PREFIX,
};
use super::catalog_plugins::OWNER;
use super::connections_store::decode_connection_binding;
use super::{PlexusStore, CATALOG_PRINCIPAL};
use crate::credentials::ConnectionCredentialBinding;
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeSet;

/// One sign-in of a person at a service. A renewed token is the same one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSignIn {
    pub credential_id: String,
    /// `None` when the vault doesn't know it.
    pub signed_in_at_ms: Option<i64>,
}

/// A plugin connection that gets its tools from its server and uses a general
/// MCP sign-in.
#[derive(Debug, PartialEq, Eq)]
pub struct ListedPlugin {
    pub connection_id: String,
    pub address: String,
    pub credential_id: String,
    /// The sign-in that this connection was last seen with.
    pub known: Option<PersonSignIn>,
}

/// What the store knows about the tools that a service may hide here.
#[derive(Debug, PartialEq, Eq)]
pub struct ServiceTools {
    /// The person wants to be asked when a Fonso needs more access.
    pub asks: bool,
    /// The service's list was read completely with the present sign-in.
    pub list_read: bool,
    /// The names that the service lists, whether we hold the tool back or not,
    /// without those that the person switched off.
    pub listed: BTreeSet<String>,
    /// The names that the person switched off, whether the service still lists
    /// them or not.
    pub switched_off: BTreeSet<String>,
}

/// The general MCP sign-in a connection uses now.
fn mcp_sign_in(binding: Option<Vec<u8>>) -> Option<String> {
    let ConnectionCredentialBinding::Reference(id) = decode_connection_binding(&binding?).ok()?;
    id.starts_with(MCP_SIGN_IN_PREFIX).then_some(id)
}

fn known_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<Option<(PersonSignIn, Option<String>)>> {
    conn.query_row(
        "SELECT credential_id, signed_in_at_ms, listed_address FROM access_sign_ins
         WHERE principal=?1 AND connection_id=?2",
        (OWNER, connection_id),
        |row| {
            let sign_in = PersonSignIn {
                credential_id: row.get(0)?,
                signed_in_at_ms: row.get(1)?,
            };
            Ok((sign_in, row.get(2)?))
        },
    )
    .optional()
}

impl PlexusStore {
    /// The connections whose tool list depends on a sign-in that a person can
    /// widen, in the order of their ids.
    pub fn listed_plugins(&self) -> Result<Vec<ListedPlugin>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT i.connection_id, json_extract(m.manifest_json,'$.transport.url'),
                     c.credential_binding, s.credential_id, s.signed_in_at_ms
                 FROM catalog_plugin_installs i
                 JOIN connections c ON c.principal=?1 AND c.connection_id=i.connection_id AND c.app_key=i.key
                 JOIN app_manifests m ON m.principal=?2 AND m.key=i.key AND m.status='active'
                 LEFT JOIN access_sign_ins s ON s.principal=?1 AND s.connection_id=i.connection_id
                 WHERE c.status IN ('active','degraded') AND json_valid(m.manifest_json)
                   AND json_extract(m.manifest_json,'$.tools')='from_server'
                   AND json_type(m.manifest_json,'$.transport.url')='text'
                 ORDER BY i.connection_id",
            )?;
            let rows = query.query_map((OWNER, CATALOG_PRINCIPAL), |row| {
                let known: Option<String> = row.get(3)?;
                let signed_in_at_ms = row.get(4)?;
                Ok(mcp_sign_in(row.get(2)?).map(|credential_id| ListedPlugin {
                    connection_id: row.get_unwrap(0),
                    address: row.get_unwrap(1),
                    credential_id,
                    known: known.map(|credential_id| PersonSignIn {
                        credential_id,
                        signed_in_at_ms,
                    }),
                }))
            })?;
            rows.filter_map(Result::transpose).collect()
        })
    }

    /// The sign-in that this connection was last seen with.
    pub(crate) fn known_sign_in(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Option<PersonSignIn>, StoreError> {
        if principal != OWNER {
            return Ok(None);
        }
        let known = self
            .inner
            .with_read(|conn| known_on_conn(conn, connection_id))?;
        Ok(known.map(|(sign_in, _)| sign_in))
    }

    /// Keep the sign-in that this connection uses now, without a list that was
    /// read with it.
    pub fn sign_in_without_list(
        &self,
        connection_id: &str,
        sign_in: &PersonSignIn,
    ) -> Result<(), StoreError> {
        self.inner
            .with_overview_write(|conn| put_on_conn(conn, connection_id, sign_in, None))
    }

    /// The service's list at `address` was read completely and has `listed`.
    /// `sign_in` is the person's sign-in it was read with. When that isn't
    /// `new` and the connection was seen with a newer one meanwhile, the list
    /// says nothing about the newer one and is ignored here.
    pub(crate) fn tool_list_read(
        &self,
        connection_id: &str,
        address: &str,
        sign_in: &PersonSignIn,
        new: bool,
        listed: &BTreeSet<String>,
    ) -> Result<(), StoreError> {
        // Every list is read again each minute and nearly always says the
        // same, so look before taking the writer's turn.
        let read = |conn: &Connection| -> rusqlite::Result<(bool, bool)> {
            let known = known_on_conn(conn, connection_id)?;
            let same = known
                .as_ref()
                .is_some_and(|(known, read)| known == sign_in && read.as_deref() == Some(address));
            let superseded = !new && known.is_none_or(|(known, _)| known != *sign_in);
            let waited_for: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM access_requests
                     WHERE principal=?1 AND connection_id=?2 AND wanted<>'{}')",
                (OWNER, connection_id),
                |row| row.get(0),
            )?;
            Ok((superseded, same && !waited_for))
        };
        if matches!(self.inner.with_read(read)?, (true, _) | (_, true)) {
            return Ok(());
        }
        self.inner.with_overview_write(|conn| {
            if read(conn)?.0 {
                return Ok(());
            }
            put_on_conn(conn, connection_id, sign_in, Some(address))?;
            tools_listed_on_conn(
                conn,
                connection_id,
                &sign_in.credential_id,
                sign_in.signed_in_at_ms,
                listed,
                super::now_ms(),
            )
        })
    }

    /// The tools of one plugin connection at `address`, as far as they matter
    /// for those the service may hide. `None` when the connection uses no
    /// general MCP sign-in: then nobody can be asked.
    pub fn service_tools(
        &self,
        connection_id: &str,
        address: &str,
    ) -> Result<Option<ServiceTools>, StoreError> {
        self.inner.with_read(|conn| {
            let binding = conn
                .query_row(
                    "SELECT credential_binding FROM connections
                     WHERE principal=?1 AND connection_id=?2 AND status IN ('active','degraded')",
                    (OWNER, connection_id),
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            let Some(credential_id) = mcp_sign_in(binding) else {
                return Ok(None);
            };
            let list_read = known_on_conn(conn, connection_id)?.is_some_and(|(known, read)| {
                known.credential_id == credential_id && read.as_deref() == Some(address)
            });
            Ok(Some(ServiceTools {
                asks: asks_on_conn(conn, connection_id)?,
                list_read,
                listed: names_listed_on_conn(conn, connection_id)?,
                switched_off: names_switched_off_on_conn(conn, connection_id)?,
            }))
        })
    }
}

/// Write only what differs, so that an unchanged list wakes nobody.
fn put_on_conn(
    conn: &Connection,
    connection_id: &str,
    sign_in: &PersonSignIn,
    listed_address: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO access_sign_ins(principal, connection_id, credential_id, signed_in_at_ms,
             listed_address)
         SELECT principal, connection_id, ?3, ?4, ?5 FROM connections
             WHERE principal=?1 AND connection_id=?2
         ON CONFLICT DO UPDATE SET credential_id=excluded.credential_id,
             signed_in_at_ms=excluded.signed_in_at_ms, listed_address=excluded.listed_address
         WHERE credential_id IS NOT excluded.credential_id
            OR signed_in_at_ms IS NOT excluded.signed_in_at_ms
            OR listed_address IS NOT excluded.listed_address",
        params![
            OWNER,
            connection_id,
            sign_in.credential_id,
            sign_in.signed_in_at_ms,
            listed_address
        ],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "service_tool_lists_tests.rs"]
mod tests;
