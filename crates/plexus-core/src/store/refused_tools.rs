//! The plugin tools that a service refused because the sign-in is too narrow.
//!
//! While the person doesn't want to be asked for more access, such a tool can
//! only fail, so no Fonso gets it in its list. A tool that worked with the same
//! sign-in stays: some tools do many things and lack a permission for one.
//!
//! A refusal counts for the sign-in that it was made with. A newer one, or
//! another account, starts anew.

use super::access_requests::{asks_on_conn, sign_in_on_conn, CardSignIn, KnownSignIns};
use super::catalog_plugins::OWNER;
use super::granted_scopes::{split_scopes, Scopes};
use super::{parse_json_column, PlexusStore};
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeSet;

/// What the vault says about the sign-in of a refused call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedSignIn {
    pub credential_id: String,
    /// When the person signed in; `None` when the vault doesn't know it.
    pub signed_in_at_ms: Option<i64>,
    /// What the service granted; `None` when the vault doesn't know it.
    pub granted: Option<Scopes>,
}

impl RefusedSignIn {
    /// Whether `now`, the same credential at a later look, is a newer sign-in.
    /// Without the time only a permission that wasn't there before says so.
    /// `known` says what was known before that look.
    fn is_followed_by(&self, now: &Self, known: &KnownSignIns) -> bool {
        match (self.signed_in_at_ms, now.signed_in_at_ms) {
            (Some(then), Some(now)) => known.is_new(&self.credential_id, then, now),
            _ => {
                let nothing = Scopes::new();
                let had = self.granted.as_ref().unwrap_or(&nothing);
                let has = now.granted.as_ref().unwrap_or(&nothing);
                !split_scopes(has, had).1.is_empty()
            }
        }
    }
}

/// The tools of one plugin that no Fonso gets, because they need more access
/// and the person doesn't want to be asked for it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnaskedTools {
    /// The sign-in has none of the permissions that the plugin declares, so no
    /// tool can work.
    all: bool,
    refused: BTreeSet<String>,
}

impl UnaskedTools {
    /// `tool` is the name at the service.
    pub fn contains(&self, tool: &str) -> bool {
        self.all || self.refused.contains(tool)
    }
}

/// Whether the audit rows show that `tool` worked since `since`. They are kept
/// for a limited time, so a tool that nobody used for longer counts as one that
/// never worked.
fn worked_on_conn(
    conn: &Connection,
    connection_id: &str,
    tool: &str,
    since: i64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM audit_journal
             WHERE principal=?1 AND ts>=?2 AND connection_id=?3 AND action=?4
               AND gate='dispatch' AND outcome='completed')",
        params![OWNER, since, connection_id, tool],
        |row| row.get(0),
    )
}

impl PlexusStore {
    /// The service refused a call to `tool` because `sign_in` is too narrow. A
    /// second refusal with the same sign-in changes nothing.
    pub fn note_refused_tool(
        &self,
        connection_id: &str,
        tool: &str,
        sign_in: &RefusedSignIn,
    ) -> Result<(), StoreError> {
        // Reading, because the look at the history can take a while and nobody
        // must wait for the writer meanwhile. A call that works in between says
        // so itself (`note_working_tool`), at the latest the next time.
        let worked = self.inner.with_read(|conn| {
            let known = conn
                .query_row(
                    "SELECT credential_id, signed_in_at_ms, granted FROM access_refused_tools
                     WHERE principal=?1 AND connection_id=?2 AND tool=?3",
                    (OWNER, connection_id, tool),
                    sign_in_of_row,
                )
                .optional()?;
            // Another call can have asked the vault later than this one did, so
            // an earlier time says nothing here.
            let nothing = KnownSignIns::default();
            let same = known.is_some_and(|known| {
                known.credential_id == sign_in.credential_id
                    && !known.is_followed_by(sign_in, &nothing)
            });
            if same {
                return Ok(None);
            }
            let since = sign_in.signed_in_at_ms.unwrap_or_default();
            worked_on_conn(conn, connection_id, tool, since).map(Some)
        })?;
        let Some(worked) = worked else {
            return Ok(());
        };
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "INSERT INTO access_refused_tools(principal, connection_id, tool, credential_id,
                     signed_in_at_ms, granted, worked)
                 SELECT principal, connection_id, ?3, ?4, ?5, ?6, ?7 FROM connections
                     WHERE principal=?1 AND connection_id=?2
                 ON CONFLICT DO UPDATE SET credential_id=excluded.credential_id,
                     signed_in_at_ms=excluded.signed_in_at_ms, granted=excluded.granted,
                     worked=excluded.worked",
                params![
                    OWNER,
                    connection_id,
                    tool,
                    sign_in.credential_id,
                    sign_in.signed_in_at_ms,
                    sign_in.granted.as_ref().map(granted_json),
                    worked
                ],
            )?;
            Ok(())
        })
    }

    /// A call to `tool` worked. Most tools were never refused, and for them this
    /// only reads.
    pub fn note_working_tool(&self, connection_id: &str, tool: &str) -> Result<(), StoreError> {
        let refused = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM access_refused_tools
                     WHERE principal=?1 AND connection_id=?2 AND tool=?3 AND worked=0)",
                (OWNER, connection_id, tool),
                |row| row.get::<_, bool>(0),
            )
        })?;
        if !refused {
            return Ok(());
        }
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "UPDATE access_refused_tools SET worked=1
                 WHERE principal=?1 AND connection_id=?2 AND tool=?3 AND worked=0",
                (OWNER, connection_id, tool),
            )?;
            Ok(())
        })
    }

    /// The vault listed its sign-ins completely. `now` says what it has for a
    /// credential, `None` when that one is gone, and `known` what was known
    /// before it was asked. Refusals of an earlier sign-in are forgotten.
    pub fn forget_refusals_of_earlier_sign_ins(
        &self,
        known: &KnownSignIns,
        now: impl Fn(&str) -> Option<RefusedSignIn>,
    ) -> Result<(), StoreError> {
        let refused: Vec<RefusedSignIn> = self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT DISTINCT credential_id, signed_in_at_ms, granted FROM access_refused_tools
                 WHERE principal=?1",
            )?
            .query_map([OWNER], sign_in_of_row)?
            .collect()
        })?;
        for before in refused {
            let same = now(&before.credential_id).filter(|now| !before.is_followed_by(now, known));
            let Some(same) = same else {
                self.inner.with_overview_write(|conn| {
                    conn.execute(
                        "DELETE FROM access_refused_tools
                         WHERE principal=?1 AND credential_id=?2 AND signed_in_at_ms IS ?3",
                        params![OWNER, before.credential_id, before.signed_in_at_ms],
                    )?;
                    Ok(())
                })?;
                continue;
            };
            if before.signed_in_at_ms.is_none() && same.signed_in_at_ms.is_some() {
                // An older vault didn't say the time of this sign-in. The next
                // one is compared with it.
                self.inner.with_conn_fenced(|conn| {
                    conn.execute(
                        "UPDATE access_refused_tools SET signed_in_at_ms=?3
                         WHERE principal=?1 AND credential_id=?2 AND signed_in_at_ms IS NULL",
                        params![OWNER, before.credential_id, same.signed_in_at_ms],
                    )?;
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    /// The tools of this plugin that no Fonso gets now.
    pub fn unasked_tools(&self, connection_id: &str) -> Result<UnaskedTools, StoreError> {
        let granted = self.all_granted_scopes();
        self.inner.with_read(|conn| {
            if asks_on_conn(conn, connection_id)? {
                return Ok(UnaskedTools::default());
            }
            let Some(sign_in) = sign_in_on_conn(conn, connection_id)? else {
                return Ok(UnaskedTools::default());
            };
            // For any other sign-in nobody is ever asked, and the person has no
            // switch that could bring the tools back.
            let Some(credential_id) = sign_in
                .credential_id
                .filter(|id| CardSignIn::of(id).is_some())
            else {
                return Ok(UnaskedTools::default());
            };
            let has_none = |granted: &Scopes| split_scopes(&sign_in.declared, granted).0.is_empty();
            Ok(UnaskedTools {
                all: !sign_in.declared.is_empty()
                    && granted.get(&credential_id).is_some_and(has_none),
                refused: conn
                    .prepare(
                        "SELECT tool FROM access_refused_tools
                         WHERE principal=?1 AND connection_id=?2 AND credential_id=?3 AND worked=0",
                    )?
                    .query_map((OWNER, connection_id, &credential_id), |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?,
            })
        })
    }
}

fn granted_json(granted: &Scopes) -> String {
    serde_json::to_string(granted).expect("names are JSON")
}

fn sign_in_of_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RefusedSignIn> {
    let granted: Option<String> = row.get(2)?;
    Ok(RefusedSignIn {
        credential_id: row.get(0)?,
        signed_in_at_ms: row.get(1)?,
        granted: granted.map(|json| parse_json_column(&json)).transpose()?,
    })
}

#[cfg(test)]
#[path = "refused_tools_tests.rs"]
mod tests;
