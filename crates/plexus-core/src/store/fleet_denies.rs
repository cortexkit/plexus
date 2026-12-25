//! What a person doesn't allow on several computers, as this computer keeps it.
//!
//! The document in `fleet_guard` is what counts. This table is worked out from it in the same
//! transaction, so that the check of a call can read it in the transaction that claims the
//! call. A row stays when the document can't be read any more: a "Don't allow" that is too old
//! only stops too much.

use std::collections::BTreeMap;

use cortexkit_fleet_guard::cingulate_grant::{
    covers, AccessRequest, Covers, DenyComputers, DenyInput, DenyPayload, DenyRecordFacts, DenyRow,
    DenyRowInput, RequestedResource, RequestedSubject, SubjectKind,
};
use cortexkit_fleet_guard::DenyInForce;
use sha2::{Digest, Sha256};

use super::catalog_plugins::{is_local_plugin, OWNER};
use super::*;
use crate::targets::Target;

/// What the id of a shared "Don't allow" begins with, as a rule and as a row of a page.
const ID_PREFIX: &str = "fleet-deny:";

/// The action that a "Don't allow" about addresses names. Every tool that sends email is asked
/// about it, besides its own name.
pub(crate) const SEND_EMAIL: &str = "email.send";

/// Whether this id names a shared "Don't allow". Only one of the person's devices can lift it.
pub fn is_shared_deny(id: &str) -> bool {
    id.starts_with(ID_PREFIX)
}

pub(crate) fn tool_action(name: &str) -> String {
    format!("tool:{name}")
}

/// One "Don't allow" with what the person signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharedDeny {
    pub deny_id: String,
    pub record_digest: String,
    pub payload: DenyPayload,
}

impl SharedDeny {
    /// The id under which a refused call names it.
    pub fn rule_id(&self) -> String {
        format!("{ID_PREFIX}{}", self.deny_id)
    }

    /// The id of one of its rows on the pages.
    pub fn row_id(&self, row: &DenyRow) -> String {
        let hash = hex::encode(Sha256::digest(row.row_key()));
        format!("{}:{}", self.rule_id(), &hash[..16])
    }

    /// Whether this row alone surely stands against the request.
    pub fn row_covers(&self, row: &DenyRow, request: &AccessRequest<'_>) -> bool {
        let alone = DenyPayload::encode(DenyInput {
            deny_id: self.payload.deny_id().into(),
            issuer: self.payload.issuer().into(),
            computers: self.payload.computers().clone(),
            rows: vec![DenyRowInput {
                holder: row.holder().clone(),
                subject: row.subject().clone(),
                resource: row.resource().cloned(),
                actions: row.actions().map(<[_]>::to_vec),
            }],
        });
        alone.is_ok_and(|alone| covers(&alone, request) == Covers::Yes)
    }

    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let payload: String = row.get("payload")?;
        let deny_id: String = row.get("deny_id")?;
        let payload = decode(&deny_id, payload.as_bytes()).ok_or_else(|| {
            // Whoever asks must not take this for "nothing is forbidden".
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                "a shared \"Don't allow\" can't be read".into(),
            )
        })?;
        Ok(Self {
            deny_id,
            record_digest: row.get("record_digest")?,
            payload,
        })
    }
}

/// The guard has checked these bytes against their record before it gave them out. What the
/// decoder wants to know about the record is therefore taken from the payload itself.
fn decode(deny_id: &str, bytes: &[u8]) -> Option<DenyPayload> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let computers = match &value["computers"] {
        serde_json::Value::String(all) if all == "fleet" => DenyComputers::Fleet,
        listed => DenyComputers::Listed(serde_json::from_value(listed.clone()).ok()?),
    };
    DenyPayload::decode(
        bytes,
        DenyRecordFacts {
            id: deny_id,
            issuer: value["issuer"].as_str()?,
            computers: &computers,
            payload_digest: &crate::jcs::sha256_hex(bytes),
        },
    )
    .ok()
}

/// Let the table hold exactly these. One that names several plugins has a row for each. One
/// that names none has nothing to stop here.
pub(super) fn follow_on_conn(conn: &Connection, denies: &[DenyInForce]) -> rusqlite::Result<()> {
    let mut wanted = BTreeSet::new();
    for deny in denies {
        let payload = String::from_utf8(deny.payload.canonical_bytes().to_vec())
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        for row in deny.payload.rows() {
            if row.subject().kind == SubjectKind::Package {
                wanted.insert((
                    row.subject().id.clone(),
                    deny.id.clone(),
                    deny.digest.clone(),
                    payload.clone(),
                ));
            }
        }
    }
    let stored: BTreeSet<(String, String, String, String)> = conn
        .prepare("SELECT package, deny_id, record_digest, payload FROM fleet_denies")?
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    // The apps are told about every change of this table, and most steps change nothing here.
    if stored == wanted {
        return Ok(());
    }
    conn.execute("DELETE FROM fleet_denies", [])?;
    let mut insert = conn.prepare(
        "INSERT INTO fleet_denies (package, deny_id, record_digest, payload) VALUES (?1,?2,?3,?4)",
    )?;
    for row in &wanted {
        insert.execute((&row.0, &row.1, &row.2, &row.3))?;
    }
    Ok(())
}

/// Every shared "Don't allow", or those about one plugin, by id.
pub(crate) fn read_on_conn(
    conn: &Connection,
    package: Option<&str>,
) -> rusqlite::Result<Vec<SharedDeny>> {
    conn.prepare_cached(
        "SELECT DISTINCT deny_id, record_digest, payload FROM fleet_denies
         WHERE ?1 IS NULL OR package=?1 ORDER BY deny_id",
    )?
    .query_map([package], SharedDeny::read)?
    .collect()
}

/// The name of the signed plugin behind each connection. A server that a person added, or a
/// connection made by hand, has no name that means the same on another computer, so no shared
/// "Don't allow" speaks about it.
pub(crate) fn packages_on_conn(
    conn: &Connection,
    owner: &str,
    connection: Option<&str>,
) -> rusqlite::Result<BTreeMap<String, String>> {
    if owner != OWNER {
        return Ok(BTreeMap::new());
    }
    let mut packages: BTreeMap<String, String> = conn
        .prepare_cached(
            "SELECT connection_id, package FROM catalog_plugin_installs
             WHERE ?1 IS NULL OR connection_id=?1",
        )?
        .query_map([connection], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    packages.retain(|_, package| !is_local_plugin(package));
    Ok(packages)
}

/// The deny that stands against at least one of these requests.
///
/// It gives the answer of `InEffect::denied` in `cortexkit-fleet-guard`: `CannotTell` is a no,
/// and of several denies one that surely covers a request is named before one that only could,
/// and then the one with the smallest id. `denies` is sorted by id.
fn deciding<'a>(
    denies: &'a [SharedDeny],
    requests: &[AccessRequest<'_>],
) -> Option<&'a SharedDeny> {
    let mut perhaps = None;
    for deny in denies {
        for request in requests {
            match covers(&deny.payload, request) {
                Covers::Yes => return Some(deny),
                Covers::CannotTell => perhaps = perhaps.or(Some(deny)),
                Covers::No => {}
            }
        }
    }
    perhaps
}

/// What stands against one call, read in the caller's transaction.
#[derive(Default)]
pub(super) struct CallDenies {
    denies: Vec<SharedDeny>,
    package: String,
    fonso: String,
    actions: Vec<String>,
}

impl CallDenies {
    /// `fonso` is the one that acts, or the one that a worker, a program or an automation acts
    /// for. Without one, a "Don't allow" for every Fonso still counts.
    pub fn read_on_conn(
        conn: &Connection,
        owner: &str,
        connection: &str,
        action: &str,
        fonso: Option<&str>,
    ) -> rusqlite::Result<Self> {
        let Some(package) = packages_on_conn(conn, owner, Some(connection))?.remove(connection)
        else {
            return Ok(Self::default());
        };
        let denies = read_on_conn(conn, Some(&package))?;
        if denies.is_empty() {
            return Ok(Self::default());
        }
        let mut actions = vec![tool_action(action)];
        // A tool that isn't in the catalog can't run, and that is checked elsewhere.
        let declaration =
            super::recipients_store::live_declaration_on_conn(conn, owner, connection, action)
                .optional()?;
        if declaration.is_some_and(|(_, declaration)| declaration.is_email_send()) {
            actions.push(SEND_EMAIL.to_owned());
        }
        Ok(Self {
            denies,
            package,
            fonso: fonso.unwrap_or_default().to_owned(),
            actions,
        })
    }

    /// The deny against this target, or against the call itself when it has none.
    pub fn against(&self, target: Option<&Target>) -> Option<&SharedDeny> {
        let key = target.map(|target| target.kind.requested_key(&target.value));
        let resource = target
            .zip(key.as_deref())
            .map(|(target, key)| RequestedResource {
                kind: target.kind.resource_kind(),
                key,
            });
        let requests: Vec<_> = self
            .actions
            .iter()
            .map(|action_id| AccessRequest {
                agent_id: &self.fonso,
                // Plexus knows no project folder that it could vouch for.
                project_root: None,
                subject: RequestedSubject {
                    kind: SubjectKind::Package,
                    id: &self.package,
                },
                resource,
                action_id,
            })
            .collect();
        deciding(&self.denies, &requests)
    }
}

#[cfg(test)]
#[path = "fleet_denies_tests.rs"]
pub(crate) mod tests;
