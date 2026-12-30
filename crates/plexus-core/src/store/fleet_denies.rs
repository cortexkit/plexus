//! What a person doesn't allow on several computers, as this computer keeps it.
//!
//! The document in `fleet_guard` is what counts. This table is worked out from it in the same
//! transaction, so that the check of a call can read it in the transaction that claims the
//! call. A row stays when the document can't be read any more: a "Don't allow" that is too old
//! only stops too much.
//!
//! Each change is also recorded in `shared_deny_journal` beside the database. The start puts
//! back what a restored database lacks, marked `restored`, and such a row counts like any other
//! until the document knows its record.

use std::collections::BTreeMap;

use cortexkit_fleet_guard::cingulate_grant::{
    covers, AccessRequest, Covers, DenyComputers, DenyInput, DenyPayload, DenyRecordFacts, DenyRow,
    DenyRowInput, RequestedResource, RequestedSubject, SubjectKind,
};
use cortexkit_fleet_guard::DenyInForce;
use sha2::{Digest, Sha256};

use super::catalog_plugins::{is_local_plugin, OWNER};
use super::*;
use crate::permissions::RowKind;
use crate::shared_deny_journal::{self as journal, Entry, LastWords, SharedRestriction};
use crate::targets::Target;

/// What the id of a shared "Don't allow" begins with, as a rule and as a row of a page.
pub(crate) const ID_PREFIX: &str = "fleet-deny:";

/// The action that a "Don't allow" about addresses names. Every tool that sends email is asked
/// about it, besides its own name.
pub(crate) const SEND_EMAIL: &str = "email.send";

pub(crate) fn tool_action(name: &str) -> String {
    format!("tool:{name}")
}

/// One "Don't allow" with what the person signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharedDeny {
    pub deny_id: String,
    pub record_digest: String,
    pub payload: DenyPayload,
    /// It comes from the journal, and the document doesn't know it yet.
    pub restored: bool,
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
            restored: row.get("restored")?,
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

/// Whether the check of a call could read this payload.
pub(crate) fn readable(deny_id: &str, payload: &str) -> bool {
    decode(deny_id, payload.as_bytes()).is_some()
}

/// A row of the table without its mark: package, id, digest, payload.
pub(super) type StoredRow = (String, String, String, String);

fn rows_of(deny_id: &str, digest: &str, payload: &DenyPayload) -> rusqlite::Result<Vec<StoredRow>> {
    let text = String::from_utf8(payload.canonical_bytes().to_vec())
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    let packages = payload
        .rows()
        .iter()
        .filter(|row| row.subject().kind == SubjectKind::Package);
    Ok(packages
        .map(|row| {
            (
                row.subject().id.clone(),
                deny_id.to_owned(),
                digest.to_owned(),
                text.clone(),
            )
        })
        .collect())
}

fn stored_rows_on_conn(conn: &Connection) -> rusqlite::Result<BTreeMap<StoredRow, bool>> {
    conn.prepare("SELECT package, deny_id, record_digest, payload, restored FROM fleet_denies")?
        .query_map([], |row| {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?),
                row.get(4)?,
            ))
        })?
        .collect()
}

/// What can't be represented by bringing back the rules of this computer.
pub(super) fn foreign_on_conn(conn: &Connection) -> rusqlite::Result<Vec<StoredRow>> {
    let mut local = BTreeMap::new();
    let mut foreign = Vec::new();
    for (row, restored) in stored_rows_on_conn(conn)? {
        // A restored row already follows the computer until the guard settles it.
        if restored {
            continue;
        }
        let (_, id, digest, text) = &row;
        let fully_local = if let Some(known) = local.get(id) {
            *known
        } else {
            let yes = match decode(id, text.as_bytes()) {
                Some(payload) => super::fleet_guard::sharing::fully_local_on_conn(
                    conn,
                    &SharedDeny {
                        deny_id: id.clone(),
                        record_digest: digest.clone(),
                        payload,
                        restored,
                    },
                )?,
                None => false,
            };
            local.insert(id.clone(), yes);
            yes
        };
        if !fully_local {
            foreign.push(row);
        }
    }
    Ok(foreign)
}

fn insert_on_conn(conn: &Connection, row: &StoredRow, restored: bool) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "INSERT INTO fleet_denies (package, deny_id, record_digest, payload, restored)
         VALUES (?1,?2,?3,?4,?5)",
    )?
    .execute((&row.0, &row.1, &row.2, &row.3, restored))?;
    Ok(())
}

/// What a step knows beside the "Don't allow" that count now.
pub(super) struct Decided {
    /// Restored rows that go: the document knows their record, or a new one says the same.
    pub settled: BTreeSet<String>,
    /// This computer left its group or came into another one. What counted only because of the
    /// old group ends then, although nobody took it back.
    pub group_changed: bool,
    pub now: i64,
}

/// Let the table hold exactly these, and the restored ones that nobody has decided about. One
/// that names several plugins has a row for each. One that names none has nothing to stop here.
///
/// The journal is written before the caller's transaction commits. If the commit fails then, a
/// "Don't allow" can come back at the next start that never counted, but none is lost.
pub(super) fn follow_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    denies: &[DenyInForce],
    decided: Decided,
) -> rusqlite::Result<()> {
    follow_with_carried_on_conn(store, conn, denies, decided, Vec::new())
}

pub(super) fn follow_with_carried_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    denies: &[DenyInForce],
    decided: Decided,
    carried: Vec<StoredRow>,
) -> rusqlite::Result<()> {
    let mut wanted = BTreeMap::new();
    for deny in denies {
        for row in rows_of(&deny.id, &deny.digest, &deny.payload)? {
            wanted.insert(row, false);
        }
    }
    let known: BTreeSet<&str> = denies.iter().map(|deny| deny.id.as_str()).collect();
    let carried_ids: BTreeSet<_> = carried.iter().map(|row| row.1.clone()).collect();
    for row in carried {
        if !known.contains(row.1.as_str()) && !decided.settled.contains(&row.1) {
            wanted.insert(row, true);
        }
    }
    let stored = stored_rows_on_conn(conn)?;
    for (row, restored) in &stored {
        let id = row.1.as_str();
        if *restored && !known.contains(id) && !decided.settled.contains(id) {
            wanted.insert(row.clone(), true);
        }
    }
    // The apps are told about every change of this table, and most steps change nothing here.
    if stored == wanted {
        return Ok(());
    }
    conn.execute("DELETE FROM fleet_denies", [])?;
    for (row, restored) in &wanted {
        insert_on_conn(conn, row, *restored)?;
    }

    let mut entries = BTreeMap::new();
    for row in wanted.keys().filter(|row| !stored.contains_key(*row)) {
        entries.insert(row.1.clone(), Some(restriction(row)));
    }
    let still: BTreeSet<&str> = wanted.keys().map(|row| row.1.as_str()).collect();
    let ended: BTreeSet<&str> = stored
        .keys()
        .map(|row| row.1.as_str())
        .filter(|id| !still.contains(id))
        .collect();
    let restrictions = store.restriction_journal();
    for deny_id in ended.iter().copied().chain(
        carried_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !ended.contains(id)),
    ) {
        if decided.group_changed {
            // Recorded as rules of this computer first, so that no moment is left in which a
            // restored store has neither.
            bring_back_on_conn(conn, deny_id, restrictions.as_deref(), decided.now)?;
        }
        conn.execute("DELETE FROM fleet_deny_origins WHERE deny_id=?1", [deny_id])?;
        if ended.contains(deny_id) {
            entries.insert(deny_id.to_owned(), None);
        }
    }
    let Some(path) = store.shared_deny_journal() else {
        return Ok(());
    };
    // The new ones first: when one record takes the place of another, a file that was cut off
    // in between has both.
    let (set, lifted): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .map(|(deny_id, restriction)| Entry {
            deny_id,
            restriction,
            at_ms: decided.now,
        })
        .partition(|entry| entry.restriction.is_some());
    journal::append(&path, &[set, lifted].concat())
}

fn restriction(row: &StoredRow) -> SharedRestriction {
    SharedRestriction {
        record_digest: row.2.clone(),
        payload: row.3.clone(),
    }
}

/// Remember that this rule of this computer went into a shared "Don't allow".
pub(super) fn remember_origin_on_conn(
    conn: &Connection,
    deny_id: &str,
    owner: &str,
    rule_id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO fleet_deny_origins (deny_id, owner, rule_id) VALUES (?1,?2,?3)",
        (deny_id, owner, rule_id),
    )?;
    Ok(())
}

/// When the first rule of this computer went into this shared "Don't allow". That is also the
/// date of its record.
pub(super) fn shared_at_on_conn(conn: &Connection, deny_id: &str) -> Option<i64> {
    conn.query_row(
        "SELECT min(coalesce(r.revoked_at_ms, e.revoked_at_ms)) FROM fleet_deny_origins o
         LEFT JOIN target_rules r USING (owner, rule_id)
         LEFT JOIN email_rules e USING (owner, rule_id) WHERE o.deny_id=?1",
        [deny_id],
        |row| row.get(0),
    )
    .unwrap_or_default()
}

/// Another record takes the place of this one.
pub(super) fn move_origins_on_conn(
    conn: &Connection,
    from: &str,
    to: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO fleet_deny_origins (deny_id, owner, rule_id)
         SELECT ?2, owner, rule_id FROM fleet_deny_origins WHERE deny_id=?1",
        (from, to),
    )?;
    conn.execute("DELETE FROM fleet_deny_origins WHERE deny_id=?1", [from])?;
    Ok(())
}

/// What the person said on this computer counts here on its own again.
fn bring_back_on_conn(
    conn: &Connection,
    deny_id: &str,
    restrictions: Option<&Path>,
    now: i64,
) -> rusqlite::Result<()> {
    let origins: Vec<(String, String)> = conn
        .prepare("SELECT owner, rule_id FROM fleet_deny_origins WHERE deny_id=?1 ORDER BY rule_id")?
        .query_map([deny_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (owner, rule_id) in origins {
        // An id belongs to one of the two tables only.
        if super::target_rules::bring_back_deny_on_conn(conn, &owner, &rule_id, now)? {
            super::restrictions::record_deny_rule(conn, restrictions, &rule_id, true)?;
        } else if super::email_rules::bring_back_block_on_conn(conn, &owner, &rule_id, now)? {
            super::restrictions::record_email_block(conn, restrictions, &rule_id, true)?;
        }
    }
    Ok(())
}

impl PlexusStore {
    /// Whether only one of the person's devices can take back what this row says: a shared
    /// "Don't allow", or a rule of this computer that went into one. A page that was read before
    /// still shows the rule, and "removed" would be wrong: it goes on counting.
    pub fn needs_lift(&self, row_id: &str) -> Result<bool, StoreError> {
        if RowKind::of(row_id) == RowKind::SharedDeny {
            return Ok(true);
        }
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_deny_origins WHERE rule_id=?1)",
                [row_id],
                |row| row.get(0),
            )
        })
    }

    pub(super) fn shared_deny_journal(&self) -> Option<PathBuf> {
        self.grant_journal
            .as_ref()
            .map(|path| path.with_file_name(journal::NAME))
    }
}

/// Put back what the journal has in force and the store lacks, then record what the store holds
/// and the journal has never heard of, such as what a version without the journal took in. One
/// that the journal says has ended stays in a restored store: the document decides about it.
pub(super) fn restore(
    store: &SqliteStore,
    path: &Path,
    last: &LastWords,
) -> Result<(), StoreError> {
    let stored = store.with_read(stored_rows_on_conn)?;
    let here: BTreeSet<&str> = stored.keys().map(|row| row.1.as_str()).collect();
    let mut missing = Vec::new();
    for (deny_id, set) in last {
        let Some(set) = set.as_ref().filter(|_| !here.contains(deny_id.as_str())) else {
            continue;
        };
        let payload = decode(deny_id, set.payload.as_bytes()).ok_or_else(|| {
            StoreError::Backend("a recorded shared \"Don't allow\" can't be read".into())
        })?;
        let rows = rows_of(deny_id, &set.record_digest, &payload)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        missing.extend(rows);
    }
    // Opening a copied store must not take the writer role for nothing.
    if !missing.is_empty() {
        store.with_conn_fenced(|tx| {
            // A record can have two rows for one plugin, and the table has one.
            let missing: BTreeSet<_> = missing.iter().collect();
            missing
                .into_iter()
                .try_for_each(|row| insert_on_conn(tx, row, true))
        })?;
        tracing::info!(
            target: "governance",
            restriction_count = missing.len(),
            "put back shared \"Don't allow\" that the database lacked but the journal beside it had in force"
        );
    }
    let now = now_ms();
    let unrecorded: BTreeMap<&str, Entry> = stored
        .keys()
        .filter(|row| !last.contains_key(&row.1))
        .map(|row| {
            let entry = Entry {
                deny_id: row.1.clone(),
                restriction: Some(restriction(row)),
                at_ms: now,
            };
            (row.1.as_str(), entry)
        })
        .collect();
    let unrecorded: Vec<_> = unrecorded.into_values().collect();
    journal::append(path, &unrecorded).map_err(|error| StoreError::Backend(error.to_string()))
}

/// Every shared "Don't allow", or those about one plugin, by id.
pub(crate) fn read_on_conn(
    conn: &Connection,
    package: Option<&str>,
) -> rusqlite::Result<Vec<SharedDeny>> {
    conn.prepare_cached(
        "SELECT DISTINCT deny_id, record_digest, payload, restored FROM fleet_denies
         WHERE ?1 IS NULL OR package=?1 ORDER BY deny_id",
    )?
    .query_map([package], SharedDeny::read)?
    .collect()
}

/// The ids of those that the document didn't know at the last step.
pub(super) fn restored_on_conn(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare_cached("SELECT DISTINCT deny_id FROM fleet_denies WHERE restored=1")?
        .query_map([], |row| row.get(0))?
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
