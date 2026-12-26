//! Keep what a person refused callers on paired computers across the restore of an older database.
//!
//! Every write that sets or lifts such a refusal records it in `paired_deny_journal`. The start
//! puts back what the database lacks before any call is served, and records what it holds that the
//! journal doesn't know yet.

use super::*;
use crate::paired_deny_journal::{self as journal, Entry, LastWords, Refusal, Subject};
use rusqlite::params;

impl PlexusStore {
    pub(super) fn paired_deny_journal(&self) -> Option<PathBuf> {
        self.grant_journal
            .as_ref()
            .map(|path| path.with_file_name(journal::NAME))
    }
}

/// The refusal in this row, or every one in the store. A row that allows isn't one.
fn entries_on_conn(
    conn: &Connection,
    row_id: Option<&str>,
    in_force: bool,
    at_ms: i64,
) -> rusqlite::Result<Vec<Entry>> {
    conn.prepare(
        "SELECT r.peer_fingerprint,r.pairing_id,r.peer_class,r.selector,r.claim_kind,
                r.canonical_claim_identity,r.owner_principal,r.subject,r.scope,c.created_at_ms,
                r.id,r.claim_json,r.peer_name,r.granted_at_ms,r.card_ref,r.card_refs_json
         FROM federated_rows r LEFT JOIN connections c
           ON c.principal=r.owner_principal AND c.connection_id=r.subject
         WHERE r.effect='deny' AND (?1 IS NULL OR r.id=?1) ORDER BY r.id",
    )?
    .query_map([row_id], |row| {
        let refusal = Refusal {
            row_id: row.get(10)?,
            claim_json: row.get(11)?,
            peer_name: row.get(12)?,
            granted_at_ms: row.get(13)?,
            card_ref: row.get(14)?,
            card_refs: parse_string_list(&row.get::<_, String>(15)?)?,
        };
        Ok(Entry {
            subject: Subject {
                peer_fingerprint: row.get(0)?,
                pairing_id: row.get(1)?,
                peer_class: row.get(2)?,
                selector: row.get(3)?,
                claim_kind: row.get(4)?,
                canonical_claim_identity: row.get(5)?,
                owner_principal: row.get(6)?,
                subject: row.get(7)?,
                scope: row.get(8)?,
                connection_created_at_ms: row.get(9)?,
            },
            refusal: in_force.then_some(refusal),
            at_ms,
        })
    })?
    .collect()
}

/// Record that this refusal is in force, or that it is about to be removed. Call it while the row
/// is in the store. If the append fails, the change fails with it.
pub(super) fn record_on_conn(
    conn: &Connection,
    path: Option<&Path>,
    row_id: &str,
    in_force: bool,
    at_ms: i64,
) -> rusqlite::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let mut entries = entries_on_conn(conn, Some(row_id), in_force, at_ms)?;
    if !in_force {
        // One that couldn't be recorded has no line to lift, and it must stay removable.
        entries.retain(journal::valid);
    }
    journal::append(path, &entries)
}

/// Put back what the journal has in force and the store lacks, then record what the store holds
/// and no line mentions, such as a refusal from before this journal. Returns without writing when
/// the two agree, because opening a copied store must not take the writer role for nothing.
pub(super) fn restore(
    store: &SqliteStore,
    path: &Path,
    last: &LastWords,
) -> Result<(), StoreError> {
    let mut missing = store.with_read(|conn| missing_on_conn(conn, last))?;
    if !missing.is_empty() {
        // An older version of the program doesn't know this journal. What it lifted has only its
        // line among the deletions.
        let mut deleted = BTreeSet::new();
        crate::federated_journal::scan(
            &path.with_file_name(crate::federated_journal::NAME),
            |entry| {
                deleted.extend(entry.row_id);
                Ok(())
            },
        )
        .map_err(StoreError::Backend)?;
        missing.retain(|(_, refusal)| !deleted.contains(&refusal.row_id));
    }
    if !missing.is_empty() {
        store.with_conn_fenced(|tx| {
            missing
                .iter()
                .try_for_each(|(subject, refusal)| put_back_on_conn(tx, subject, refusal))
        })?;
        tracing::info!(
            target: "governance",
            restriction_count = missing.len(),
            "put back refusals for paired computers that the database lacked but the journal beside it had in force"
        );
    }
    let mut unrecorded = store.with_read(|conn| entries_on_conn(conn, None, true, now_ms()))?;
    unrecorded.retain(|entry| journal::valid(entry) && !last.contains_key(&entry.subject));
    journal::append(path, &unrecorded).map_err(|error| StoreError::Backend(error.to_string()))
}

fn missing_on_conn<'a>(
    conn: &Connection,
    last: &'a LastWords,
) -> rusqlite::Result<Vec<(&'a Subject, &'a Refusal)>> {
    let mut lacks = conn.prepare(
        "SELECT (SELECT created_at_ms FROM connections WHERE principal=?7 AND connection_id=?8) IS ?10
            AND NOT EXISTS(SELECT 1 FROM federated_rows
                WHERE peer_fingerprint=?1 AND pairing_id=?2 AND peer_class=?3 AND selector=?4
                  AND claim_kind=?5 AND canonical_claim_identity=?6 AND owner_principal=?7
                  AND subject=?8 AND scope=?9 AND effect='deny')",
    )?;
    let mut missing = Vec::new();
    for (subject, refusal) in last {
        let Some(refusal) = refusal else { continue };
        if lacks.query_row(
            params![
                subject.peer_fingerprint,
                subject.pairing_id,
                subject.peer_class,
                subject.selector,
                subject.claim_kind,
                subject.canonical_claim_identity,
                subject.owner_principal,
                subject.subject,
                subject.scope,
                subject.connection_created_at_ms
            ],
            |row| row.get(0),
        )? {
            missing.push((subject, refusal));
        }
    }
    Ok(missing)
}

fn put_back_on_conn(tx: &Connection, subject: &Subject, refusal: &Refusal) -> rusqlite::Result<()> {
    let refs = serde_json::to_string(&refusal.card_refs)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
    // It takes the place of an allow for the same caller, which can only be older.
    tx.execute(
        "INSERT OR REPLACE INTO federated_rows (id,peer_fingerprint,pairing_id,peer_class,selector,
            claim_kind,canonical_claim_identity,owner_principal,subject,scope,claim_json,peer_name,
            effect,granted_at_ms,card_ref,card_refs_json)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'deny',?13,?14,?15)",
        params![
            refusal.row_id,
            subject.peer_fingerprint,
            subject.pairing_id,
            subject.peer_class,
            subject.selector,
            subject.claim_kind,
            subject.canonical_claim_identity,
            subject.owner_principal,
            subject.subject,
            subject.scope,
            refusal.claim_json,
            refusal.peer_name,
            refusal.granted_at_ms,
            refusal.card_ref,
            refs
        ],
    )?;
    for card_ref in refusal.card_refs.iter().chain([&refusal.card_ref]) {
        tx.execute(
            "INSERT OR IGNORE INTO federated_processed_cards (card_ref) VALUES (?1)",
            [card_ref],
        )?;
        tx.execute(
            "UPDATE federated_card_records SET state='committed'
             WHERE card_ref=?1 AND state='pending'",
            [card_ref],
        )?;
    }
    // A row whose card nobody knows switches the setting for paired reads off for this caller
    // everywhere, and once it's removed, for all callers. This one is known, so its card is noted.
    // The journal doesn't have the call that the card was about, and nothing asks for it any more.
    tx.execute(
        "INSERT INTO federated_card_records (id,standing_choices_offered,peer_fingerprint,
            pairing_id,peer_class,claim_kind,canonical_claim_identity,owner_principal,subject,
            action,args_digest,selector,scope,filed_scope_json,state,card_ref)
         SELECT ?1,1,?2,?3,?4,?5,?6,?7,?8,'','',?9,?10,'{}','committed',?11
         WHERE NOT EXISTS(SELECT 1 FROM federated_card_records WHERE card_ref=?11)",
        params![
            new_id("restored"),
            subject.peer_fingerprint,
            subject.pairing_id,
            subject.peer_class,
            subject.claim_kind,
            subject.canonical_claim_identity,
            subject.owner_principal,
            subject.subject,
            subject.selector,
            subject.scope,
            refusal.card_ref
        ],
    )?;
    Ok(())
}
