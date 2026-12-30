use super::*;

/// Internal order is never used as a receipt on the wire.
pub(crate) type Position = i64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub batch_ref: String,
    pub position: String,
    pub count: usize,
    pub checked_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchResult {
    Batch(Batch),
    BatchChanged {
        revision: String,
        batch_ref: String,
        position: String,
    },
    Nothing {
        position: Option<String>,
        more: bool,
    },
    PositionReset,
    SettlementRefused,
}

#[derive(Clone, Copy)]
pub struct BatchRequest<'a> {
    pub assignment_id: &'a str,
    pub revision: &'a str,
    pub accepted_position: Option<&'a str>,
    pub discard_batch_ref: Option<&'a str>,
    pub settle_previous: Option<PreviousSettlement<'a>>,
}

#[derive(Clone, Copy)]
pub struct PreviousSettlement<'a> {
    pub revision: &'a str,
    pub position: &'a str,
    pub batch_ref: &'a str,
    pub disposition: PreviousDisposition,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PreviousDisposition {
    Accepted,
    Discard,
}

#[derive(Clone, Copy)]
pub struct ListScope<'a> {
    pub assignment_id: &'a str,
    pub revision: &'a str,
    pub batch_ref: Option<&'a str>,
    pub cursor: Option<&'a str>,
}

#[derive(PartialEq, Eq)]
pub struct Candidate {
    pub(crate) message: String,
    pub(crate) position: Position,
    pub(crate) receipt_ms: i64,
    pub(crate) allowance_ms: u32,
}

pub(crate) struct Pending {
    pub revision: String,
    pub batch_ref: String,
    pub position: Position,
    pub position_ref: String,
    pub checked_at_ms: i64,
    pub created_ms: i64,
    pub first_receipt_ms: i64,
    pub last_receipt_ms: i64,
    pub changed: bool,
    pub count: usize,
}

pub(crate) enum BatchWork {
    Reset,
    SettlementRefused,
    Changed(Pending),
    Check {
        pending: Option<Pending>,
        accepted: Position,
        candidates: Vec<Candidate>,
    },
}

pub(crate) struct PageWork {
    pub candidates: Vec<Candidate>,
    pub has_more: bool,
}

pub(crate) struct BatchCheck<'a> {
    pub pending: Option<&'a Pending>,
    pub accepted: Position,
    pub through: Option<Position>,
    pub kept: &'a [&'a Candidate],
    pub gone: &'a [&'a Candidate],
    pub now_ms: i64,
    pub supplied_position: Option<&'a str>,
}

impl Store {
    pub(crate) fn prepare_batch(
        &self,
        route: &Route,
        request: BatchRequest<'_>,
        now_ms: i64,
        limit: u32,
    ) -> Result<BatchWork, StoreError> {
        self.db
            .with_conn_fenced(|tx| {
                if !current(tx, route)? {
                    return Ok(None);
                }
                let mut accepted = accepted_position(tx, route)?;
                let mut pending = load_pending(tx, route)?;
                if let Some(expired) = pending
                    .as_ref()
                    .filter(|batch| batch.created_ms <= now_ms - RETENTION)
                {
                    expire_batch(tx, route, expired)?;
                    return Ok(Some(BatchWork::Reset));
                }
                let supplied = match request.accepted_position {
                    None => None,
                    Some(reference) => {
                        let Some(position) = resolve_position(tx, route, reference)? else {
                            reset(tx, route, now_ms)?;
                            return Ok(Some(BatchWork::Reset));
                        };
                        Some(position)
                    }
                };
                let mut settled_previous = false;
                let retry = match request.settle_previous {
                    Some(settle) => {
                        if tx.query_row("SELECT settlement_lost FROM assignments WHERE id=?1", [&route.id], |row| row.get::<_, bool>(0))? {
                            reset(tx, route, now_ms)?;
                            return Ok(Some(BatchWork::Reset));
                        }
                        repeated_settlement(tx, route, settle)?
                    }
                    None => false,
                };
                if let Some(previous) = pending
                    .as_ref()
                    .filter(|p| p.revision != route.history.revision())
                {
                    // Settle the exact old batch without granting access to the
                    // old revision or allowing this request to consume a new one.
                    let Some(settle) = request.settle_previous.filter(|s| {
                        request.accepted_position.is_none()
                            && s.revision == previous.revision
                            && s.position == previous.position_ref
                            && s.batch_ref == previous.batch_ref
                    }) else {
                        return Ok(Some(BatchWork::Changed(pending.expect("batch was loaded"))));
                    };
                    if settle.disposition == PreviousDisposition::Accepted {
                        accepted = accepted.max(previous.position);
                    }
                    tx.execute("INSERT OR REPLACE INTO last_settlement(assignment,revision,position_ref,batch_ref,accepted)
                        VALUES (?1,?2,?3,?4,?5)", params![route.id, settle.revision, settle.position, settle.batch_ref,
                        settle.disposition == PreviousDisposition::Accepted])?;
                    settled_previous = true;
                } else if request.settle_previous.is_some() && !retry {
                    return Ok(Some(BatchWork::SettlementRefused));
                } else if request.settle_previous.is_none()
                    && let Some(position) = supplied.filter(|p| *p > accepted)
                {
                    if !pending
                        .as_ref()
                        .is_some_and(|p| Some(p.position_ref.as_str()) == request.accepted_position)
                    {
                        reset(tx, route, now_ms)?;
                        return Ok(Some(BatchWork::Reset));
                    }
                    accepted = position;
                }
                if let Some(p) = pending.as_mut() {
                    if settled_previous
                        || p.position <= accepted
                        || request.settle_previous.is_none()
                            && request.discard_batch_ref == Some(p.batch_ref.as_str())
                            && p.changed
                    {
                        let preserve = p.position <= accepted;
                        if preserve {
                            tx.execute(
                                "UPDATE batches SET settled=1 WHERE reference=?1 AND revision=?2",
                                params![p.batch_ref, route.history.revision()],
                            )?;
                        }
                        tx.execute(
                            "DELETE FROM batches WHERE reference=?1 AND NOT settled",
                            [&p.batch_ref],
                        )?;
                        tx.execute(
                            "UPDATE assignments SET accepted=?2 WHERE id=?1",
                            params![route.id, accepted],
                        )?;
                        pending = None;
                    } else if p.changed {
                        tx.execute(
                            "UPDATE batches SET changed=1 WHERE reference=?1",
                            [&p.batch_ref],
                        )?;
                        return Ok(Some(BatchWork::Changed(pending.expect("batch was loaded"))));
                    }
                }
                let candidates = if let Some(p) = pending.as_ref() {
                    load_candidates(tx, &route.id, 0, now_ms, limit, Some(&p.batch_ref))?
                } else {
                    load_candidates(tx, &route.id, accepted, now_ms, limit, None)?
                };
                Ok(Some(BatchWork::Check {
                    pending,
                    accepted,
                    candidates,
                }))
            })?
            .ok_or(StoreError::Stale)
    }

    /// Only call after every fresh check succeeded. A retryable provider
    /// failure cannot make a partial batch visible or skip a candidate.
    pub(crate) fn finish_batch(
        &self,
        route: &Route,
        finish: BatchCheck<'_>,
    ) -> Result<BatchResult, StoreError> {
        self.db.with_conn_fenced(|tx| {
            if !current(tx, route)? || accepted_position(tx, route)? != finish.accepted { return Ok(None); }
            let live = load_pending(tx, route)?;
            if live.as_ref().map(|p| p.batch_ref.as_str()) != finish.pending.map(|p| p.batch_ref.as_str()) { return Ok(None); }
            mark_gone(tx, route, finish.gone)?;
            if let Some(pending) = live {
                if pending.created_ms <= finish.now_ms - RETENTION {
                    expire_batch(tx, route, &pending)?;
                    return Ok(Some(BatchResult::PositionReset));
                }
                if pending.changed || pending.count != finish.kept.len() || !still_present(tx, route, finish.kept, finish.now_ms)? {
                    tx.execute("UPDATE batches SET changed=1 WHERE reference=?1", [&pending.batch_ref])?;
                    return Ok(Some(changed(pending)));
                }
                return Ok(Some(BatchResult::Batch(Batch {
                    batch_ref: pending.batch_ref, position: pending.position_ref, count: pending.count,
                    checked_at_ms: pending.checked_at_ms,
                })));
            }
            if !still_present(tx, route, finish.kept, finish.now_ms)? { return Ok(None); }
            let position = finish.through.unwrap_or(finish.accepted);
            if finish.kept.is_empty() {
                tx.execute("UPDATE assignments SET accepted=?2 WHERE id=?1", params![route.id,position])?;
                let more = position > finish.accepted
                    && !load_candidates(tx, &route.id, position, finish.now_ms, 1, None)?.is_empty();
                let position = if position > finish.accepted {
                    Some(issue_position(tx, route, position)?)
                } else {
                    finish.supplied_position.map(str::to_owned)
                };
                return Ok(Some(BatchResult::Nothing { position, more }));
            }
            let batch_ref = reference();
            let position_ref = issue_position(tx, route, position)?;
            let checked_at_ms: i64 = tx.query_row("SELECT last_finished_ms FROM assignments WHERE id=?1", [&route.id], |row| row.get(0))?;
            let first_receipt_ms = finish.kept.iter().map(|message| message.receipt_ms).min().expect("batch is not empty");
            let last_receipt_ms = finish.kept.iter().map(|message| message.receipt_ms).max().expect("batch is not empty");
            tx.execute("INSERT INTO batches(assignment,reference,revision,position,position_ref,checked_at_ms,created_ms,first_receipt_ms,last_receipt_ms)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)", params![route.id,batch_ref,route.history.revision(),position,position_ref,checked_at_ms,finish.now_ms,first_receipt_ms,last_receipt_ms])?;
            for candidate in finish.kept {
                tx.execute("INSERT INTO batch_members VALUES (?1,?2)", params![batch_ref,candidate.position])?;
            }
            Ok(Some(BatchResult::Batch(Batch { batch_ref, position: position_ref, count: finish.kept.len(), checked_at_ms })))
        })?.ok_or(StoreError::Stale)
    }

    pub(crate) fn candidates(
        &self,
        route: &Route,
        scope: ListScope<'_>,
        now_ms: i64,
        limit: u32,
    ) -> Result<PageWork, StoreError> {
        self.db.with_read(|conn| {
            if !current(conn, route)? { return Ok(Err(StoreError::Stale)); }
            if !batch_scope_current(conn, route, scope.batch_ref, now_ms)? {
                return Ok(Err(if scope.cursor.is_some() { StoreError::InvalidCursor } else { StoreError::Stale }));
            }
            let through = if let Some(cursor) = scope.cursor {
                let through = conn.query_row("SELECT through_position FROM page_refs WHERE assignment=?1 AND reference=?2 AND batch IS ?3 AND deadline_ms>?4",
                    params![route.id,cursor,scope.batch_ref,now_ms], |row| row.get(0)).optional()?;
                let Some(through) = through else { return Ok(Err(StoreError::InvalidCursor)); };
                through
            } else { 0 };
            let mut candidates = load_candidates(conn, &route.id, through, now_ms, limit + 1, scope.batch_ref)?;
            let has_more = candidates.len() > limit as usize;
            if has_more { candidates.pop(); }
            Ok(Ok(PageWork { candidates, has_more }))
        })?
    }

    pub(crate) fn finish_page(
        &self,
        route: &Route,
        batch: Option<&str>,
        kept: &[&Candidate],
        gone: &[&Candidate],
        cursor_through: Option<Position>,
        now_ms: i64,
    ) -> Result<(Vec<String>, Option<String>), StoreError> {
        self.db.with_conn_fenced(|tx| {
            if !current(tx, route)? || !batch_scope_current(tx, route, batch, now_ms)? || !still_present(tx, route, kept, now_ms)? { return Ok(None); }
            mark_gone(tx, route, gone)?;
            let refs = kept.iter().map(|candidate| {
                tx.execute("INSERT OR IGNORE INTO message_refs VALUES (?1,?2,?3)", params![reference(),route.id,candidate.position])?;
                tx.query_row("SELECT reference FROM message_refs WHERE assignment=?1 AND position=?2", params![route.id,candidate.position], |row| row.get(0))
            }).collect::<Result<Vec<String>, _>>()?;
            let cursor = cursor_through.map(|through| {
                let cursor = reference();
                tx.execute("INSERT INTO page_refs VALUES (?1,?2,?3,?4,?5)", params![cursor,route.id,batch,through,now_ms.saturating_add(RETENTION)])?;
                Ok::<_, rusqlite::Error>(cursor)
            }).transpose()?;
            Ok(Some((refs,cursor)))
        })?.ok_or(StoreError::Stale)
    }

    pub(crate) fn candidate_ref(
        &self,
        route: &Route,
        reference: &str,
        now_ms: i64,
    ) -> Result<Option<Candidate>, StoreError> {
        Ok(self.db.with_read(|conn| {
            conn.query_row(
                "SELECT m.message,m.position,m.receipt_ms,m.allowance_ms FROM message_refs r
            JOIN admissions m ON m.assignment=r.assignment AND m.position=r.position
            WHERE r.assignment=?1 AND r.reference=?2 AND NOT m.gone AND m.receipt_ms>?3",
                params![route.id, reference, now_ms - RETENTION],
                read_candidate,
            )
            .optional()
        })?)
    }

    pub(crate) fn finish_open(
        &self,
        route: &Route,
        candidate: &Candidate,
        gone: bool,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        Ok(self.db.with_conn_fenced(|tx| {
            if !current(tx, route)? || !still_present(tx, route, &[candidate], now_ms)? {
                return Ok(false);
            }
            if gone {
                mark_gone(tx, route, &[candidate])?;
            }
            Ok(!gone)
        })?)
    }
}

fn current(conn: &Connection, route: &Route) -> rusqlite::Result<bool> {
    Ok(load_route(conn, &route.id)?.as_ref() == Some(route))
}

fn accepted_position(conn: &Connection, route: &Route) -> rusqlite::Result<Position> {
    conn.query_row(
        "SELECT accepted FROM assignments WHERE id=?1",
        [&route.id],
        |row| row.get(0),
    )
}

fn resolve_position(
    conn: &Connection,
    route: &Route,
    reference: &str,
) -> rusqlite::Result<Option<Position>> {
    conn.query_row(
        "SELECT position FROM batch_positions WHERE reference=?1 AND assignment=?2 AND revision=?3",
        params![reference, route.id, route.history.revision()],
        |row| row.get(0),
    )
    .optional()
}

fn repeated_settlement(
    conn: &Connection,
    route: &Route,
    settle: PreviousSettlement<'_>,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM last_settlement WHERE assignment=?1
        AND revision=?2 AND position_ref=?3 AND batch_ref=?4 AND accepted=?5)",
        params![
            route.id,
            settle.revision,
            settle.position,
            settle.batch_ref,
            settle.disposition == PreviousDisposition::Accepted
        ],
        |row| row.get(0),
    )
}

fn issue_position(
    conn: &Connection,
    route: &Route,
    position: Position,
) -> rusqlite::Result<String> {
    let new = reference();
    conn.execute(
        "INSERT INTO batch_positions(reference,assignment,revision,position) VALUES (?1,?2,?3,?4)",
        params![new, route.id, route.history.revision(), position],
    )?;
    Ok(new)
}

fn reset(conn: &Transaction<'_>, route: &Route, now_ms: i64) -> rusqlite::Result<()> {
    // Neither an unknown receipt nor an expired proof authorizes a replay. Set
    // both the receipt-time and position floors before returning the warning.
    let from = conn
        .query_row(
            "SELECT last_finished_ms FROM assignments WHERE id=?1",
            [&route.id],
            |row| row.get::<_, Option<i64>>(0),
        )?
        .unwrap_or(route.floor_ms)
        .max(route.floor_ms)
        .min(now_ms);
    note_gap(conn, &route.id, from, now_ms)?;
    conn.execute(
        "UPDATE assignments SET floor_ms=MAX(floor_ms,?2), accepted=high, settlement_lost=0 WHERE id=?1",
        params![route.id, now_ms],
    )?;
    conn.execute("DELETE FROM batches WHERE assignment=?1", [&route.id])?;
    conn.execute(
        "DELETE FROM last_settlement WHERE assignment=?1",
        [&route.id],
    )?;
    conn.execute(
        "DELETE FROM batch_positions WHERE assignment=?1",
        [&route.id],
    )?;
    conn.execute("DELETE FROM message_refs WHERE assignment=?1", [&route.id])?;
    conn.execute("DELETE FROM page_refs WHERE assignment=?1", [&route.id])?;
    Ok(())
}

fn expire_batch(conn: &Transaction<'_>, route: &Route, batch: &Pending) -> rusqlite::Result<()> {
    // The old batch's end is still known. Retire that range, not subsequent
    // matches for which the source has never given the caller a receipt.
    note_gap(
        conn,
        &route.id,
        batch.first_receipt_ms,
        batch.last_receipt_ms.saturating_add(1),
    )?;
    conn.execute(
        "UPDATE assignments SET accepted=MAX(accepted,?2) WHERE id=?1",
        params![route.id, batch.position],
    )?;
    conn.execute("DELETE FROM batches WHERE reference=?1", [&batch.batch_ref])?;
    Ok(())
}

fn load_pending(conn: &Connection, route: &Route) -> rusqlite::Result<Option<Pending>> {
    conn.query_row(
        "SELECT reference,position,created_ms,changed,revision,position_ref,checked_at_ms,
         first_receipt_ms,last_receipt_ms,(SELECT count(*) FROM batch_members m WHERE m.reference=b.reference)
         FROM batches b WHERE assignment=?1 AND NOT settled",
        [&route.id],
        |row| {
            Ok(Pending {
                revision: row.get(4)?,
                batch_ref: row.get(0)?,
                position: row.get(1)?,
                created_ms: row.get(2)?,
                changed: row.get(3)?,
                position_ref: row.get(5)?,
                checked_at_ms: row.get(6)?,
                first_receipt_ms: row.get(7)?,
                last_receipt_ms: row.get(8)?,
                count: row.get::<_, u32>(9)? as usize,
            })
        },
    )
    .optional()
}

pub(crate) fn changed(pending: Pending) -> BatchResult {
    BatchResult::BatchChanged {
        revision: pending.revision,
        batch_ref: pending.batch_ref,
        position: pending.position_ref,
    }
}

fn batch_scope_current(
    conn: &Connection,
    route: &Route,
    batch: Option<&str>,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    let Some(batch) = batch else {
        return Ok(true);
    };
    conn.query_row("SELECT EXISTS(SELECT 1 FROM batches WHERE assignment=?1 AND reference=?2 AND revision=?3 AND created_ms>?4)",
        params![route.id,batch,route.history.revision(),now_ms-RETENTION], |row| row.get(0))
}

fn load_candidates(
    conn: &Connection,
    assignment: &str,
    through: Position,
    now_ms: i64,
    limit: u32,
    batch: Option<&str>,
) -> rusqlite::Result<Vec<Candidate>> {
    let mut statement = conn.prepare("SELECT message,position,receipt_ms,allowance_ms FROM admissions a
        WHERE a.assignment=?1 AND a.position>?2 AND a.receipt_ms>?3 AND NOT gone
        AND (?5 IS NULL OR EXISTS (SELECT 1 FROM batch_members m WHERE m.reference=?5 AND m.position=a.position))
        ORDER BY a.position LIMIT ?4")?;
    statement
        .query_map(
            params![assignment, through, now_ms - RETENTION, limit, batch],
            read_candidate,
        )?
        .collect()
}

fn read_candidate(row: &rusqlite::Row<'_>) -> rusqlite::Result<Candidate> {
    Ok(Candidate {
        message: row.get(0)?,
        position: row.get(1)?,
        receipt_ms: row.get(2)?,
        allowance_ms: row.get(3)?,
    })
}

fn still_present(
    conn: &Connection,
    route: &Route,
    candidates: &[&Candidate],
    now_ms: i64,
) -> rusqlite::Result<bool> {
    for candidate in candidates {
        if candidate.receipt_ms <= now_ms - RETENTION {
            return Ok(false);
        }
        if !conn.query_row("SELECT EXISTS(SELECT 1 FROM admissions WHERE assignment=?1 AND position=?2 AND message=?3 AND NOT gone)",
            params![route.id,candidate.position,candidate.message], |row| row.get::<_, bool>(0))? { return Ok(false); }
    }
    Ok(true)
}

fn mark_gone(
    tx: &Transaction<'_>,
    route: &Route,
    candidates: &[&Candidate],
) -> rusqlite::Result<()> {
    for candidate in candidates {
        tx.execute(
            "UPDATE admissions SET gone=1 WHERE assignment=?1 AND position=?2",
            params![route.id, candidate.position],
        )?;
        tx.execute(
            "DELETE FROM message_refs WHERE assignment=?1 AND position=?2",
            params![route.id, candidate.position],
        )?;
        tx.execute("UPDATE batches SET changed=1 WHERE assignment=?1 AND NOT settled
             AND EXISTS (SELECT 1 FROM batch_members m WHERE m.reference=batches.reference AND m.position=?2)", params![route.id,candidate.position])?;
    }
    Ok(())
}
