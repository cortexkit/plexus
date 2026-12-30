use super::*;

/// A durable ordering key, not an identifier of a message.
pub type Position = i64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub batch_ref: String,
    pub position: Position,
    pub count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchResult {
    Batch(Batch),
    BatchChanged {
        revision: String,
        batch_ref: String,
        position: Position,
    },
    Nothing {
        position: Position,
    },
    PositionReset,
}

#[derive(Clone, Copy)]
pub struct BatchRequest<'a> {
    pub assignment_id: &'a str,
    pub revision: &'a str,
    pub accepted_position: Option<Position>,
    pub discard_batch_ref: Option<&'a str>,
    pub settle_previous: Option<PreviousSettlement<'a>>,
}

#[derive(Clone, Copy)]
pub struct PreviousSettlement<'a> {
    pub revision: &'a str,
    pub position: Position,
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
    pub created_ms: i64,
    pub changed: bool,
    pub count: usize,
}

pub(crate) enum BatchWork {
    Reset,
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
}

impl Store {
    pub(crate) fn prepare_batch(
        &self,
        route: &Route,
        request: BatchRequest<'_>,
        now_ms: i64,
        limit: u32,
    ) -> Result<BatchWork, StoreError> {
        if request
            .accepted_position
            .is_some_and(|position| position < 0)
        {
            return Err(StoreError::Invalid);
        }
        self.db
            .with_conn_fenced(|tx| {
                if !current(tx, route)? {
                    return Ok(None);
                }
                let mut accepted = accepted_position(tx, route)?;
                let mut pending = load_pending(tx, route)?;
                let mut settled_previous = false;
                if let Some(previous) = pending
                    .as_ref()
                    .filter(|p| p.revision != route.history.revision())
                {
                    // A numeric position by itself does not say which revision
                    // was delivered. Settle the exact old batch or leave it in hand.
                    let Some(settle) = request.settle_previous.filter(|s| {
                        request.accepted_position.is_none()
                            && s.revision == previous.revision
                            && s.position == previous.position
                            && s.batch_ref == previous.batch_ref
                    }) else {
                        return Ok(Some(BatchWork::Changed(pending.expect("batch was loaded"))));
                    };
                    if settle.disposition == PreviousDisposition::Accepted {
                        accepted = accepted.max(previous.position);
                    }
                    settled_previous = true;
                } else if request.settle_previous.is_none()
                    && let Some(position) = request.accepted_position.filter(|p| *p > accepted)
                {
                    if !pending.as_ref().is_some_and(|p| p.position == position) {
                        return Ok(Some(BatchWork::Reset));
                    }
                    accepted = position;
                }
                if let Some(p) = pending.as_mut() {
                    let expired = p.created_ms <= now_ms - RETENTION;
                    if settled_previous
                        || p.position <= accepted
                        || request.settle_previous.is_none()
                            && request.discard_batch_ref == Some(p.batch_ref.as_str())
                            && (p.changed || expired)
                    {
                        if expired {
                            note_gap(
                                tx,
                                &route.id,
                                p.created_ms,
                                p.created_ms.saturating_add(RETENTION),
                            )?;
                        }
                        let preserve = p.position <= accepted && !expired;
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
                    } else if expired || p.changed {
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
                if pending.changed || pending.created_ms <= finish.now_ms - RETENTION || pending.count != finish.kept.len() || !still_present(tx, route, finish.kept, finish.now_ms)? {
                    tx.execute("UPDATE batches SET changed=1 WHERE reference=?1", [&pending.batch_ref])?;
                    return Ok(Some(changed(pending)));
                }
                return Ok(Some(BatchResult::Batch(Batch { batch_ref: pending.batch_ref, position: pending.position, count: pending.count })));
            }
            if !still_present(tx, route, finish.kept, finish.now_ms)? { return Ok(None); }
            let position = finish.through.unwrap_or(finish.accepted);
            if finish.kept.is_empty() {
                tx.execute("UPDATE assignments SET accepted=?2 WHERE id=?1", params![route.id,position])?;
                return Ok(Some(BatchResult::Nothing { position }));
            }
            let batch_ref = reference();
            tx.execute("INSERT INTO batches(assignment,reference,revision,position,created_ms) VALUES (?1,?2,?3,?4,?5)", params![route.id,batch_ref,route.history.revision(),position,finish.now_ms])?;
            for candidate in finish.kept {
                tx.execute("INSERT INTO batch_members VALUES (?1,?2)", params![batch_ref,candidate.position])?;
            }
            Ok(Some(BatchResult::Batch(Batch { batch_ref, position, count: finish.kept.len() })))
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
            if !current(conn, route)? || !batch_scope_current(conn, route, scope.batch_ref, now_ms)? { return Ok(None); }
            let through = if let Some(cursor) = scope.cursor {
                let through = conn.query_row("SELECT through_position FROM page_refs WHERE assignment=?1 AND reference=?2 AND batch IS ?3 AND deadline_ms>?4",
                    params![route.id,cursor,scope.batch_ref,now_ms], |row| row.get(0)).optional()?;
                let Some(through) = through else { return Ok(None); };
                through
            } else { 0 };
            let mut candidates = load_candidates(conn, &route.id, through, now_ms, limit + 1, scope.batch_ref)?;
            let has_more = candidates.len() > limit as usize;
            if has_more { candidates.pop(); }
            Ok(Some(PageWork { candidates, has_more }))
        })?.ok_or(StoreError::Stale)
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

fn load_pending(conn: &Connection, route: &Route) -> rusqlite::Result<Option<Pending>> {
    conn.query_row(
        "SELECT reference,position,created_ms,changed,revision,
         (SELECT count(*) FROM batch_members m WHERE m.reference=b.reference)
         FROM batches b WHERE assignment=?1 AND NOT settled",
        [&route.id],
        |row| {
            Ok(Pending {
                revision: row.get(4)?,
                batch_ref: row.get(0)?,
                position: row.get(1)?,
                created_ms: row.get(2)?,
                changed: row.get(3)?,
                count: row.get::<_, u32>(5)? as usize,
            })
        },
    )
    .optional()
}

pub(crate) fn changed(pending: Pending) -> BatchResult {
    BatchResult::BatchChanged {
        revision: pending.revision,
        batch_ref: pending.batch_ref,
        position: pending.position,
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
