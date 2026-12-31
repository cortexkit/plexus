//! Calls of code programs that wait for a person after their first reply, and the results that
//! their carrier collects later (`late_results`).
//!
//! The rows are described in `migrations/open_questions.sql`. Who comes first is decided by one
//! statement on the call's row: the claim that sends it, its withdrawal, the end of its program
//! and the end of its request each change a call that is still `waiting`, and find nothing to
//! change when another one was quicker.

use super::*;

/// How long a result waits for its carrier. Afterwards only its identity stays.
const RESULT_KEPT_MS: i64 = AUDIT_MILLIS_PER_DAY;
/// The most entries kept for one carrier; the oldest go first.
const RESULTS_PER_CARRIER: i64 = 1_000;
/// How long an ended call is remembered, for a carrier that asks again to take it back.
const ENDED_KEPT_MS: i64 = 7 * AUDIT_MILLIS_PER_DAY;

/// The name that a call's carrier gave it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeldCallKey {
    pub carrier: String,
    pub call_key: String,
}

/// A call of a code program that was answered with `held`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCall {
    pub key: HeldCallKey,
    pub principal: String,
    pub request_id: String,
    /// The name under which the program called the tool.
    pub tool: String,
    pub scope: RequestScope,
    pub run_id: String,
}

/// How far a held call has come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeldState {
    Waiting,
    /// With the outcome, once it's known.
    Sent(Option<String>),
    Withdrawn,
    /// With the reason of a call that never ran, or the outcome of one that did.
    Ended {
        reason: Option<String>,
        outcome: Option<String>,
    },
}

/// What [`PlexusStore::withdraw_held_call`] found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HeldWithdrawal {
    pub scope: RequestScope,
    pub state: HeldState,
}

/// One entry of `late_results`, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LateRow {
    pub seq: u64,
    pub custodian: String,
    pub event_id: String,
    pub kind: String,
    pub call_key: String,
    pub scope_owner: String,
    pub scope_ref: String,
    pub scope_epoch: u64,
    pub reason: Option<String>,
    pub result: Option<String>,
    pub outcome: String,
    pub settled_at_ms: i64,
}

/// One page of a carrier's entries.
#[derive(Debug, PartialEq, Eq)]
pub struct LatePage {
    pub rows: Vec<LateRow>,
    pub more: bool,
}

const HELD_COLUMNS: &str = "carrier, call_key, principal, request_id, tool, scope_owner,
    scope_ref, scope_epoch, agent_id, scope_owner_authorized, run_id";

fn map_held_call(row: &rusqlite::Row<'_>) -> rusqlite::Result<HeldCall> {
    Ok(HeldCall {
        key: HeldCallKey {
            carrier: row.get(0)?,
            call_key: row.get(1)?,
        },
        principal: row.get(2)?,
        request_id: row.get(3)?,
        tool: row.get(4)?,
        scope: RequestScope {
            owner: row.get(5)?,
            scope_ref: row.get(6)?,
            scope_epoch: epoch_from_sql(row.get(7)?),
            agent_id: Some(row.get(8)?),
            flow_id: None,
            // A run's stamp never acts by ordinary delegation.
            delegates: false,
            owner_authorized: row.get(9)?,
        },
        run_id: row.get(10)?,
    })
}

const LATE_COLUMNS: &str = "seq, custodian, event_id, kind, call_key, scope_owner, scope_ref,
    scope_epoch, reason, result, outcome, settled_at_ms";

fn map_late_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LateRow> {
    Ok(LateRow {
        seq: epoch_from_sql(row.get(0)?),
        custodian: row.get(1)?,
        event_id: row.get(2)?,
        kind: row.get(3)?,
        call_key: row.get(4)?,
        scope_owner: row.get(5)?,
        scope_ref: row.get(6)?,
        scope_epoch: epoch_from_sql(row.get(7)?),
        reason: row.get(8)?,
        result: row.get(9)?,
        outcome: row.get(10)?,
        settled_at_ms: row.get(11)?,
    })
}

/// Whether a call of a code program still waits for this request.
pub(super) fn is_waited_for_on_conn(
    conn: &Connection,
    principal: &str,
    request_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM held_program_calls
         WHERE principal=?1 AND request_id=?2 AND state='waiting')",
        (principal, request_id),
        |row| row.get(0),
    )
}

/// Let the last call go: the request becomes an open question of its Fonso, and Approvals still
/// has to hear that nobody holds the call any more.
fn leave_question_on_conn(
    conn: &Connection,
    principal: &str,
    request_id: &str,
) -> rusqlite::Result<()> {
    if is_waited_for_on_conn(conn, principal, request_id)? {
        return Ok(());
    }
    // Nothing is sent by itself any more, so the scheduler's note to try again goes, too.
    conn.execute(
        "UPDATE action_requests SET card_caller='gone', scope_outcome=NULL
         WHERE principal=?1 AND request_id=?2 AND status IN ('pending','approved')
           AND card_caller='waits'",
        (principal, request_id),
    )?;
    Ok(())
}

/// Take the approval's one use for this call. Answers false when the call isn't waiting any
/// more, and then nothing may be sent for it.
pub(super) fn claim_held_call_on_conn(
    conn: &Connection,
    key: &HeldCallKey,
    request_id: &str,
    attempt: &str,
) -> rusqlite::Result<bool> {
    Ok(conn.execute(
        "UPDATE held_program_calls SET state='sent', attempt=?4
         WHERE carrier=?1 AND call_key=?2 AND request_id=?3 AND state='waiting'",
        (&key.carrier, &key.call_key, request_id, attempt),
    )? == 1)
}

/// The claim was undone before anything left, so the call waits again.
pub(super) fn unclaim_held_call_on_conn(
    conn: &Connection,
    request_id: &str,
    attempt: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE held_program_calls SET state='waiting', attempt=NULL
         WHERE request_id=?1 AND attempt=?2 AND state='sent'",
        (request_id, attempt),
    )?;
    Ok(())
}

fn add_late_row_on_conn(
    conn: &Connection,
    call: &HeldCall,
    kind: &str,
    reason: Option<&str>,
    result: Option<&str>,
    outcome: &str,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO late_results(custodian, event_id, kind, call_key, scope_owner, scope_ref,
                                  scope_epoch, reason, result, outcome, settled_at_ms)
         VALUES (?1, 'held:' || ?1 || ':' || ?2, ?3, ?2, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(event_id) DO NOTHING",
        rusqlite::params![
            call.key.carrier,
            call.key.call_key,
            kind,
            call.scope.owner,
            call.scope.scope_ref,
            epoch_to_sql(call.scope.scope_epoch),
            reason,
            result,
            outcome,
            now,
        ],
    )?;
    trim_carrier_on_conn(conn, &call.key.carrier)
}

fn trim_carrier_on_conn(conn: &Connection, carrier: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM late_results WHERE seq IN (SELECT seq FROM late_results
             WHERE custodian=?1 ORDER BY seq DESC LIMIT -1 OFFSET ?2)",
        (carrier, RESULTS_PER_CARRIER),
    )?;
    Ok(())
}

fn settle_lost_calls_on_conn(conn: &Connection, request_id: Option<&str>) -> rusqlite::Result<()> {
    let now = now_ms();
    let lost = conn
        .prepare(&format!(
            "SELECT {HELD_COLUMNS},
                (SELECT settled_outcome FROM action_requests r
                 WHERE r.principal=h.principal AND r.request_id=h.request_id)
             FROM held_program_calls h
             WHERE state='sent' AND (?1 IS NULL OR h.request_id=?1)"
        ))?
        .query_map([request_id], |row| {
            Ok((map_held_call(row)?, row.get::<_, Option<String>>(11)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (call, settled) in lost {
        let outcome = settled.unwrap_or_else(|| WITHDRAW_OUTCOME_UNKNOWN.into());
        conn.execute(
            "UPDATE held_program_calls SET state='ended', outcome=?3, ended_at_ms=?4
             WHERE carrier=?1 AND call_key=?2",
            (&call.key.carrier, &call.key.call_key, &outcome, now),
        )?;
        add_late_row_on_conn(conn, &call, "result", None, None, &outcome, now)?;
    }
    Ok(())
}

impl PlexusStore {
    /// Keep a call as waiting for the request `call.request_id`. Answers false when the request
    /// has ended meanwhile, and then the call must get its answer at once.
    ///
    /// The same call arriving again under its key changes nothing.
    pub(crate) fn hold_program_call(&self, call: &HeldCall, now: i64) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let open = conn.execute(
                &format!(
                    "UPDATE action_requests SET card_caller='waits'
                     WHERE principal=?1 AND request_id=?2 AND status IN ('pending','approved')
                       AND {}",
                    open_questions::not_over_sql("?3")
                ),
                (&call.principal, &call.request_id, now),
            )?;
            if open == 0 {
                return Ok(false);
            }
            conn.execute(
                "INSERT INTO held_program_calls(carrier, call_key, principal, request_id, tool,
                     scope_owner, scope_ref, scope_epoch, agent_id, scope_owner_authorized,
                     run_id, held_at_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(carrier, call_key) DO NOTHING",
                rusqlite::params![
                    call.key.carrier,
                    call.key.call_key,
                    call.principal,
                    call.request_id,
                    call.tool,
                    call.scope.owner,
                    call.scope.scope_ref,
                    epoch_to_sql(call.scope.scope_epoch),
                    call.scope.agent_id.as_deref().unwrap_or_default(),
                    call.scope.owner_authorized,
                    call.run_id,
                    now,
                ],
            )?;
            // A key that was used for a call that is over doesn't wait again.
            conn.query_row(
                "SELECT state='waiting' AND request_id=?3 FROM held_program_calls
                 WHERE carrier=?1 AND call_key=?2",
                (&call.key.carrier, &call.key.call_key, &call.request_id),
                |row| row.get(0),
            )
        })
    }

    /// The calls that wait for a request, the newest first: that one gets the person's yes.
    pub(crate) fn waiting_program_calls(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<Vec<HeldCall>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT {HELD_COLUMNS} FROM held_program_calls
                 WHERE principal=?1 AND request_id=?2 AND state='waiting'
                 ORDER BY held_at_ms DESC, rowid DESC"
            ))?
            .query_map((principal, request_id), map_held_call)?
            .collect()
        })
    }

    /// Whether this call was answered with `held` in this session.
    pub(crate) fn is_held_in(
        &self,
        carrier: &str,
        call_key: &str,
        scope: &CallScope,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM held_program_calls WHERE carrier=?1 AND call_key=?2
                     AND scope_owner=?3 AND scope_ref=?4 AND scope_epoch=?5)",
                (
                    carrier,
                    call_key,
                    &scope.owner,
                    &scope.scope_ref,
                    epoch_to_sql(scope.scope_epoch),
                ),
                |row| row.get(0),
            )
        })
    }

    /// Whether this call was once answered with `held`, whatever became of it.
    pub(crate) fn was_held(&self, carrier: &str, call_key: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM held_program_calls WHERE carrier=?1 AND call_key=?2)",
                (carrier, call_key),
                |row| row.get(0),
            )
        })
    }

    /// Read a held call and, when `allowed` says so, take it back if nothing was sent yet. Its
    /// question stays: when no other call waits for it, it now belongs to the Fonso. A person who
    /// stopped the program wants none of it any more. Then the question ends, too, also with a
    /// yes that nobody has used and when the program's end arrived here first.
    ///
    /// The answer comes from the row that the claim changes as well, so a withdrawal and a yes
    /// at the same moment can't both succeed.
    pub(crate) fn withdraw_held_call(
        &self,
        carrier: &str,
        call_key: &str,
        person_stopped: bool,
        allowed: impl FnOnce(&RequestScope) -> bool,
    ) -> Result<Option<HeldWithdrawal>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let found = conn
                .query_row(
                    &format!(
                        "SELECT {HELD_COLUMNS}, state, reason, outcome FROM held_program_calls
                         WHERE carrier=?1 AND call_key=?2"
                    ),
                    (carrier, call_key),
                    |row| {
                        Ok((
                            map_held_call(row)?,
                            row.get::<_, String>(11)?,
                            row.get::<_, Option<String>>(12)?,
                            row.get::<_, Option<String>>(13)?,
                        ))
                    },
                )
                .optional()?;
            let Some((call, state, reason, outcome)) = found else {
                return Ok(None);
            };
            let mut state = match state.as_str() {
                "waiting" => HeldState::Waiting,
                "sent" => HeldState::Sent(outcome),
                "withdrawn" => HeldState::Withdrawn,
                _ => HeldState::Ended { reason, outcome },
            };
            let is_allowed = allowed(&call.scope);
            if state == HeldState::Waiting && is_allowed {
                conn.execute(
                    "UPDATE held_program_calls SET state='withdrawn', ended_at_ms=?3
                     WHERE carrier=?1 AND call_key=?2",
                    (carrier, call_key, now_ms()),
                )?;
                leave_question_on_conn(conn, &call.principal, &call.request_id)?;
                state = HeldState::Withdrawn;
            }
            let never_ran = match &state {
                HeldState::Withdrawn => true,
                HeldState::Ended { reason, .. } => reason.as_deref() == Some("scope_ended"),
                _ => false,
            };
            if person_stopped
                && is_allowed
                && never_ran
                && !is_waited_for_on_conn(conn, &call.principal, &call.request_id)?
            {
                super::open_questions::end_question_on_conn(
                    conn,
                    &call.principal,
                    &call.request_id,
                    "not_run:person_stopped",
                )?;
            }
            Ok(Some(HeldWithdrawal {
                scope: call.scope,
                state,
            }))
        })
    }

    /// A call that waited inside its own request has given up.
    pub(crate) fn leave_question(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<(), StoreError> {
        self.inner
            .with_conn_fenced(|conn| leave_question_on_conn(conn, principal, request_id))
    }

    /// End a call whose program is over. Its carrier reads that it never ran, and its question
    /// stays for the Fonso. Answers false when the call was sent or taken back before.
    pub(crate) fn end_call_of_ended_program(&self, call: &HeldCall) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let now = now_ms();
            let ended = conn.execute(
                "UPDATE held_program_calls SET state='ended', reason='scope_ended', ended_at_ms=?3
                 WHERE carrier=?1 AND call_key=?2 AND state='waiting'",
                (&call.key.carrier, &call.key.call_key, now),
            )? == 1;
            if ended {
                add_late_row_on_conn(
                    conn,
                    call,
                    "not_started",
                    Some("scope_ended"),
                    None,
                    "scope_ended",
                    now,
                )?;
                leave_question_on_conn(conn, &call.principal, &call.request_id)?;
            }
            Ok(ended)
        })
    }

    /// Store the reply of a call for its carrier to collect, with the bytes that a direct reply
    /// would have had. `outcome` is `ok` or the reply's error code. A call that has ended
    /// already keeps its first outcome.
    pub fn finish_held_call(
        &self,
        call: &HeldCall,
        reply: &str,
        outcome: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let now = now_ms();
            let ended = conn.execute(
                "UPDATE held_program_calls SET state='ended', outcome=?3, ended_at_ms=?4
                 WHERE carrier=?1 AND call_key=?2 AND state IN ('waiting','sent')",
                (&call.key.carrier, &call.key.call_key, outcome, now),
            )? == 1;
            if ended {
                add_late_row_on_conn(conn, call, "result", None, Some(reply), outcome, now)?;
            }
            Ok(ended)
        })
    }

    /// Say what is known of calls that were sent and whose reply is lost, because this program
    /// was stopped or failed in between. They are never sent again. `request_id` limits it to
    /// one request.
    pub fn settle_lost_calls(&self, request_id: Option<&str>) -> Result<(), StoreError> {
        self.inner
            .with_conn_fenced(|conn| settle_lost_calls_on_conn(conn, request_id))
    }

    /// Settle what an earlier start of this program left behind. Besides the lost calls, nobody
    /// waits inside a request of this process any more, so each open card without a held call
    /// belongs to its Fonso.
    ///
    /// Call it once, before any request is served.
    pub fn recover_held_calls(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            settle_lost_calls_on_conn(conn, None)?;
            conn.execute(
                "UPDATE action_requests SET card_caller='gone'
                 WHERE status IN ('pending','approved') AND card_caller='waits'
                   AND elicitation_id IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM held_program_calls h
                       WHERE h.principal=action_requests.principal
                         AND h.request_id=action_requests.request_id AND h.state='waiting')",
                [],
            )?;
            Ok(())
        })
    }

    /// The entries of one carrier after `since`, oldest first. A page also ends when its results
    /// have `max_bytes` together, but its first entry always goes out.
    pub fn late_results(
        &self,
        custodian: &str,
        since: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<LatePage, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(&format!(
                "SELECT {LATE_COLUMNS} FROM late_results WHERE custodian=?1 AND seq>?2 ORDER BY seq"
            ))?;
            let mut found = statement.query_map((custodian, epoch_to_sql(since)), map_late_row)?;
            let mut rows: Vec<LateRow> = Vec::new();
            let mut bytes = 0;
            while let Some(row) = found.next().transpose()? {
                bytes += row.result.as_ref().map_or(0, String::len);
                if rows.len() == limit || (!rows.is_empty() && bytes > max_bytes) {
                    return Ok(LatePage { rows, more: true });
                }
                rows.push(row);
            }
            Ok(LatePage { rows, more: false })
        })
    }

    /// The newest entry that this carrier had, also when it was acknowledged since.
    pub fn late_results_head(&self, custodian: &str) -> Result<u64, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT MAX(COALESCE((SELECT MAX(seq) FROM late_results WHERE custodian=?1),0),
                            COALESCE((SELECT through_seq FROM late_result_acks WHERE custodian=?1),0))",
                [custodian],
                |row| row.get(0).map(epoch_from_sql),
            )
        })
    }

    /// The carrier has everything up to `through`, so the results go.
    pub fn acknowledge_late_results(
        &self,
        custodian: &str,
        through: u64,
    ) -> Result<(), StoreError> {
        let through = epoch_to_sql(through);
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO late_result_acks(custodian, through_seq) VALUES (?1, ?2)
                 ON CONFLICT(custodian) DO UPDATE
                 SET through_seq=MAX(through_seq, excluded.through_seq)",
                (custodian, through),
            )?;
            conn.execute(
                "DELETE FROM late_results WHERE custodian=?1 AND seq<=?2",
                (custodian, through),
            )?;
            Ok(())
        })
    }

    /// Entries whose carrier hasn't been woken yet.
    pub fn unannounced_late_results(&self, limit: usize) -> Result<Vec<LateRow>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT {LATE_COLUMNS} FROM late_results WHERE announced=0 ORDER BY seq LIMIT ?1"
            ))?
            .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], map_late_row)?
            .collect()
        })
    }

    pub fn late_result_announced(&self, seq: u64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE late_results SET announced=1 WHERE seq=?1",
                [epoch_to_sql(seq)],
            )?;
            Ok(())
        })
    }

    /// Drop the result of what nobody collected for a day, keep each carrier to its share, and
    /// forget calls that ended long ago.
    pub fn prune_late_results(&self, now: i64) -> Result<(), StoreError> {
        let is_due = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM late_results
                               WHERE kind<>'expired' AND settled_at_ms<=?1)
                     OR EXISTS(SELECT 1 FROM held_program_calls WHERE ended_at_ms<=?2)
                     OR EXISTS(SELECT 1 FROM late_results GROUP BY custodian HAVING count(*)>?3)",
                (
                    now.saturating_sub(RESULT_KEPT_MS),
                    now.saturating_sub(ENDED_KEPT_MS),
                    RESULTS_PER_CARRIER,
                ),
                |row| row.get::<_, bool>(0),
            )
        })?;
        if !is_due {
            return Ok(());
        }
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE late_results SET kind='expired', result=NULL, reason=NULL
                 WHERE kind<>'expired' AND settled_at_ms<=?1",
                [now.saturating_sub(RESULT_KEPT_MS)],
            )?;
            conn.execute(
                "DELETE FROM held_program_calls WHERE ended_at_ms<=?1",
                [now.saturating_sub(ENDED_KEPT_MS)],
            )?;
            let carriers = conn
                .prepare("SELECT DISTINCT custodian FROM late_results")?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for carrier in carriers {
                trim_carrier_on_conn(conn, &carrier)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "held_calls_tests.rs"]
mod tests;
