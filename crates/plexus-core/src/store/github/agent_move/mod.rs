//! Durable state for the GitHub bot's part of an agent move. Network calls are
//! made outside the store fence; every completion rechecks the cut under it.

mod document;
pub(in crate::storage) mod restored;

use super::PlexusStore;
use cortexkit_role_agent_data::{
    busy::{BusyEntry, BusyState},
    errors::{BusyDetail, BusyRef, Detail, ErrorBody, InvalidStateDetail, RefusalCode},
    idempotency,
    refs::Refs,
    release::ReleaseTarget,
    request::Request,
    step::{self, Step, StepRefusal},
    Op,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};

pub(in crate::storage) use document::{remove_bot, BotKey, MOVE_ACTOR};
pub use document::{Document, DocumentError, FORMAT};

type Decision<T> = Result<T, ErrorBody>;
type SqlDecision<T> = rusqlite::Result<Decision<T>>;

pub fn session_ref(agent: &str, cut: &str) -> String {
    cortexkit_role_llm_runner::session_ref(&cortexkit_role_llm_runner::SessionIdentity {
        runner: "plexus",
        harness: "agent",
        session: &format!("{agent}:{cut}"),
    })
}

pub fn unavailable() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::Unavailable,
        "GitHub bot move state is temporarily unavailable",
    )
}

fn store_failure(error: cortexkit_store::StoreError) -> ErrorBody {
    tracing::warn!(target: "storage", %error, "GitHub bot move store operation failed");
    unavailable()
}

fn invalid_state(detail: InvalidStateDetail) -> ErrorBody {
    ErrorBody::with_typed_detail(
        Detail::InvalidState(detail),
        "The GitHub bot move is at another step",
    )
}

fn json_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

fn agent(request: &Request) -> Option<&str> {
    request
        .refs()?
        .iter()
        .next()
        .map(|reference| reference.r#ref.as_str())
}

fn source_cut(request: &Request) -> Option<&str> {
    match request {
        Request::Import(request) | Request::Activate(request) | Request::Abort(request) => {
            request.source_cut_id.as_ref().map(|cut| cut.as_str())
        }
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BotMoveGate {
    Moving,
    Moved {
        holder_box: Option<String>,
        archive: Option<String>,
    },
}

impl BotMoveGate {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Moving => "agent_moving",
            Self::Moved { .. } => "agent_moved",
        }
    }

    pub fn detail(&self) -> Option<Value> {
        match self {
            Self::Moved {
                holder_box: Some(holder),
                ..
            } => Some(json!({"holder_box": holder})),
            Self::Moved {
                archive: Some(archive),
                ..
            } => Some(json!({"archive": archive})),
            _ => None,
        }
    }
}

pub(in crate::storage) fn bot_move_gate(
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<Option<BotMoveGate>> {
    conn.query_row(
        "SELECT step, holder_box, archive_id FROM agent_moves
         WHERE agent_id=?1 AND ((side='source' AND step IN ('freezing','prepared','exported'))
            OR (step='released' AND app_handle_id IS NOT NULL))
         ORDER BY released_at_ms NULLS FIRST LIMIT 1",
        [agent],
        |row| {
            let step: String = row.get(0)?;
            Ok(if step == "released" {
                BotMoveGate::Moved {
                    holder_box: row.get(1)?,
                    archive: row.get(2)?,
                }
            } else {
                BotMoveGate::Moving
            })
        },
    )
    .optional()
}

/// [`bot_move_gate`] for setting the bot up rather than acting as it. It also
/// covers the computer that is receiving the bot. From `imported` on that
/// computer keeps a fingerprint of the bot's rows, and Entorhinal can name it
/// as the Fonso's home before it asks for the activation. A handle, grant or
/// binding written in between would make the activation refuse for good.
pub(in crate::storage) fn bot_setup_gate(
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<Option<BotMoveGate>> {
    let arriving: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_moves WHERE agent_id=?1 AND step='imported')",
        [agent],
        |row| row.get(0),
    )?;
    if arriving {
        return Ok(Some(BotMoveGate::Moving));
    }
    bot_move_gate(conn, agent)
}

pub(super) fn repository_reserved(conn: &Connection, repository: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_move_repositories WHERE repository=?1)",
        [repository],
        |row| row.get(0),
    )
}

pub(super) fn handle_setup_gate(
    conn: &Connection,
    handle: &str,
) -> rusqlite::Result<Option<BotMoveGate>> {
    let agent: Option<String> = conn
        .query_row(
            "SELECT agent_id FROM github_app_handle WHERE app_handle_id=?1",
            [handle],
            |row| row.get(0),
        )
        .optional()?;
    match agent {
        Some(agent) => bot_setup_gate(conn, &agent),
        None => Ok(None),
    }
}

pub(super) fn bind_gate(
    conn: &Connection,
    handle: &str,
    repositories: &[String],
) -> rusqlite::Result<Option<&'static str>> {
    if let Some(gate) = handle_setup_gate(conn, handle)? {
        return Ok(Some(gate.code()));
    }
    for repository in repositories {
        if repository_reserved(conn, repository)? {
            return Ok(Some("repository_reserved_by_move"));
        }
    }
    Ok(None)
}

struct Blocker {
    code: &'static str,
    reason: String,
    detail: Option<Value>,
}

impl Blocker {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            detail: None,
        }
    }

    fn entry(self) -> BusyEntry {
        let entry = BusyEntry::new(BusyState::Busy)
            .with_reason_code(self.code)
            .with_reason(self.reason);
        match self.detail {
            Some(detail) => entry.with_detail(detail).expect("object"),
            None => entry,
        }
    }

    fn refuse(self, agent: &str) -> ErrorBody {
        ErrorBody::with_typed_detail(
            Detail::Busy(BusyDetail::new(vec![BusyRef::new(
                "agent",
                agent,
                self.reason,
            )
            .with_reason_code(self.code)])),
            "The GitHub bot is busy",
        )
    }
}

pub(crate) type Dispatches = std::sync::Mutex<std::collections::BTreeMap<String, usize>>;

pub(crate) struct DispatchAdmission<'a> {
    dispatches: &'a Dispatches,
    agent: String,
}

impl Drop for DispatchAdmission<'_> {
    fn drop(&mut self) {
        let mut dispatches = self
            .dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut entry = match dispatches.entry(std::mem::take(&mut self.agent)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry,
            std::collections::btree_map::Entry::Vacant(_) => unreachable!("admission is held"),
        };
        *entry.get_mut() -= 1;
        if *entry.get() == 0 {
            entry.remove();
        }
    }
}

fn blocker(conn: &Connection, agent: &str, in_flight: bool) -> rusqlite::Result<Option<Blocker>> {
    if in_flight {
        return Ok(Some(Blocker::new(
            "write_in_flight",
            "A GitHub bot dispatch is still in flight",
        )));
    }
    // A claimant can still settle a transmitted write after its lease expires.
    // Never cut based on a lease's clock; wait for its owner or the sweeper.
    let claimed: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM github_bot_receipt r
         WHERE r.agent_id=?1 AND (r.state='pending' OR (r.state='pending_approval' AND
            EXISTS(SELECT 1 FROM action_requests a WHERE a.agent_id=r.agent_id
               AND a.request_id=r.action_request_id AND a.status IN ('pending','approved')
               AND a.expires_at>?2))) AND
            (claim_owner IS NOT NULL OR EXISTS (SELECT 1 FROM json_each(effects)
               WHERE json_extract(value,'$.dispatch_attempted_at') IS NOT NULL OR json_extract(value,'$.outcome') IS NOT NULL)))",
        params![agent, crate::storage::now_ms()], |row| row.get(0))?;
    if claimed {
        return Ok(Some(Blocker::new(
            "write_in_flight",
            "A GitHub bot write is still in flight",
        )));
    }
    let card: Option<(String, String)> = conn
        .query_row(
            "SELECT repository,card_id FROM github_manifest_binding
         WHERE agent_id=?1 AND card_id IS NOT NULL
           AND state IN ('pending','card_conflict') AND present=1 ORDER BY repository LIMIT 1",
            [agent],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(card.map(|(repository, card)| Blocker {
        code: "approval_open",
        reason: format!("Repository {repository} is waiting for approval card {card}"),
        detail: Some(json!({"refs":[{"repository":repository,"card_id":card}]})),
    }))
}

/// What keeps a bot from taking the place of the one here. An unfinished write or an
/// open card of a bot out of a backup belongs to the time before the backup.
fn arrival_blocker(
    conn: &Connection,
    agent: &str,
    in_flight: bool,
) -> rusqlite::Result<Option<Blocker>> {
    if restored::unused(conn, agent)? {
        return Ok(None);
    }
    blocker(conn, agent, in_flight)
}

fn other_cut(conn: &Connection, agent: &str, cut: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_moves WHERE agent_id=?1 AND cut_id<>?2
        AND step IN ('freezing','prepared','exported','imported'))",
        params![agent, cut],
        |row| row.get(0),
    )
}

struct Record {
    step: Step,
    freezing: bool,
    refs: Refs,
    source_cut: Option<String>,
    body: Option<Vec<u8>>,
    digest: Option<String>,
    baseline: Option<String>,
    vault_loss: Option<bool>,
}

impl Record {
    fn read(conn: &Connection, cut: &str) -> rusqlite::Result<Option<Self>> {
        conn.query_row("SELECT step,refs,source_cut_id,staged,staged_digest,baseline,vault_loss FROM agent_moves WHERE cut_id=?1", [cut], |row| {
            let step: String = row.get(0)?;
            let freezing = step == "freezing";
            Ok(Self {
                step: if freezing { Step::None } else {
                    Step::ALL.into_iter().find(|value| value.as_str() == step).ok_or(rusqlite::Error::InvalidQuery)?
                },
                freezing, refs: serde_json::from_str(&row.get::<_, String>(1)?).map_err(json_error)?,
                source_cut: row.get(2)?, body: row.get(3)?, digest: row.get(4)?, baseline: row.get(5)?, vault_loss: row.get(6)?,
            })
        }).optional()
    }

    fn check(&self, request: &Request) -> Decision<()> {
        if self.freezing && !matches!(request.op(), Op::Prepare | Op::Abort) {
            return Err(invalid_state(InvalidStateDetail::new(Step::None)));
        }
        check_step(request, self.step)?;
        let refs = request.refs().expect("cut request has refs");
        let detail = || InvalidStateDetail::new(self.step).with_refs(self.refs.as_slice().to_vec());
        if self.freezing && !self.refs.same_set(refs) {
            return Err(invalid_state(detail()));
        }
        step::check_ref_set(request.op(), self.step, Some(&self.refs), refs)
            .map_err(invalid_state)?;
        if matches!(request.op(), Op::Abort | Op::Activate)
            && self.source_cut.as_deref() != source_cut(request)
        {
            return Err(invalid_state(InvalidStateDetail::new(self.step)));
        }
        Ok(())
    }
}

fn check_step(request: &Request, current: Step) -> Decision<()> {
    step::advance(request.op(), current)
        .map(|_| ())
        .map_err(|refusal| match refusal {
            StepRefusal::CutUnknown => ErrorBody::new(
                RefusalCode::CutUnknown,
                "No GitHub bot move has started for this cut",
            ),
            StepRefusal::InvalidState { step } => invalid_state(InvalidStateDetail::new(step)),
        })
}

fn cut(request: &Request) -> &str {
    request.cut_id().expect("cut request").as_str()
}

fn replay(conn: &Connection, request: &Request) -> SqlDecision<Option<Value>> {
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT request,reply FROM agent_move_replies WHERE cut_id=?1 AND op=?2",
            params![cut(request), request.op().method()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((saved, response)) = existing else {
        return Ok(Ok(None));
    };
    let saved = Request::decode(
        request.op().method(),
        &serde_json::from_str(&saved).map_err(json_error)?,
    )
    .map_err(|_| rusqlite::Error::InvalidQuery)?;
    match idempotency::compare(&saved, request).refusal() {
        Some(code) => Ok(Err(ErrorBody::new(
            code,
            "The cut already has a different request for this operation",
        ))),
        None => Ok(Ok(Some(
            serde_json::from_str(&response).map_err(json_error)?,
        ))),
    }
}

fn save_reply(conn: &Connection, request: &Request, reply: Value) -> rusqlite::Result<Value> {
    conn.execute(
        "INSERT INTO agent_move_replies(cut_id,op,request,reply) VALUES (?1,?2,?3,?4)",
        params![
            cut(request),
            request.op().method(),
            request.params().to_string(),
            reply.to_string()
        ],
    )?;
    Ok(reply)
}

pub enum Work {
    Replay(Value),
    Continue {
        body: Option<Vec<u8>>,
        digest: Option<String>,
        vault_loss: Option<bool>,
    },
}

fn take_work(conn: &Connection, request: &Request) -> SqlDecision<Work> {
    match replay(conn, request)? {
        Err(error) => return Ok(Err(error)),
        Ok(Some(reply)) => return Ok(Ok(Work::Replay(reply))),
        Ok(None) => (),
    }
    let record = Record::read(conn, cut(request))?;
    let step = match &record {
        Some(record) => record.check(request),
        None => check_step(request, Step::None),
    };
    if let Err(error) = step {
        return Ok(Err(error));
    }
    let (body, digest, vault_loss) = match record {
        Some(record) => (record.body, record.digest, record.vault_loss),
        None => (None, None, None),
    };
    Ok(Ok(Work::Continue {
        body,
        digest,
        vault_loss,
    }))
}

fn staged_document(work: &Work, agent: &str) -> Decision<Option<Document>> {
    let Work::Continue { body, digest, .. } = work else {
        unreachable!("replay already handled")
    };
    let Some(body) = body else {
        return Ok(None);
    };
    if digest
        .as_deref()
        .is_some_and(|digest| crate::jcs::sha256_hex(body) == digest)
    {
        if let Ok(document) = Document::decode(body, agent) {
            return Ok(Some(document));
        }
    }
    Err(ErrorBody::new(
        RefusalCode::DigestMismatch,
        "The staged GitHub bot cut does not match its digest",
    ))
}

fn insert_cut(
    conn: &Connection,
    request: &Request,
    side: Option<&str>,
    step: &str,
) -> rusqlite::Result<()> {
    let refs = serde_json::to_string(request.refs().expect("cut request")).map_err(json_error)?;
    conn.execute("INSERT INTO agent_moves(cut_id,agent_id,side,step,refs,source_cut_id) VALUES (?1,?2,?3,?4,?5,?6)",
        params![cut(request), agent(request), side, step, refs, source_cut(request)])?;
    Ok(())
}

fn finish(
    conn: &Connection,
    request: &Request,
    step: Step,
    reply: Value,
) -> rusqlite::Result<Value> {
    conn.execute(
        "UPDATE agent_moves SET step=?2 WHERE cut_id=?1",
        params![cut(request), step.as_str()],
    )?;
    save_reply(conn, request, reply)
}

fn reap_staging(conn: &Connection, cut: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM agent_move_repositories WHERE cut_id=?1", [cut])?;
    conn.execute(
        "UPDATE agent_moves SET staged=NULL,staged_digest=NULL,baseline=NULL WHERE cut_id=?1",
        [cut],
    )?;
    Ok(())
}

macro_rules! continue_cut {
    ($conn:expr, $request:expr) => {
        match take_work($conn, $request)? {
            Ok(Work::Replay(reply)) => return Ok(Ok(reply)),
            Ok(work) => work,
            Err(error) => return Ok(Err(error)),
        }
    };
}

impl PlexusStore {
    // Take the same lock as prepare, before the final cut check. Either
    // prepare sees the marker or this leg sees its committed freeze.
    pub(crate) fn admit_github_dispatch(
        &self,
        owner: &str,
        connection: &str,
    ) -> Result<Option<DispatchAdmission<'_>>, cortexkit_store::StoreError> {
        let mut dispatches = self
            .github_move_dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.github_dispatch_agent(owner, connection)?.map(|agent| {
            *dispatches.entry(agent.clone()).or_default() += 1;
            DispatchAdmission {
                dispatches: &self.github_move_dispatches,
                agent,
            }
        }))
    }

    pub(crate) fn github_bot_request_linked(
        &self,
        owner: &str,
        request_id: &str,
    ) -> Result<bool, cortexkit_store::StoreError> {
        self.inner.with_read(|conn| conn.query_row("SELECT EXISTS (SELECT 1 FROM action_requests a
            JOIN github_bot_receipt r ON r.agent_id=a.agent_id AND r.action_request_id=a.request_id
            JOIN github_app_handle h ON h.agent_id=a.agent_id AND h.connection_principal=a.principal AND h.connection_id=a.connection_id
            WHERE a.principal=?1 AND a.request_id=?2)", (owner, request_id), |row| row.get(0)))
    }

    pub(crate) fn github_dispatch_agent(
        &self,
        owner: &str,
        connection: &str,
    ) -> Result<Option<String>, cortexkit_store::StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT agent_id FROM github_app_handle
            WHERE connection_principal=?1 AND connection_id=?2",
                (owner, connection),
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub fn github_bot_move_gate(
        &self,
        agent: &str,
    ) -> Result<Option<BotMoveGate>, cortexkit_store::StoreError> {
        self.inner.with_read(|conn| bot_move_gate(conn, agent))
    }

    /// Whether a move keeps this Fonso's bot from being set up here now.
    pub fn github_bot_setup_gate(
        &self,
        agent: &str,
    ) -> Result<Option<BotMoveGate>, cortexkit_store::StoreError> {
        self.inner.with_read(|conn| bot_setup_gate(conn, agent))
    }

    pub(crate) fn github_move_bind_gate(
        &self,
        handle: &str,
        repositories: &[String],
    ) -> Result<Option<&'static str>, cortexkit_store::StoreError> {
        self.inner
            .with_read(|conn| bind_gate(conn, handle, repositories))
    }

    pub fn github_move_busy(&self, agent: &str) -> Decision<BusyEntry> {
        let dispatches = self
            .github_move_dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .with_read(|conn| blocker(conn, agent, dispatches.contains_key(agent)))
            .map_err(store_failure)
            .map(|blocker| blocker.map_or_else(|| BusyEntry::new(BusyState::Idle), Blocker::entry))
    }

    pub fn github_move_step(&self, cut: &str) -> Decision<Step> {
        self.inner
            .with_read(|conn| {
                Record::read(conn, cut)
                    .map(|record| record.map_or(Step::None, |record| record.step))
            })
            .map_err(store_failure)
    }

    /// Find the live transport for this completed operation, including on a
    /// retry after the database committed but before the router was updated.
    pub fn github_move_transport(
        &self,
        cut: &str,
        activating: bool,
    ) -> Decision<Option<(String, String, bool)>> {
        self.inner.with_read(|conn| conn.query_row("SELECT h.connection_principal,h.connection_id,
                m.step='activated' AND h.status='enabled' AND c.status IN ('active','degraded')
            FROM agent_moves m JOIN github_app_handle h USING(app_handle_id)
            JOIN connections c ON c.principal=h.connection_principal AND c.connection_id=h.connection_id
            WHERE m.cut_id=?1 AND m.step=?2 AND (?2='released' OR NOT EXISTS (
                SELECT 1 FROM agent_moves tombstone WHERE tombstone.app_handle_id=h.app_handle_id AND tombstone.step='released'))",
            params![cut, if activating { "activated" } else { "released" }], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional())
            .map_err(store_failure)
    }

    pub fn github_move_work(&self, request: &Request) -> Decision<Work> {
        self.inner
            .with_read(|conn| take_work(conn, request))
            .map_err(store_failure)?
    }

    /// Begin the durable source freeze in the same writer fence used to claim
    /// GitHub receipts. The snapshot is retained before any vault or door I/O.
    pub fn github_move_freeze(&self, request: &Request) -> Decision<Work> {
        let dispatches = self
            .github_move_dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .with_conn_fenced(|conn| {
                let work = match take_work(conn, request)? {
                    Ok(work) => work,
                    Err(error) => return Ok(Err(error)),
                };
                if matches!(work, Work::Replay(_)) || Record::read(conn, cut(request))?.is_some() {
                    return Ok(Ok(work));
                }
                let body = if let Some(agent) = agent(request) {
                    if other_cut(conn, agent, cut(request))? {
                        return Ok(Err(Blocker::new(
                            "move_in_progress",
                            "Another cut already holds the GitHub bot",
                        )
                        .refuse(agent)));
                    }
                    if let Some(blocker) = blocker(conn, agent, dispatches.contains_key(agent))? {
                        return Ok(Err(blocker.refuse(agent)));
                    }
                    let snapshot = match Document::snapshot(conn, agent) {
                        Ok(snapshot) => snapshot,
                        Err(
                            rusqlite::Error::InvalidQuery | rusqlite::Error::QueryReturnedNoRows,
                        ) => {
                            return Ok(Err(ErrorBody::new(
                                RefusalCode::ParticipantFailed,
                                "The GitHub bot's stored connection cannot be moved",
                            )))
                        }
                        Err(error) => return Err(error),
                    };
                    match snapshot.map(|document| document.encode()).transpose() {
                        Ok(body) => body,
                        Err(_) => {
                            return Ok(Err(ErrorBody::new(
                                RefusalCode::NotExportable,
                                "The GitHub bot cut is not representable",
                            )))
                        }
                    }
                } else {
                    None
                };
                insert_cut(conn, request, Some("source"), "freezing")?;
                conn.execute(
                    "UPDATE agent_moves SET staged=?2 WHERE cut_id=?1",
                    params![cut(request), body],
                )?;
                Ok(Ok(Work::Continue {
                    body,
                    digest: None,
                    vault_loss: None,
                }))
            })
            .map_err(store_failure)?
    }

    /// Record the first presence read before admitting bytes. A retry of an
    /// unanswered admission must use the exact same bytes, even after restart.
    pub fn github_move_seal_document(&self, request: &Request, present: bool) -> Decision<Work> {
        self.inner
            .with_conn_fenced(|conn| {
                let current = match take_work(conn, request)? {
                    Ok(work) => work,
                    Err(error) => return Ok(Err(error)),
                };
                let Work::Continue {
                    body: Some(body),
                    digest: None,
                    ..
                } = &current
                else {
                    return Ok(Ok(current));
                };
                let mut document =
                    Document::decode(body, agent(request).expect("source snapshot has an agent"))
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                document.key_live = present;
                let bytes = document
                    .encode()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                let digest = crate::jcs::sha256_hex(&bytes);
                conn.execute(
                    "UPDATE agent_moves SET staged=?2,staged_digest=?3 WHERE cut_id=?1",
                    params![cut(request), bytes, digest],
                )?;
                Ok(Ok(Work::Continue {
                    body: Some(bytes),
                    digest: Some(digest),
                    vault_loss: None,
                }))
            })
            .map_err(store_failure)?
    }

    pub fn github_move_finish_source_op(&self, request: &Request, reply: Value) -> Decision<Value> {
        self.inner
            .with_conn_fenced(|conn| {
                continue_cut!(conn, request);
                let next = match request.op() {
                    Op::Prepare => Step::Prepared,
                    Op::Export => Step::Exported,
                    _ => unreachable!(),
                };
                Ok(Ok(finish(conn, request, next, reply)?))
            })
            .map_err(store_failure)?
    }

    pub fn github_move_abort(&self, request: &Request) -> Decision<Value> {
        let result = self
            .inner
            .with_conn_fenced(|conn| {
                continue_cut!(conn, request);
                if Record::read(conn, cut(request))?.is_none() {
                    insert_cut(conn, request, None, "aborted")?;
                }
                let source_connection: Option<(String, String, String)> = conn.query_row(
                    "SELECT c.principal,c.connection_id,c.app_key FROM agent_moves m
                     JOIN agent_move_frozen_connection f USING(agent_id)
                     JOIN connections c ON c.principal=f.connection_principal AND c.connection_id=f.connection_id
                     WHERE m.cut_id=?1 AND m.side='source' AND m.step IN ('freezing','prepared','exported')",
                    [cut(request)], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
                ).optional()?;
                reap_staging(conn, cut(request))?;
                let reply = finish(conn, request, Step::Aborted, json!({}))?;
                if let Some((owner, connection, app)) = source_connection {
                    crate::storage::seed_catalog_from_manifest_on_conn(conn, &owner, &connection, &app, crate::storage::SeedMode::AddMissing)?;
                    Self::pin_handle_placeholder_schemas_on_conn(conn, Some((&owner, &connection)))?;
                }
                Ok(Ok(reply))
            })
            .map_err(store_failure)?;
        if result.is_ok() {
            self.wake_github_bot_package();
        }
        result
    }

    pub fn github_move_release(&self, request: &Request) -> Decision<Value> {
        let Request::Release(release) = request else {
            unreachable!()
        };
        let result = self.inner.with_overview_write(|conn| {
            let work = continue_cut!(conn, request);
            let document = staged_document(&work, agent(request).unwrap_or_default())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            if let Some(document) = document {
                let (holder, holder_box, archive) = match &release.target {
                    ReleaseTarget::Holder { holder, holder_box } => (Some(holder.as_str()), holder_box.as_deref(), None),
                    ReleaseTarget::Archive { archive } => (None, None, Some(archive.as_str())),
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                conn.execute("UPDATE agent_moves SET step='released',app_handle_id=?2,app_id=?3,holder=?4,holder_box=?5,
                    archive_id=?6,released_at_ms=?7 WHERE cut_id=?1",
                    params![cut(request), document.handle_id(), document.app_id(), holder, holder_box, archive, crate::storage::now_ms()])?;
                 document.release(self, conn)?;
                 let (owner, connection) = document.connection_key();
                 Self::pin_handle_placeholder_schemas_on_conn(conn, Some((owner, connection)))?;
                save_checkpoint(conn, cut(request), document.agent_id(), owner, connection)?;
            }
            reap_staging(conn, cut(request))?;
            let reply = serde_json::to_value(cortexkit_role_agent_data::release::ReleaseReply::new(true)).map_err(json_error)?;
            Ok(Ok(finish(conn, request, Step::Released, reply)?))
        }).map_err(store_failure)?;
        if result.is_ok() {
            self.wake_github_bot_package();
        }
        result
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn github_move_restored_bots(&self) -> Decision<Vec<String>> {
        self.inner
            .with_read(|conn| {
                conn.prepare("SELECT agent_id FROM restored_bots ORDER BY agent_id")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .map_err(store_failure)
    }

    pub fn github_move_checkpoint_conflict(&self, agent: &str) -> Decision<Option<String>> {
        self.inner
            .with_read(|conn| checkpoint_conflict(conn, agent))
            .map_err(store_failure)
    }

    pub fn github_move_import(
        &self,
        request: &Request,
        item: Option<(&Document, &[u8], &str)>,
        reply: Value,
    ) -> Decision<Value> {
        let dispatches = self
            .github_move_dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner.with_conn_fenced(|conn| {
            continue_cut!(conn, request);
            if let Some(agent) = agent(request) {
                if other_cut(conn, agent, cut(request))? {
                    return Ok(Err(Blocker::new("move_in_progress", "Another cut already holds the GitHub bot").refuse(agent)));
                }
            }
            let (baseline, checkpoint) = if let Some((document, _, _)) = item {
                let local = LocalState::read(conn, document)?;
                if let Some(reason) = local.conflict(document).or(document.receipt_conflict(conn)?) {
                    return Ok(Err(ErrorBody::new(RefusalCode::LocalAdvanced, reason)));
                }
                if let Some(blocker) = arrival_blocker(conn, document.agent_id(), dispatches.contains_key(document.agent_id()))? { return Ok(Err(blocker.refuse(document.agent_id()))); }
                for repository in &document.repositories {
                    if repository_reserved(conn, repository)? {
                        return Ok(Err(Blocker::new("repository_reserved_by_move", format!("Repository {repository} is reserved by another cut")).refuse(document.agent_id())));
                    }
                }
                (Some(serde_json::to_string(&local).map_err(json_error)?), Some(serde_json::to_string(&local.bot_rows).map_err(json_error)?))
            } else { (None, None) };
            insert_cut(conn, request, Some("receiver"), "imported")?;
            if let Some((document, bytes, digest)) = item {
                for repository in &document.repositories {
                    conn.execute("INSERT INTO agent_move_repositories(repository,cut_id) VALUES (?1,?2)", params![repository, cut(request)])?;
                }
                conn.execute("UPDATE agent_moves SET staged=?2,staged_digest=?3,baseline=?4,checkpoint_fingerprint=?5 WHERE cut_id=?1",
                    params![cut(request), bytes, digest, baseline, checkpoint])?;
            }
            Ok(Ok(save_reply(conn, request, reply)?))
        }).map_err(store_failure)?
    }

    /// Once the driver reports all imports complete, the import losses cannot
    /// change. Cache the first successful read, including an empty loss list.
    pub fn github_move_remember_vault_loss(&self, request: &Request, lost: bool) -> Decision<bool> {
        self.inner
            .with_conn_fenced(|conn| {
                match take_work(conn, request)? {
                    Err(error) => return Ok(Err(error)),
                    Ok(
                        Work::Replay(_)
                        | Work::Continue {
                            vault_loss: Some(_),
                            ..
                        },
                    ) => (),
                    Ok(Work::Continue {
                        vault_loss: None, ..
                    }) => {
                        conn.execute(
                            "UPDATE agent_moves SET vault_loss=?2 WHERE cut_id=?1",
                            params![cut(request), lost],
                        )?;
                    }
                }
                conn.query_row(
                    "SELECT COALESCE(vault_loss,0) FROM agent_moves WHERE cut_id=?1",
                    [cut(request)],
                    |row| row.get(0),
                )
                .map(Ok)
            })
            .map_err(store_failure)?
    }

    pub fn github_move_activate(&self, request: &Request, without_key: bool) -> Decision<Value> {
        let dispatches = self
            .github_move_dispatches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = self
            .inner
            .with_overview_write(|conn| {
                let work = continue_cut!(conn, request);
                let document = match staged_document(&work, agent(request).unwrap_or_default()) {
                    Ok(document) => document,
                    Err(error) => return Ok(Err(error)),
                };
                if let Some(document) = document {
                    let local = LocalState::read(conn, &document)?;
                    let current = serde_json::to_string(&local).map_err(json_error)?;
                    let record = Record::read(conn, cut(request))?
                        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                    if record.baseline.as_deref() != Some(&current) {
                        return Ok(Err(ErrorBody::new(
                            RefusalCode::LocalAdvanced,
                            local.conflict(&document).unwrap_or_else(|| {
                                "The GitHub bot on the destination changed during the move.".into()
                            }),
                        )));
                    }
                    if let Some(blocker) = arrival_blocker(
                        conn,
                        document.agent_id(),
                        dispatches.contains_key(document.agent_id()),
                    )? {
                        return Ok(Err(blocker.refuse(document.agent_id())));
                    }
                    // Release the reservations inside the same transaction that
                    // installs the bindings. No local writer sees the gap.
                    reap_staging(conn, cut(request))?;
                    conn.execute(
                        "UPDATE agent_moves SET app_handle_id=?2 WHERE cut_id=?1",
                        params![cut(request), document.handle_id()],
                    )?;
                    let agent = document.agent_id().to_owned();
                    let (owner, connection) = document.connection_key();
                    let (owner, connection) = (owner.to_owned(), connection.to_owned());
                    document.install(self, conn, cut(request), without_key)?;
                    save_checkpoint(conn, cut(request), &agent, &owner, &connection)?;
                }
                Ok(Ok(finish(conn, request, Step::Activated, json!({}))?))
            })
            .map_err(store_failure)?;
        if result.is_ok() {
            self.wake_github_bot_package();
        }
        result
    }
}

#[derive(Serialize)]
struct LocalState {
    live_conflict: Option<String>,
    bot_rows: BotRowsFingerprint,
    repositories: Vec<(String, String, String)>,
    incoming_handle_owner: Option<String>,
    incoming_connection_exists: bool,
}

impl LocalState {
    fn read(conn: &Connection, document: &Document) -> rusqlite::Result<Self> {
        let agent = document.agent_id();
        let handle_id = document.handle_id();
        let live_conflict = match checkpoint_conflict(conn, agent)? {
            Some(reason) => Some(reason),
            None => live_app_conflict(conn, agent, document.app_id())?,
        };
        let (owner, connection) = document.connection_key();
        let bot_rows = bot_rows_fingerprint(conn, agent, owner, connection)?;
        let repos = serde_json::to_string(&document.repositories).map_err(json_error)?;
        let mut query = conn.prepare("SELECT b.repository,h.agent_id,h.app_handle_id FROM github_repo_binding b
            JOIN github_app_handle h ON h.app_handle_id=b.app_handle_id
            WHERE h.agent_id=?1 OR (b.repository IN (SELECT value FROM json_each(?2))
                AND NOT EXISTS (SELECT 1 FROM restored_bots r WHERE r.agent_id=h.agent_id)) ORDER BY b.repository")?;
        let repositories = query
            .query_map(params![agent, repos], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let incoming_handle_owner = conn
            .query_row(
                "SELECT agent_id FROM github_app_handle WHERE app_handle_id=?1",
                [handle_id],
                |row| row.get(0),
            )
            .optional()?;
        let incoming_connection_exists = conn.query_row("SELECT EXISTS(SELECT 1 FROM connections c
            WHERE c.connection_id=?2 AND (c.principal<>?1 OR NOT EXISTS (SELECT 1 FROM github_app_handle h
             WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id AND h.agent_id=?3)))",
            params![owner, connection, agent], |row| row.get(0))?;
        Ok(Self {
            live_conflict,
            bot_rows,
            repositories,
            incoming_handle_owner,
            incoming_connection_exists,
        })
    }

    fn conflict(&self, document: &Document) -> Option<String> {
        if let Some(conflict) = &self.live_conflict {
            return Some(conflict.clone());
        }
        if let Some((repo, _, _)) = self
            .repositories
            .iter()
            .find(|(_, agent, _)| agent != document.agent_id())
        {
            return Some(format!(
                "On the destination, the GitHub bot of another Fonso works in {repo}."
            ));
        }
        if self.incoming_connection_exists
            || self
                .incoming_handle_owner
                .as_deref()
                .is_some_and(|agent| agent != document.agent_id())
        {
            return Some(
                "On the destination, another connection has the name of this GitHub bot.".into(),
            );
        }
        None
    }
}

fn live_app_conflict(conn: &Connection, agent: &str, app: i64) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT h.app_id,h.agent_id FROM github_app_handle h
        WHERE ((h.agent_id<>?1 AND h.app_id=?2) OR (h.agent_id=?1 AND h.app_id<>?2
                AND NOT EXISTS (SELECT 1 FROM restored_bots r WHERE r.agent_id=h.agent_id)))
          AND NOT EXISTS (SELECT 1 FROM agent_moves m
            WHERE m.app_handle_id=h.app_handle_id AND m.step='released') LIMIT 1",
        params![agent, app],
        |row| {
            let app: i64 = row.get(0)?;
            let owner: String = row.get(1)?;
            Ok(if owner == agent {
                format!("The destination has another GitHub bot for this Fonso (GitHub App {app}).")
            } else {
                format!("On the destination, GitHub App {app} is the bot of another Fonso.")
            })
        },
    )
    .optional()
}

type BotRowsFingerprint = std::collections::BTreeMap<String, String>;

fn save_checkpoint(
    conn: &Connection,
    cut: &str,
    agent: &str,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<()> {
    let fingerprint = bot_rows_fingerprint(conn, agent, owner, connection)?;
    conn.execute(
        "UPDATE agent_moves SET checkpoint_fingerprint=?2 WHERE cut_id=?1",
        params![
            cut,
            serde_json::to_string(&fingerprint).map_err(json_error)?
        ],
    )?;
    Ok(())
}

/// The reasons in this file for keeping two versions apart are read by a person, on
/// both computers of the move.
fn checkpoint_conflict(conn: &Connection, agent: &str) -> rusqlite::Result<Option<String>> {
    if restored::unused(conn, agent)? {
        return Ok(None);
    }
    let live: Option<(i64, String, String)> = conn.query_row("SELECT h.app_id, h.connection_principal, h.connection_id
        FROM github_app_handle h WHERE h.agent_id=?1 AND NOT EXISTS (
            SELECT 1 FROM agent_moves m WHERE m.app_handle_id=h.app_handle_id AND m.step='released')",
       [agent], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional()?;
    let Some((app, owner, connection)) = live else {
        return Ok(None);
    };
    let stored: Option<String> = conn.query_row("SELECT checkpoint_fingerprint FROM agent_moves
        WHERE agent_id=?1 AND step IN ('released','imported','activated') AND checkpoint_fingerprint IS NOT NULL
        ORDER BY rowid DESC LIMIT 1", [agent], |row| row.get(0)).optional()?;
    let Some(stored) = stored else {
        return Ok(Some(format!(
            "The destination already has a GitHub bot for this Fonso (GitHub App {app}), and that one never moved."
        )));
    };
    let previous: BotRowsFingerprint = serde_json::from_str(&stored).map_err(json_error)?;
    let actual = bot_rows_fingerprint(conn, agent, &owner, &connection)?;
    let changes: std::collections::BTreeSet<_> = actual
        .iter()
        .filter(|(table, digest)| previous.get(*table) != Some(*digest))
        .map(|(table, _)| match table.as_str() {
            "github_bot_receipt" => "what it wrote",
            "github_repo_binding" => "its repositories",
            "grants" | "policies" | "policy_applied" | "catalog_actions" => "its permissions",
            _ => "its settings",
        })
        .collect();
    Ok((!changes.is_empty()).then(|| {
        format!(
            "The destination's own copy of this Fonso's GitHub bot (GitHub App {app}) changed since its last move: {}.",
            changes.into_iter().collect::<Vec<_>>().join(", ")
        )
    }))
}

fn bot_rows_fingerprint(
    conn: &Connection,
    agent: &str,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<BotRowsFingerprint> {
    use rusqlite::types::ValueRef;
    use sha2::{Digest, Sha256};
    let mut fingerprint = BotRowsFingerprint::new();
    // Include all row fields, including receipt claims not exported in a cut.
    // Only the digest is stored; local connection fields never enter the item.
    // Nothing here writes `policy_applied`, but an older version that runs on
    // this store again refuses an arrival whose fingerprint lacks it.
    let connected = "((r.principal=?2 AND r.connection_id=?3) OR EXISTS(
        SELECT 1 FROM github_app_handle h WHERE h.agent_id=?1 AND h.connection_id=r.connection_id
            AND h.connection_principal=r.principal))";
    for (table, predicate, order, args) in [
        ("github_app_handle", "r.agent_id=?1 OR (r.connection_principal=?2 AND r.connection_id=?3)", "app_handle_id", true),
        ("connections", connected, "principal, connection_id", true),
        ("grants", connected, "principal, grant_id", true),
        ("catalog_actions", connected, "principal, connection_id, name", true),
        ("policies", "(r.principal IN (?1,?2) AND r.connection_id=?3) OR EXISTS(
            SELECT 1 FROM github_app_handle h WHERE h.agent_id=?1 AND h.connection_id=r.connection_id
                AND r.principal IN (h.agent_id,h.connection_principal))", "principal, policy_id", true),
        ("github_bot_receipt", "r.agent_id=?1", "request_nonce", false),
        ("policy_applied", "r.service='github' AND r.agent=?1", "agent", false),
        ("github_bot_package_decision", "r.agent_id=?1", "agent_id", false),
        ("github_repo_binding", "r.app_handle_id IN (SELECT h.app_handle_id FROM github_app_handle h WHERE h.agent_id=?1)", "repository", false),
    ] {
        let mut hash = Sha256::new();
        let mut statement = conn.prepare(&format!("SELECT r.* FROM {table} r WHERE {predicate} ORDER BY {order}"))?;
        let columns = statement.column_count();
        let mut rows = if args { statement.query(params![agent, owner, connection])? } else { statement.query([agent])? };
        while let Some(row) = rows.next()? {
            hash.update([0xff]);
            for col in 0..columns {
                match row.get_ref(col)? {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(value) => { hash.update([1]); hash.update(value.to_le_bytes()); }
                    ValueRef::Real(value) => { hash.update([2]); hash.update(value.to_le_bytes()); }
                    value @ (ValueRef::Text(_) | ValueRef::Blob(_)) => {
                        let (tag, bytes) = match value { ValueRef::Text(bytes) => (3, bytes), ValueRef::Blob(bytes) => (4, bytes), _ => unreachable!() };
                        hash.update([tag]);
                        hash.update((bytes.len() as u64).to_le_bytes());
                        hash.update(bytes);
                    }
                }
            }
        }
        fingerprint.insert(table.into(), hex::encode(hash.finalize()));
    }
    Ok(fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_and_deny_cannot_record_a_decision_after_prepare_wins_the_writer() {
        use crate::storage::{
            now_ms, plexus_store_descriptor, CatalogActionInput, GrantInput, RACE_HOOK,
        };
        use std::sync::Arc;

        const CONNECTION: &str = "github-handle-cut-admin";
        for approved in [true, false] {
            let scratch = crate::test_scratch::Scratch::database("move-admin-decision");
            let store = Arc::new(
                crate::test_scratch::open_store(&plexus_store_descriptor(
                    scratch.to_str().unwrap(),
                ))
                .unwrap(),
            );
            store
                .insert_connection("direct", CONNECTION, "github_rest", "active", &json!({}))
                .unwrap();
            store
                .upsert_catalog_action(&CatalogActionInput {
                    connection_id: CONNECTION.into(),
                    principal: "direct".into(),
                    name: "reviewed-read".into(),
                    title: None,
                    schema: json!({"type":"object"}),
                    schema_hash: "schema".into(),
                    risk: "read".into(),
                    severity: "S1".into(),
                    ask_first: true,
                    status: "active".into(),
                    quarantine_reason: None,
                    reconciliation: None,
                })
                .unwrap();
            store
                .insert_grant(&GrantInput {
                    grant_id: "cut-admin".into(),
                    principal: "direct".into(),
                    connection_id: CONNECTION.into(),
                    grantee_principal: "operator".into(),
                    risk_ceiling: "read".into(),
                    action_selectors: vec!["reviewed-read".into()],
                    authority_kind: "connection_admin".into(),
                    expires_at: None,
                })
                .unwrap();
            store.sql_for_test(|conn| {
                conn.execute("INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
                    VALUES ('cut-admin','agent-cut-admin',7,'github_app:cut-admin','enabled','direct',?1)", [CONNECTION])?;
                conn.execute("INSERT INTO action_requests(principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,agent_id)
                    VALUES ('direct','unlinked-read',?1,'reviewed-read','{}','schema','caller','pending',?2,?3,'agent-cut-admin')", (CONNECTION,now_ms()+60_000, now_ms()))?;
                Ok(())
            });
            let request = Request::decode(
                Op::Prepare.method(),
                &json!({"cutId":"00000000000000000000000000000001",
                "refs":[{"ref_kind":"agent","ref":"agent-cut-admin"}]}),
            )
            .unwrap();
            RACE_HOOK.with(|hook| {
                let store = store.clone();
                *hook.borrow_mut() = Some((
                    "action_request_admin_decide",
                    Box::new(move || {
                        store.github_move_freeze(&request).unwrap();
                    }),
                ));
            });
            let error = store
                .decide_action_request_as_admin(
                    "direct",
                    "unlinked-read",
                    approved,
                    "operator",
                    &now_ms,
                )
                .unwrap_err();
            assert_eq!(error.reason_code(), "agent_moving", "approved={approved}");
            assert!(matches!(
                store.github_bot_move_gate("agent-cut-admin").unwrap(),
                Some(BotMoveGate::Moving)
            ));
            assert_eq!(
                store
                    .action_request("direct", "unlinked-read")
                    .unwrap()
                    .unwrap()
                    .status,
                "pending"
            );
        }
    }

    #[test]
    fn synthetic_move_stream_uses_the_shared_runner_identity() {
        use cortexkit_role_llm_runner::{session_ref as shared, SessionIdentity};
        let expected = shared(&SessionIdentity {
            runner: "plexus",
            harness: "agent",
            session: "agent-fixture:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        });
        assert_eq!(
            session_ref("agent-fixture", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            expected
        );
    }
}
