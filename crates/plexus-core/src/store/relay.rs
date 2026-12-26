//! Durable webhook cursors and atomic admission to the polling event outbox.
use super::*;
use crate::actor_attribution::ActorUnknownCode;
use crate::poller::iso8601::parse_to_millis;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
struct MarkerLog {
    last: Option<Instant>,
    markers: usize,
    watches: usize,
}
impl MarkerLog {
    fn record(&mut self, watches: usize, now: Instant) -> Option<(usize, usize)> {
        if watches == 0 {
            return None;
        }
        self.markers += 1;
        self.watches += watches;
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(60))
        {
            return None;
        }
        self.last = Some(now);
        Some((
            std::mem::take(&mut self.markers),
            std::mem::take(&mut self.watches),
        ))
    }
}
static MARKER_LOG: std::sync::Mutex<MarkerLog> = std::sync::Mutex::new(MarkerLog {
    last: None,
    markers: 0,
    watches: 0,
});
fn log_marker_due(reason: &str, watches: usize) {
    // Count committed watch marks, including repeats; suppressed markers join the next line.
    let mut log = MARKER_LOG.lock().unwrap();
    if let Some((markers, watches)) = log.record(watches, Instant::now()) {
        tracing::info!(
            target: "relay",
            latest_reason = reason,
            marker_count = markers,
            watch_mark_count = watches,
            "relay markers made watches due"
        );
    }
}

pub const MAX_SEQ: u64 = 9_007_199_254_740_991;

/// Most run attempts remembered from `workflow_run` webhooks. A job webhook
/// normally follows its run's `requested` webhook within minutes, so this
/// holds far more than the attempts in flight at once.
const CI_RUN_CACHE_CAPACITY: usize = 10_000;
/// Oldest remembered run attempt, by relay receipt time: 24 hours.
const CI_RUN_CACHE_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1000;

/// (lowercase repository full name, run id, run attempt)
type CiRunKey = (String, i64, i64);

/// The actor, triggering actor, event, fork status and run creation time of
/// recent workflow run attempts, taken from `workflow_run` webhooks. A
/// `workflow_job` webhook carries none of these values, so its v2 envelope
/// takes them from here.
/// A job whose run attempt is not remembered gets nulls. The cache lives in
/// memory only and is bounded by count and by receipt age; the oldest entry
/// is evicted first.
#[derive(Default)]
pub struct CiRunCache {
    inner: std::sync::Mutex<CiRunCacheEntries>,
}

#[derive(Default)]
struct CiRunCacheEntries {
    /// Values, the receipt time they were stored at, and their insertion number.
    entries:
        std::collections::HashMap<CiRunKey, (crate::event_envelope::CiRunAttribution, i64, u64)>,
    /// Keys by insertion number, oldest first.
    order: std::collections::BTreeMap<u64, CiRunKey>,
    next: u64,
}

fn ci_run_key(repo: &str, run_id: Option<&Value>, attempt: Option<&Value>) -> Option<CiRunKey> {
    Some((
        repo.to_ascii_lowercase(),
        run_id?.as_i64().filter(|id| *id > 0)?,
        attempt?.as_i64().filter(|attempt| *attempt > 0)?,
    ))
}

impl CiRunCache {
    /// Remember the run values of any `workflow_run` webhook, whatever its
    /// action. Storing does not admit the webhook as an event.
    fn remember<I>(&self, event: &Event<I>, received: i64) {
        let Some((repo, _)) = repository(&event.body) else {
            return;
        };
        let run = &event.body["workflow_run"];
        let Some(key) = ci_run_key(&repo, run.get("id"), run.get("run_attempt")) else {
            return;
        };
        let attribution = crate::event_envelope::CiRunAttribution::from_run(run);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cache = &mut *guard;
        if let Some((_, _, old)) = cache.entries.remove(&key) {
            cache.order.remove(&old);
        }
        let number = cache.next;
        cache.next += 1;
        cache
            .entries
            .insert(key.clone(), (attribution, received, number));
        cache.order.insert(number, key);
        let oldest_allowed = received.saturating_sub(CI_RUN_CACHE_MAX_AGE_MS);
        while let Some((&number, key)) = cache.order.first_key_value() {
            let expired = cache
                .entries
                .get(key)
                .is_none_or(|(_, stored, _)| *stored < oldest_allowed);
            if cache.entries.len() <= CI_RUN_CACHE_CAPACITY && !expired {
                break;
            }
            let key = key.clone();
            cache.order.remove(&number);
            cache.entries.remove(&key);
        }
    }

    /// The remembered values for a `workflow_job` object's run attempt, or
    /// `None` when that attempt was not seen or was seen too long ago.
    fn for_job(
        &self,
        repo: &str,
        job: &Value,
        received: i64,
    ) -> Option<crate::event_envelope::CiRunAttribution> {
        let key = ci_run_key(repo, job.get("run_id"), job.get("run_attempt"))?;
        let cache = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        cache
            .entries
            .get(&key)
            .filter(|(_, stored, _)| *stored >= received.saturating_sub(CI_RUN_CACHE_MAX_AGE_MS))
            .map(|(attribution, _, _)| attribution.clone())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .entries
            .len()
    }
}

#[derive(Deserialize)]
pub struct Hello {
    pub v: u64,
    pub source: String,
    pub stream_id: String,
    pub next_seq: u64,
    pub oldest_seq: u64,
    pub last_acked_seq: u64,
}

#[derive(Deserialize)]
pub struct Event<I = i64> {
    pub seq: u64,
    pub delivery_id: String,
    pub event: String,
    pub action: Option<String>,
    pub installation_id: I,
    pub received_at: String,
    pub stub: Option<Stub>,
    pub body: Value,
}

/// The relay's stream of CortexKit's public GitHub app.
pub(super) const GITHUB_SOURCE: &str = "github";
pub const GITHUB_APPS_SOURCE: &str = "github-apps";

pub fn canonical_app_id(value: &str) -> Option<i64> {
    let id: i64 = value.parse().ok()?;
    (id > 0 && id.to_string() == value).then_some(id)
}

#[derive(Default)]
pub struct AppRelayMetadata(Mutex<AppRelayMetadataSnapshot>);

#[derive(Default)]
struct AppRelayMetadataSnapshot {
    ids: BTreeMap<String, i64>,
    reported: BTreeMap<String, (i64, i64)>,
}

impl AppRelayMetadataSnapshot {
    fn disagrees(&mut self, reference: &str, handle: &str, stored: i64) -> bool {
        let Some(&vault) = self.ids.get(reference).filter(|&&vault| vault != stored) else {
            self.reported.remove(reference);
            return false;
        };
        if self.reported.insert(reference.into(), (stored, vault)) != Some((stored, vault)) {
            tracing::warn!(
                target: "relay",
                app_handle_id = %handle,
                stored_app = stored,
                vault_app = vault,
                "relay App ID mismatch"
            );
        }
        true
    }
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Stub {
    Oversized,
    RateLimited,
    Overflow,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cursor {
    pub stream_id: String,
    pub committed_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverageReset {
    StreamChanged,
    SequenceReset,
    Gap,
}
impl CoverageReset {
    pub fn name(self) -> &'static str {
        match self {
            Self::StreamChanged => "stream_changed",
            Self::SequenceReset => "sequence_reset",
            Self::Gap => "gap",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DropReason {
    UnwatchedRepository,
    RepositoryIdentityChanged,
    InvalidPayload,
    UnsupportedEvent,
    AlreadyDelivered,
    SkippedJob,
    PrCommentReread,
    InvalidAppId,
    UnknownAppId,
    DisabledAppHandle,
    UnboundAppRepository,
    AppIdMismatch,
}

/// Admission result after a relay frame's store transaction commits.
#[derive(Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    Stored,
    Dropped(DropReason),
    /// A cursor replay or reconciliation marker, not an admitted or dropped event.
    CursorOnly,
}
impl DropReason {
    fn counter(&self) -> &'static str {
        match self {
            Self::UnwatchedRepository => "relay_drop_unwatched_repository",
            Self::RepositoryIdentityChanged => "relay_drop_repository_identity_changed",
            Self::InvalidPayload => "relay_drop_invalid_payload",
            Self::UnsupportedEvent => "relay_drop_unsupported_event",
            Self::AlreadyDelivered => "relay_drop_already_delivered",
            Self::SkippedJob => "relay_drop_skipped_job",
            Self::PrCommentReread => "relay_drop_pr_comment_reread",
            Self::InvalidAppId => "relay_drop_invalid_app_id",
            Self::UnknownAppId => "relay_drop_unknown_app_id",
            Self::DisabledAppHandle => "relay_drop_disabled_app_handle",
            Self::UnboundAppRepository => "relay_drop_unbound_app_repository",
            Self::AppIdMismatch => "relay_drop_app_id_mismatch",
        }
    }
}

fn protocol_error() -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName("invalid relay protocol".into())
}

fn record_drop<I>(
    conn: &Connection,
    event: &Event<I>,
    reason: DropReason,
) -> rusqlite::Result<CommitOutcome> {
    event_outbox::increment(conn, reason.counter(), 1)?;
    // Malformed payloads need immediate visibility; a changed GitHub repository ID already emits a storage warning.
    if reason == DropReason::InvalidPayload {
        tracing::info!(
            target: "relay",
            reason = reason.counter(),
            seq = event.seq,
            event = %event.event,
            action = event.action.as_deref(),
            "relay event dropped"
        );
    } else {
        tracing::debug!(
            target: "relay",
            reason = reason.counter(),
            seq = event.seq,
            event = %event.event,
            action = event.action.as_deref(),
            "relay event dropped"
        );
    }
    Ok(CommitOutcome::Dropped(reason))
}

fn app_admission<I>(
    conn: &Connection,
    event: &Event<I>,
    app_id: Option<i64>,
    metadata: &AppRelayMetadata,
) -> rusqlite::Result<Result<Vec<String>, DropReason>> {
    let Some(id) = app_id else {
        return Ok(Err(DropReason::InvalidAppId));
    };
    if event.event == "cortexkit_installation_bound" {
        return Ok(Err(DropReason::UnsupportedEvent));
    }
    let repository = repository(&event.body).map(|(name, _)| name);
    let unscoped_stub = event.stub.is_some() && event.body.get("repository").is_none();
    let mut handles = conn.prepare(
        "SELECT h.app_handle_id, h.status, h.credential_reference,
                EXISTS(SELECT 1 FROM github_repo_binding b
                       WHERE b.app_handle_id=h.app_handle_id AND b.repository=lower(?2))
         FROM github_app_handle h WHERE h.app_id=?1 ORDER BY 4 DESC, h.app_handle_id",
    )?;
    let mut rows = handles.query((id, &repository))?;
    let mut reason = DropReason::UnknownAppId;
    let mut usable = false;
    let mut repositories = Vec::new();
    let mut metadata = metadata.0.lock().unwrap();
    while let Some(row) = rows.next()? {
        let handle: String = row.get(0)?;
        let status: String = row.get(1)?;
        let reference: String = row.get(2)?;
        let binding: bool = row.get(3)?;
        let rejected = if status != "enabled" {
            DropReason::DisabledAppHandle
        } else if metadata.disagrees(&reference, &handle, id) {
            DropReason::AppIdMismatch
        } else if binding {
            return Ok(Ok(Vec::new()));
        } else if unscoped_stub {
            usable = true;
            let mut bound =
                conn.prepare("SELECT repository FROM github_repo_binding WHERE app_handle_id=?1")?;
            let names = bound.query_map([&handle], |row| row.get(0))?;
            for name in names {
                repositories.push(name?);
            }
            continue;
        } else if repository.is_none() {
            DropReason::InvalidPayload
        } else {
            DropReason::UnboundAppRepository
        };
        // A repository has at most one binding. An unrelated handle with the
        // same App ID must not override the bound handle's refusal.
        if binding {
            return Ok(Err(rejected));
        }
        if reason == DropReason::UnknownAppId || status == "enabled" {
            reason = rejected;
        }
    }
    if usable {
        return Ok(Ok(repositories));
    }
    // A Fonso's App is known only on the computer where that Fonso lives, and
    // another one may be watching GitHub. The relay delivers only this
    // account's Apps, and watches are shared, so the watch vouches for the
    // repository. A bot bound here still has the last word on its own, except
    // for private security reports below.
    if reason == DropReason::UnknownAppId {
        if let Some(repository) = &repository {
            if event.event == "repository_advisory" {
                // The advisory App belongs to the organization and to no Fonso,
                // so it has no handle row even on the computer where a bot is
                // bound to the repository. A report carries no authority, only
                // a notice, and admit() still checks watch pairing and payload.
                let watched: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM trigger_subscriptions WHERE status='active'
                        AND lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo'))=lower(?1))",
                    [repository],
                    |row| row.get(0),
                )?;
                if watched {
                    return Ok(Ok(Vec::new()));
                }
            }
            let watched_for_another_computer = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM trigger_subscriptions WHERE status='active'
                    AND lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo'))=lower(?1))
                 AND NOT EXISTS(SELECT 1 FROM github_repo_binding WHERE lower(repository)=lower(?1))",
                [repository],
                |row| row.get(0),
            )?;
            if watched_for_another_computer {
                return Ok(Ok(Vec::new()));
            }
        }
    }
    Ok(Err(reason))
}
fn cursor(conn: &rusqlite::Connection, source: &str) -> rusqlite::Result<Option<Cursor>> {
    conn.query_row(
        "SELECT stream_id, committed_seq FROM relay_cursor WHERE source=?1",
        [source],
        |row| {
            let seq: i64 = row.get(1)?;
            Ok(Cursor {
                stream_id: row.get(0)?,
                committed_seq: u64::try_from(seq)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, seq))?,
            })
        },
    )
    .optional()
}

enum ReconcileReason {
    WebhookMarker,
    CoverageReset,
    Disconnect,
}

// Only schedules existing watches: the scheduler still owns authorization and quota admission.
fn reconcile(
    conn: &rusqlite::Connection,
    repository: Option<(&str, Option<i64>)>,
    reason: ReconcileReason,
) -> rusqlite::Result<usize> {
    if let Some((repo, Some(id))) = repository {
        let recorded: Option<i64> = conn
            .query_row(
                "SELECT repo_id FROM github_repo_id_cache WHERE repo=lower(?1)",
                [repo],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if recorded.is_some_and(|recorded| recorded != id) {
            return Ok(0);
        }
    }
    conn.execute("UPDATE trigger_subscriptions SET last_polled_at_ms=NULL,
        relay_poll_retry_s=CASE WHEN ?3 AND action IN ('list_issues','list_pull_requests')
            THEN 0 ELSE relay_poll_retry_s END
        WHERE status='active' AND action IN ('list_issues','list_pull_requests','get_latest_release','list_releases','list_workflow_runs')
        AND (?2 OR action NOT IN ('get_latest_release','list_releases'))
        AND (?1 IS NULL OR lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo'))=lower(?1))
        AND EXISTS (SELECT 1 FROM connections c WHERE c.principal=trigger_subscriptions.principal
            AND c.connection_id=trigger_subscriptions.connection_id AND c.app_key IN ('github','github_actions'))",
        (repository.map(|(name, _)| name), !matches!(reason, ReconcileReason::Disconnect),
         matches!(reason, ReconcileReason::WebhookMarker)))
}

fn reread<I>(conn: &rusqlite::Connection, event: &Event<I>) -> rusqlite::Result<usize> {
    let repo = repository(&event.body);
    reconcile(
        conn,
        repo.as_ref().map(|(name, id)| (name.as_str(), Some(*id))),
        ReconcileReason::WebhookMarker,
    )
}

impl PlexusStore {
    /// Cross-check the existing handles without importing or modifying them.
    pub fn observe_relay_app_ids(
        &self,
        metadata: &AppRelayMetadata,
        ids: BTreeMap<String, i64>,
    ) -> Result<(), StoreError> {
        self.inner.with_read(|conn| {
            let mut snapshot = metadata.0.lock().unwrap();
            snapshot
                .reported
                .retain(|reference, (_, vault)| ids.get(reference) == Some(vault));
            snapshot.ids = ids;
            if !snapshot.ids.is_empty() {
                let mut handles = conn.prepare(
                    "SELECT credential_reference, app_handle_id, app_id FROM github_app_handle",
                )?;
                let rows = handles.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get(2)?,
                    ))
                })?;
                for row in rows {
                    let (reference, handle, id) = row?;
                    snapshot.disagrees(&reference, &handle, id);
                }
            }
            Ok(())
        })
    }

    /// Reuse relay reconciliation after a lost connection. Releases are not
    /// covered by the relay App, so their polling schedule is left alone.
    pub fn relay_disconnected(&self) -> Result<(), StoreError> {
        self.inner
            .with_conn_fenced(|conn| reconcile(conn, None, ReconcileReason::Disconnect).map(|_| ()))
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn relay_cursor(&self, source: &str) -> Result<Option<Cursor>, StoreError> {
        self.inner.with_read(|conn| cursor(conn, source))
    }

    pub fn relay_hello(
        &self,
        source: &str,
        hello: &Hello,
    ) -> Result<Option<CoverageReset>, StoreError> {
        self.relay_hello_inner(source, hello, false)
    }

    pub fn fleet_relay_hello(
        &self,
        source: &str,
        hello: &Hello,
    ) -> Result<Option<CoverageReset>, StoreError> {
        self.relay_hello_inner(source, hello, true)
    }

    fn relay_hello_inner(
        &self,
        source: &str,
        hello: &Hello,
        fleet: bool,
    ) -> Result<Option<CoverageReset>, StoreError> {
        if hello.source != source
            || hello.v != 1
            || hello.stream_id.is_empty()
            || hello.next_seq == 0
            || hello.next_seq > MAX_SEQ
            || hello.oldest_seq == 0
            || hello.oldest_seq > hello.next_seq
            || hello.last_acked_seq > MAX_SEQ
            || hello.last_acked_seq >= hello.next_seq
        {
            return Err(StoreError::Backend("invalid relay hello".into()));
        }
        let mut watches = 0;
        let now = now_ms();
        let reset = self.inner.with_conn_fenced(|conn| {
            fleet_watches::begin_relay_leg(conn, source, fleet)?;
            let mut reset = None;
            let old = cursor(conn, source)?;
            let changed = old.as_ref().is_some_and(|old| old.stream_id != hello.stream_id);
            let mut committed = old.as_ref().filter(|_| !changed).map_or(0, |c| c.committed_seq);
            if changed {
                reset = Some(CoverageReset::StreamChanged);
                tracing::warn!(
                    target: "relay",
                    %source,
                    "relay stream changed; full reconcile queued"
                );
                watches += reconcile(conn, None, ReconcileReason::CoverageReset)?;
            }
            let floor = hello.oldest_seq - 1;
            // On the same stream the relay will next send `next_seq`, so a
            // cursor at or past it means the relay's sequence went backwards
            // (its state was lost or restored). Every event it now sends would
            // be discarded as already committed, so restart from what it still
            // holds and reconcile everything, as for a changed stream.
            if !changed && committed >= hello.next_seq {
                reset = Some(CoverageReset::SequenceReset);
                tracing::warn!(
                    target: "relay",
                    %source,
                    committed_seq = committed,
                    next_seq = hello.next_seq,
                    "relay sequence went back; full reconcile queued"
                );
                watches += reconcile(conn, None, ReconcileReason::CoverageReset)?;
                committed = floor.max(hello.last_acked_seq.min(hello.next_seq - 1));
            }
            if committed < floor || committed < hello.last_acked_seq {
                reset = reset.or(Some(CoverageReset::Gap));
                tracing::warn!(
                    target: "relay",
                    %source,
                    first_missing_seq = committed + 1,
                    last_missing_seq = floor.max(hello.last_acked_seq),
                    "relay gap; full reconcile queued"
                );
                watches += reconcile(conn, None, ReconcileReason::CoverageReset)?;
                committed = floor.max(hello.last_acked_seq);
            }
            // Before the first connection nothing was promised, so nothing
            // is missing.
            if reset.is_some() && old.is_some() && source == GITHUB_SOURCE {
                github_app::mark_gap(
                    conn,
                    None,
                    github_app::POLLS_AFTER_AN_UNKNOWN_LOSS,
                    now,
                )?;
            }
            let committed = i64::try_from(committed)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            conn.execute("INSERT INTO relay_cursor(source,stream_id,committed_seq) VALUES (?1,?2,?3)
                ON CONFLICT(source) DO UPDATE SET stream_id=excluded.stream_id,committed_seq=excluded.committed_seq",
                (source, &hello.stream_id, committed))?;
            Ok(reset)
        })?;
        if let Some(reset) = reset {
            log_marker_due(reset.name(), watches);
        }
        Ok(reset)
    }

    /// The cursor, drop ledger, reconcile queue and event/outbox insert commit together.
    pub fn commit_relay_event(
        &self,
        source: &str,
        stream: &str,
        event: &Event,
    ) -> Result<(), StoreError> {
        self.commit_relay_event_with_outcome(source, stream, event)
            .map(|_| ())
    }

    /// Report admission only after the cursor and event transaction has committed.
    pub fn commit_relay_event_with_outcome(
        &self,
        source: &str,
        stream: &str,
        event: &Event,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_relay_frame(
            source,
            stream,
            event,
            Some(event.installation_id),
            None,
            true,
        )
        .map(decided)
    }

    /// The same for the events of CortexKit's app. With `app_watches_current`
    /// false, a repository without a watch may be one that this computer
    /// hasn't matched with a project yet. An event for it is then left open:
    /// nothing is stored, not even that it arrived, and the result is `None`.
    pub fn commit_relay_event_or_leave_open(
        &self,
        source: &str,
        stream: &str,
        event: &Event,
        app_watches_current: bool,
    ) -> Result<Option<CommitOutcome>, StoreError> {
        self.commit_relay_frame(
            source,
            stream,
            event,
            Some(event.installation_id),
            None,
            app_watches_current,
        )
    }

    pub fn commit_app_relay_event(
        &self,
        stream: &str,
        event: &Event<Option<i64>>,
        app_id: Option<i64>,
        metadata: &AppRelayMetadata,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_relay_frame(
            GITHUB_APPS_SOURCE,
            stream,
            event,
            event.installation_id,
            Some((app_id, metadata)),
            true,
        )
        .map(decided)
    }

    fn commit_relay_frame<I>(
        &self,
        source: &str,
        stream: &str,
        event: &Event<I>,
        installation_id: Option<i64>,
        app: Option<(Option<i64>, &AppRelayMetadata)>,
        app_watches_current: bool,
    ) -> Result<Option<CommitOutcome>, StoreError> {
        let received = parse_to_millis(&event.received_at)
            .ok_or_else(|| StoreError::Backend("invalid relay receipt time".into()))?;
        if event.seq == 0
            || event.received_at.len() != 24
            || event.received_at.as_bytes().get(10) != Some(&b'T')
            || event.received_at.as_bytes().get(19) != Some(&b'.')
            || !event.received_at.ends_with('Z')
            || event.seq > MAX_SEQ
            || event.delivery_id.is_empty()
            || !event.body.is_object()
        {
            return Err(StoreError::Backend("invalid relay event".into()));
        }
        let mut outcome = CommitOutcome::CursorOnly;
        let mut committed_new = false;
        let mut due_watches = 0;
        let mut marker_reason = "pr_comment_reread";
        let mut late_ci = None;
        let mut left_open = false;
        let committed = self.inner.with_conn_fenced(|conn| {
            let current = cursor(conn, source)?.ok_or_else(protocol_error)?;
            if current.stream_id != stream {
                return Err(protocol_error());
            }
            if event.seq <= current.committed_seq {
                return fleet_watches::restage_relay_cursor(conn, source, current.committed_seq);
            }
            if event.seq != current.committed_seq + 1 {
                return Err(protocol_error());
            }
            let seq = i64::try_from(event.seq)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let advance = || {
                conn.execute(
                    "UPDATE relay_cursor SET committed_seq=?1 WHERE source=?2 AND stream_id=?3",
                    (seq, source, stream),
                )?;
                fleet_watches::stage_relay_cursor(conn, source)
            };
            let admitted = match app {
                Some((app_id, metadata)) => app_admission(conn, event, app_id, metadata)?,
                None => Ok(Vec::new()),
            };
            let repositories = match admitted {
                Ok(repositories) => repositories,
                Err(reason) => {
                    outcome = record_drop(conn, event, reason)?;
                    return advance();
                }
            };
            committed_new = true;
            let stub_without_repo = event.stub.is_some() && event.body.get("repository").is_none();
            match event.stub {
                Some(stub) if app.is_some() && stub_without_repo => {
                    marker_reason = match stub {
                        Stub::Oversized => "oversized",
                        Stub::RateLimited => "rate_limited",
                        Stub::Overflow => "overflow",
                    };
                    for repo in repositories {
                        due_watches +=
                            reconcile(conn, Some((&repo, None)), ReconcileReason::WebhookMarker)?;
                    }
                    if matches!(stub, Stub::Overflow) {
                        tracing::warn!(
                            target: "relay",
                            %source,
                            seq = event.seq,
                            "relay overflow gap; bound repositories queued for reconcile"
                        );
                    }
                }
                Some(stub @ (Stub::Oversized | Stub::RateLimited)) => {
                    marker_reason = match stub {
                        Stub::Oversized => "oversized",
                        _ => "rate_limited",
                    };
                    let polls = polls_that_announce(event).filter(|_| source == GITHUB_SOURCE);
                    let named = repository(&event.body).map(|(_, id)| id);
                    // A gap is recorded on the repository's watch. Without one
                    // nobody would hear that something is missing.
                    if let (false, Some(_), Some(id)) = (app_watches_current, polls, named) {
                        if github_app::watch_of(conn, id)?.is_none() {
                            left_open = true;
                            return Err(protocol_error());
                        }
                    }
                    due_watches += reread(conn, event)?;
                    if let Some(polls) = polls {
                        github_app::mark_gap(conn, named, polls, received)?;
                    }
                }
                Some(Stub::Overflow) if app.is_some() => {
                    marker_reason = "overflow";
                    due_watches += reread(conn, event)?;
                }
                Some(Stub::Overflow) => {
                    tracing::warn!(
                        target: "relay",
                        seq = event.seq,
                        installation = installation_id.unwrap_or_default(),
                        "relay overflow gap; full reconcile queued"
                    );
                    // Relay installations are not agent bot Apps; without an authoritative mapping, reconcile all watches.
                    marker_reason = "overflow";
                    due_watches += reconcile(conn, None, ReconcileReason::WebhookMarker)?;
                    if source == GITHUB_SOURCE {
                        let named = repository(&event.body).map(|(_, id)| id);
                        github_app::mark_gap(
                            conn,
                            named,
                            github_app::POLLS_AFTER_AN_UNKNOWN_LOSS,
                            received,
                        )?;
                    }
                }
                None if event.event == "cortexkit_installation_bound" => {
                    marker_reason = "installation_bound";
                    match event.body.get("repositories") {
                        Some(Value::Null) => {
                            due_watches += reconcile(conn, None, ReconcileReason::WebhookMarker)?
                        }
                        Some(Value::Array(repos)) => {
                            for repo in repos {
                                if let Some((name, id)) = repository_item(repo) {
                                    due_watches += reconcile(
                                        conn,
                                        Some((&name, Some(id))),
                                        ReconcileReason::WebhookMarker,
                                    )?;
                                }
                            }
                        }
                        _ => return Err(protocol_error()),
                    }
                }
                None => {
                    match admit(
                        conn,
                        event,
                        source == GITHUB_SOURCE,
                        app_watches_current,
                        received,
                        &self.ci_runs,
                        &mut due_watches,
                        &mut late_ci,
                    )? {
                        Ok(()) => outcome = CommitOutcome::Stored,
                        Err(
                            DropReason::UnwatchedRepository | DropReason::RepositoryIdentityChanged,
                        ) if !app_watches_current => {
                            left_open = true;
                            // Any error takes back what was written so far.
                            return Err(protocol_error());
                        }
                        Err(reason) => outcome = record_drop(conn, event, reason)?,
                    }
                }
            }
            advance()
        });
        if left_open {
            return Ok(None);
        }
        committed?;
        if let Some(LateCiDelivery {
            repo,
            kind,
            id,
            late_ms,
        }) = late_ci
        {
            tracing::info!(
                target: "relay",
                repository = %repo,
                ci_kind = %kind,
                github_number = %id,
                late_ms,
                "CI webhook dropped as already delivered by polling"
            );
        }
        log_marker_due(marker_reason, due_watches);
        if committed_new && event.stub.is_none() && event.event == "workflow_run" {
            self.ci_runs.remember(event, received);
        }
        if outcome == CommitOutcome::Stored {
            self.outbox_ready.notify_one();
            self.hub_events_ready.notify_one();
        }
        Ok(Some(outcome))
    }
}

fn decided(outcome: Option<CommitOutcome>) -> CommitOutcome {
    outcome.expect("only a commit without current app watches is left open")
}

fn repository_item(repo: &Value) -> Option<(String, i64)> {
    let name = repo.get("full_name")?.as_str()?;
    if name.trim().is_empty() {
        return None;
    }
    Some((
        name.to_owned(),
        repo.get("id")?.as_i64().filter(|id| *id > 0)?,
    ))
}
fn repository(body: &Value) -> Option<(String, i64)> {
    repository_item(body.get("repository")?)
}

struct Watch {
    principal: String,
    connection: String,
    subscription: String,
    project: Option<String>,
    other_projects: Vec<String>,
}

impl Watch {
    /// A row of principal, connection, subscription, label and other projects.
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let (project, other_projects) = event_projects(row, 3)?;
        Ok(Self {
            principal: row.get(0)?,
            connection: row.get(1)?,
            subscription: row.get(2)?,
            project,
            other_projects,
        })
    }
}

/// The project on a watch's label, and the others beside it. An event of the
/// watch gets both.
type EventProjects = (Option<String>, Vec<String>);

/// From the column `label` and the one after it.
fn event_projects(row: &rusqlite::Row<'_>, label: usize) -> rusqlite::Result<EventProjects> {
    let project: Option<String> = row.get(label)?;
    let others = watch_projects::from_column(project.as_deref(), row.get(label + 1)?);
    Ok((project, others))
}

fn watch(conn: &rusqlite::Connection, repo: &str, action: &str) -> rusqlite::Result<Option<Watch>> {
    // A paused poller can still receive webhooks on its existing CI or release
    // watch. Reuse ownership's rule so stale or retired watches stay excluded.
    // A release watch that a flow asked for has no project, so it mustn't take
    // the event from the project's own watch.
    let exists = if matches!(action, "list_workflow_runs" | "get_latest_release") {
        super::repository_ownership_store::WATCH_EXISTS_SQL
    } else {
        "s.status='active'"
    };
    conn.query_row(&format!("SELECT s.principal,s.connection_id,s.subscription_id,s.project_id,s.other_projects
        FROM trigger_subscriptions s JOIN connections c ON c.principal=s.principal AND c.connection_id=s.connection_id
        WHERE {exists} AND s.outside_github_watch=0 AND c.status IN ('active','degraded')
        AND c.app_key IN ('github','github_actions') AND s.action=?2
        AND lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo'))=lower(?1)
        ORDER BY s.subscription_id LIMIT 1"), (repo, action), Watch::from_row).optional()
}

/// The projects that hear of everything `action` reads in this repository: the
/// ones of the polled watch of the whole repository, or of the app's. Whether
/// that watch works at the moment doesn't matter. It only says whose the
/// repository is, and a connection in trouble is still polled.
pub(super) fn watching_projects(
    conn: &Connection,
    repo: &str,
    repo_id: i64,
    action: &str,
) -> rusqlite::Result<EventProjects> {
    let polled = conn
        .query_row(
            &format!(
                "SELECT s.project_id,s.other_projects FROM trigger_subscriptions s
                 JOIN connections c ON c.principal=s.principal AND c.connection_id=s.connection_id
                 WHERE {} AND s.outside_github_watch=0 AND s.project_id IS NOT NULL
                 AND c.status IN ('active','degraded') AND c.app_key IN ('github','github_actions')
                 AND s.action=?2
                 AND lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo'))=lower(?1)
                 ORDER BY s.subscription_id LIMIT 1",
                super::repository_ownership_store::WATCH_EXISTS_SQL
            ),
            (repo, action),
            |row| event_projects(row, 0),
        )
        .optional()?;
    Ok(match polled {
        Some(projects) => projects,
        None => github_app::watch_of(conn, repo_id)?
            .map(|watch| (Some(watch.project_id), watch.other_projects))
            .unwrap_or_default(),
    })
}

// The relay delivers to an issue or pull-request watch only when both active
// GitHub watches share a repository, principal and project. The scheduler uses
// the same eligibility to decide which watches can poll less frequently.
const PAIRED_WATCHES: &str = "
        FROM trigger_subscriptions s JOIN connections c ON c.principal=s.principal AND c.connection_id=s.connection_id
        WHERE s.status='active' AND c.status IN ('active','degraded') AND c.app_key='github'
        AND s.action IN ('list_issues','list_pull_requests')
        AND NOT EXISTS (SELECT 1 FROM github_outside_watches w WHERE w.subscription_id=s.subscription_id)
        AND EXISTS (SELECT 1 FROM trigger_subscriptions p JOIN connections pc
            ON pc.principal=p.principal AND pc.connection_id=p.connection_id
            WHERE p.principal=s.principal AND p.project_id IS s.project_id AND p.status='active'
            AND pc.status IN ('active','degraded') AND pc.app_key='github'
            AND NOT EXISTS (SELECT 1 FROM github_outside_watches w WHERE w.subscription_id=p.subscription_id)
            AND p.action=CASE s.action WHEN 'list_issues' THEN 'list_pull_requests' ELSE 'list_issues' END
            AND lower(json_extract(p.fixed_args,'$.owner') || '/' || json_extract(p.fixed_args,'$.repo'))
                = lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo')))";

fn paired_watches(conn: &Connection, repo: &str, action: &str) -> rusqlite::Result<Vec<Watch>> {
    conn.prepare(&format!("SELECT s.principal,s.connection_id,s.subscription_id,s.project_id,s.other_projects
        {PAIRED_WATCHES} AND s.action=?2
        AND lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo'))=lower(?1)
        ORDER BY s.subscription_id"))?
        .query_map((repo, action), Watch::from_row)?.collect()
}

impl PlexusStore {
    pub(crate) fn relay_paired_subscription_ids(
        &self,
        principal: &str,
    ) -> Result<std::collections::HashSet<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT s.subscription_id {PAIRED_WATCHES} AND s.principal=?1"
            ))?
            .query_map([principal], |row| row.get(0))?
            .collect()
        })
    }
}

/// The watch action whose polled inserts can prove the relay missed a delivery.
///
/// Only webhook-backed completed CI runs and jobs qualify: the relay stores
/// their `workflow_run` or `workflow_job` webhooks under the same event key a
/// poll would derive, subject to the exceptions below. Issues and pull
/// requests do not: their `updated_at` also moves on activity the relay
/// carries no webhook for, or turns into a re-read instead of a stored event
/// (a comment on a pull request). A polled issue or PR change is therefore
/// not evidence that the relay lost anything, and counting it raised false
/// "connected but not delivering" warnings in production.
pub(super) fn poll_coverage_action(event_name: &str) -> Option<&'static str> {
    match event_name {
        crate::event_key::GITHUB_CI_RUN_COMPLETED
        | crate::event_key::GITHUB_CI_JOB_COMPLETED
        | crate::event_key::GITHUB_CI_JOB_FAILED => Some("list_workflow_runs"),
        _ => None,
    }
}

/// Startup failures have no run webhook.
pub(super) fn github_sends_no_webhook(event: &KeyedPollEventInput<'_>) -> bool {
    event.identity.as_ref().is_some_and(|identity| {
        identity.event_name == crate::event_key::GITHUB_CI_RUN_COMPLETED
            && event.event.payload["conclusion"] == "startup_failure"
    })
}

pub(super) fn covers_poll_watch(
    conn: &Connection,
    principal: &str,
    subscription_id: &str,
    repo: &str,
    action: &str,
) -> rusqlite::Result<bool> {
    // Share admission's target selection, so a delivery the relay would have
    // dropped as unwatched for this subscription can never count as a miss.
    Ok(watch(conn, repo, action)?.is_some_and(|target| {
        target.principal == principal && target.subscription == subscription_id
    }))
}

/// The polls that together bring what a delivery would have announced that came
/// without its content. The list is empty if no poll does, and it is `None` if
/// the delivery would have become no notice. The relay keeps the event's name,
/// and its action unless that was too long.
fn polls_that_announce<I>(event: &Event<I>) -> Option<&'static [&'static str]> {
    let action = |wanted: &str| {
        event
            .action
            .as_deref()
            .is_none_or(|action| action == wanted)
    };
    match event.event.as_str() {
        "issues" => Some(&["list_issues"]),
        // The relay doesn't say whether the comment is on a pull request.
        "issue_comment" => Some(&["list_issues", "list_pull_requests"]),
        // These have a notice of their own, which only the relay brings.
        "pull_request" if action("dequeued") => Some(&[]),
        "pull_request_review" if action("submitted") => Some(&[]),
        "pull_request_review_comment" if action("created") => Some(&[]),
        "pull_request" | "pull_request_review" | "pull_request_review_comment" => {
            Some(&["list_pull_requests"])
        }
        "release" if action("published") => Some(&["get_latest_release"]),
        "workflow_run" | "workflow_job" if action("completed") => Some(&["list_workflow_runs"]),
        _ => None,
    }
}

type EventShape = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn event_shape<I>(event: &Event<I>) -> Result<EventShape, DropReason> {
    use crate::event_key::*;
    Ok(match event.event.as_str() {
        "issues" | "issue_comment" => (
            GITHUB_ISSUE_CHANGED,
            "issue",
            "issue",
            "list_issues",
            "updated_at",
        ),
        "pull_request" if event.action.as_deref() == Some("dequeued") => (
            GITHUB_PR_DEQUEUED,
            "pull_request",
            "pull_request",
            "list_pull_requests",
            "updated_at",
        ),
        "pull_request" | "pull_request_review" | "pull_request_review_comment" => (
            GITHUB_PR_CHANGED,
            "pull_request",
            "pull_request",
            "list_pull_requests",
            "updated_at",
        ),
        "release" if event.action.as_deref() == Some("published") => (
            GITHUB_RELEASE_PUBLISHED,
            "release",
            "release",
            "get_latest_release",
            "published_at",
        ),
        "workflow_job"
            if event
                .body
                .pointer("/workflow_job/status")
                .and_then(Value::as_str)
                == Some("completed") =>
        {
            // Without a conclusion no key can be made, which refuses it later.
            let conclusion = event
                .body
                .pointer("/workflow_job/conclusion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(event_name) = ci_job_event(conclusion) else {
                return Err(DropReason::SkippedJob);
            };
            (
                event_name,
                "ci_job",
                "workflow_job",
                "list_workflow_runs",
                "completed_at",
            )
        }
        "workflow_run"
            if event
                .body
                .pointer("/workflow_run/status")
                .and_then(Value::as_str)
                == Some("completed") =>
        {
            (
                GITHUB_CI_RUN_COMPLETED,
                "ci_run",
                "workflow_run",
                "list_workflow_runs",
                "updated_at",
            )
        }
        _ => return Err(DropReason::UnsupportedEvent),
    })
}

/// The headers that a delivery fills. The projects follow from each watch.
fn relay_headers(repo: &str, kind: &str, payload: &Value) -> EventHeaders {
    let prs = payload.get("pull_requests").and_then(Value::as_array);
    EventHeaders {
        repo: repo.into(),
        project: None,
        other_projects: Vec::new(),
        pr: if matches!(
            kind,
            crate::event_key::GITHUB_PR_CHANGED | crate::event_key::GITHUB_PR_DEQUEUED
        ) {
            payload.get("number").map(Value::to_string)
        } else {
            prs.filter(|prs| prs.len() == 1)
                .and_then(|prs| prs[0].get("number"))
                .map(Value::to_string)
        },
        branch: payload
            .get("head_branch")
            .and_then(Value::as_str)
            .map(str::to_owned),
        conclusion: payload
            .get("conclusion")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

fn relay_projects(
    conn: &Connection,
    repo: &str,
    target: &Watch,
    action: &str,
) -> rusqlite::Result<EventProjects> {
    let own = || (target.project.clone(), target.other_projects.clone());
    if target.connection == github_app::CONNECTION
        || matches!(action, "list_issues" | "list_pull_requests")
    {
        return Ok(own());
    }
    // CI and release watches inherit the repository's issue-watch annotation,
    // but another principal's annotation must not replace their own routing.
    let of_issues = conn.query_row("SELECT s.project_id,s.other_projects FROM trigger_subscriptions s
        JOIN connections c ON c.principal=s.principal AND c.connection_id=s.connection_id
        WHERE s.principal=?2 AND s.status='active' AND s.action='list_issues' AND s.outside_github_watch=0
        AND c.status IN ('active','degraded') AND c.app_key='github'
        AND lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo'))=lower(?1)
        ORDER BY s.subscription_id LIMIT 1", (repo, &target.principal), |row| event_projects(row, 0)).optional()?;
    Ok(of_issues.unwrap_or_else(own))
}

/// Whether text from the network is an `owner/name` and nothing else, such as
/// an address or several lines. Only then is it safe to log.
pub(crate) fn is_repository_name(text: &str) -> bool {
    text.split_once('/').is_some_and(|(owner, name)| {
        [owner, name].iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    })
}

/// Whether an event of CortexKit's public GitHub app says that its list of
/// repositories, or a name in it, is different now. GitHub doesn't promise one
/// for every change, so the list is also read again from time to time.
pub fn changes_app_repositories<I>(event: &Event<I>) -> bool {
    match event.event.as_str() {
        "installation"
        | "installation_repositories"
        | "cortexkit_installation_bound"
        | "cortexkit_installation_released" => true,
        "repository" => matches!(
            event.action.as_deref(),
            Some("created" | "renamed" | "transferred" | "deleted")
        ),
        _ => false,
    }
}

/// The pull request that a comment was written on, in the form of the pull
/// request events. A comment's event describes it as an issue and leaves out
/// its branches.
fn commented_pull_request(issue: &Value) -> Value {
    let mut item = json!({
        "html_url": issue["pull_request"]["html_url"],
        "merged_at": issue["pull_request"]["merged_at"],
    });
    for field in [
        "number",
        "title",
        "state",
        "user",
        "labels",
        "draft",
        "created_at",
        "updated_at",
        "closed_at",
    ] {
        item[field] = issue[field].clone();
    }
    item
}

struct LateCiDelivery {
    repo: String,
    kind: &'static str,
    id: u64,
    late_ms: i64,
}

fn late_ci_delivery(
    conn: &rusqlite::Connection,
    event_id: &str,
    event_key: &str,
    item_kind: &str,
    payload: &Value,
    received: i64,
    repo: String,
) -> Option<LateCiDelivery> {
    let kind = match item_kind {
        "ci_job" => crate::event_key::PolledCi::Job,
        "ci_run" => crate::event_key::PolledCi::Run,
        _ => return None,
    };
    if !is_repository_name(&repo) {
        return None;
    }
    let id = payload["id"].as_u64()?;
    let attempt = payload["run_attempt"].as_u64()?;
    // Only a row that a poll stored counts here.
    // This diagnostic lookup must not stop the cursor from committing.
    let created_at_ms: i64 = conn
        .query_row(
            "SELECT created_at_ms FROM trigger_events
             WHERE event_id=?1 AND event_key=?2 AND vendor_event_id=?3 AND delivery_id IS NULL",
            (event_id, event_key, kind.id(id, attempt)),
            |row| row.get(0),
        )
        .ok()?;
    Some(LateCiDelivery {
        repo,
        kind: kind.as_str(),
        id,
        // A queued relay delivery may have reached the relay before the poll.
        late_ms: received.saturating_sub(created_at_ms),
    })
}

#[allow(clippy::too_many_arguments)]
fn admit<I>(
    conn: &rusqlite::Connection,
    event: &Event<I>,
    through_the_app: bool,
    app_watches_current: bool,
    received: i64,
    ci_runs: &CiRunCache,
    due_watches: &mut usize,
    late_ci: &mut Option<LateCiDelivery>,
) -> rusqlite::Result<Result<(), DropReason>> {
    if matches!(
        event.event.as_str(),
        "installation" | "installation_repositories" | "cortexkit_installation_released"
    ) {
        // These name what the app may see now. They aren't about one repository.
        return Ok(Err(DropReason::UnsupportedEvent));
    }
    let Some((repo, repo_id)) = repository(&event.body) else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    // The app's own watch takes what no polled watch takes, but only from the
    // app itself: the bot of an agent can be installed where the person never
    // connected the app.
    let app_watch = if through_the_app {
        github_app::watch_of(conn, repo_id)?
    } else {
        None
    };
    let watched: bool = conn.query_row("SELECT EXISTS (SELECT 1 FROM trigger_subscriptions s
        JOIN connections c ON c.principal=s.principal AND c.connection_id=s.connection_id
        WHERE s.status <> 'retired' AND c.status IN ('active','degraded') AND c.app_key IN ('github','github_actions')
        AND lower(json_extract(s.fixed_args,'$.owner') || '/' || json_extract(s.fixed_args,'$.repo'))=lower(?1))",
        [&repo], |row| row.get(0))?;
    if !watched && app_watch.is_none() {
        return Ok(Err(DropReason::UnwatchedRepository));
    }
    let recorded: Option<i64> = conn
        .query_row(
            "SELECT repo_id FROM github_repo_id_cache WHERE repo=lower(?1)",
            [&repo],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if recorded.is_some_and(|old| old != repo_id) {
        // This suspends the polled watches of the old repository. The app's
        // watch goes by the number, so it is about the new one.
        event_outbox::record_repo_id_resolution_on_conn(conn, &repo, Some(repo_id), received)?;
        if app_watch.is_none() {
            return Ok(Err(DropReason::RepositoryIdentityChanged));
        }
    }
    if event.event == "repository_advisory" {
        // Never fall through to the generic item path: it stores the source
        // object's payload, and a repository_advisory object can carry the
        // report's title, description and author.
        return admit_security_report(conn, event, &repo, repo_id, received);
    }
    let on_pull_request =
        event.event == "issue_comment" && event.body["issue"].get("pull_request").is_some();
    if on_pull_request {
        // A PR conversation comment contains an issue timestamp, not the PR's
        // canonical timestamp. Let the PR poll publish and enrich the change
        // instead of emitting a second event under an issue key. A watch of
        // single pull requests outside the projects is polled soon as well
        // when it follows this one, but it speaks only to the flow that made
        // it, so the project still needs its own notice.
        let queued = conn
            .prepare(
                "UPDATE trigger_subscriptions SET last_polled_at_ms=NULL, relay_poll_retry_s=0
                 WHERE status='active' AND action='list_pull_requests'
                 AND lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo'))=lower(?1)
                 AND (outside_github_watch=0 OR EXISTS (SELECT 1 FROM github_outside_watches w
                     WHERE w.subscription_id=trigger_subscriptions.subscription_id
                       AND w.number=?2 AND w.expires_at_ms>?3))
                 AND EXISTS (SELECT 1 FROM connections c WHERE c.principal=trigger_subscriptions.principal
                     AND c.connection_id=trigger_subscriptions.connection_id AND c.status IN ('active','degraded')
                     AND c.app_key IN ('github','github_actions'))
                 RETURNING outside_github_watch=0",
            )?
            .query_map((&repo, event.body["issue"]["number"].as_i64(), now_ms()), |row| {
                row.get(0)
            })?
            .collect::<rusqlite::Result<Vec<bool>>>()?;
        *due_watches += queued.len();
        // The flow's watch is enough only if it's certain that no project wants
        // the comment.
        let only_for_flows = app_watch.is_none() && app_watches_current && !queued.is_empty();
        if queued.contains(&true) || only_for_flows {
            return Ok(Err(DropReason::PrCommentReread));
        }
        if app_watch.is_none() {
            return Ok(Err(DropReason::UnwatchedRepository));
        }
        // Nobody polls the pull request for the project, so the event itself
        // has to do.
    }
    let commented = on_pull_request.then(|| commented_pull_request(&event.body["issue"]));
    let shape = match &commented {
        Some(_) => Ok((
            crate::event_key::GITHUB_PR_CHANGED,
            "pull_request",
            "pull_request",
            "list_pull_requests",
            "updated_at",
        )),
        None => event_shape(event),
    };
    let (kind, item_kind, item_field, action, timestamp_field) = match shape {
        Ok(shape) => shape,
        Err(reason) => return Ok(Err(reason)),
    };
    let Some(payload) = commented
        .as_ref()
        .or_else(|| event.body.get(item_field))
        .filter(|v| v.is_object())
    else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    let dequeued = kind == crate::event_key::GITHUB_PR_DEQUEUED;
    let activity = if dequeued {
        received
    } else if let Some(activity) = payload
        .get(timestamp_field)
        .and_then(Value::as_str)
        .and_then(parse_to_millis)
    {
        activity
    } else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    let fields = json!({"repo_id":repo_id,"number":payload.get("number"),"updated_at":payload.get("updated_at"),
        "release_id":payload.get("id"),"job_id":payload.get("id"),"run_id":payload.get("id"),
        "run_attempt":payload.get("run_attempt"),"conclusion":payload.get("conclusion"),
        "delivery_id":event.delivery_id});
    let Ok(key) = crate::event_key::derive_event_key(kind, &fields) else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    let dequeue_body;
    let payload = if dequeued {
        if !payload["number"].is_u64()
            || !payload["head"]["ref"].is_string()
            || !payload["head"]["sha"].is_string()
            || !event.body["reason"].is_string()
            || !event.body["sender"]["login"].is_string()
        {
            return Ok(Err(DropReason::InvalidPayload));
        }
        dequeue_body = json!({"repo":repo.to_ascii_lowercase(),"number":payload["number"],
            "head_ref":payload["head"]["ref"],"head_sha":payload["head"]["sha"],
            "reason":event.body["reason"],"sender":event.body["sender"]["login"]});
        &dequeue_body
    } else {
        payload
    };
    // Pair within one principal and project; independent first-row lookups can
    // combine unrelated owners. Fanout creates visibility rows, not extra notices.
    let mut targets: Vec<Watch> = if matches!(action, "list_issues" | "list_pull_requests") {
        paired_watches(conn, &repo, action)?
    } else {
        watch(conn, &repo, action)?.into_iter().collect()
    };
    if targets.is_empty() {
        targets.extend(app_watch.as_ref().map(|watch| Watch {
            principal: crate::github_watch::OWNER.into(),
            connection: github_app::CONNECTION.into(),
            subscription: watch.subscription_id.clone(),
            project: Some(watch.project_id.clone()),
            other_projects: watch.other_projects.clone(),
        }));
    }
    if targets.is_empty() {
        return Ok(Err(DropReason::UnwatchedRepository));
    }
    let change = (kind == crate::event_key::GITHUB_ISSUE_CHANGED).then(|| {
        if payload.get("created_at") == payload.get("updated_at") {
            "opened"
        } else {
            "updated"
        }
    });
    let headers = relay_headers(&repo, kind, payload);
    let identity = KeyedEventIdentity {
        event_key: &key,
        event_name: kind,
        repo_id,
        change,
        headers: &headers,
    };
    let actor = if matches!(kind, "github_issue_changed" | "github_pr_changed") {
        match event
            .body
            .pointer("/sender/login")
            .and_then(Value::as_str)
            .filter(|login| !login.is_empty() && !login.chars().any(char::is_whitespace))
        {
            // Store the login exactly as GitHub sends it. A GitHub App's account
            // login ends in "[bot]" (for example "magic-alfonso[bot]"), which is
            // also how the poller stores comment authors and how Prefrontal names
            // an agent's bot when it decides whether an event is the agent's own
            // echo. Stripping or adding the suffix would stop that match.
            Some(login) => ActorAttribution::Known(vec![login.to_owned()]),
            None => ActorAttribution::Unknown {
                code: ActorUnknownCode::UnrecognizedResponseShape,
            },
        }
    } else {
        ActorAttribution::NotEnriched
    };
    // Dequeues use delivery identity because queue transitions need not update
    // the PR timestamp. Changed-item webhooks share polling's identity, so a change seen both ways is one
    // stored event with one row in the publishing outbox. The copy that commits
    // first keeps its body and its actors. The event key is (repository id, item
    // number, updated_at to the second), so two different changes to one item in
    // the same second share a key: the second is treated as a duplicate and its
    // sender is lost. Polling behaves the same way, because a duplicate insert
    // never rewrites a stored row.
    //
    // Polling names an issue or a pull request by its number and compares each
    // version with the one stored last. A webhook's version goes under the same
    // name, so that it is part of that history; the delivery has a column of
    // its own. A dequeue isn't a version of the pull request: it has no state,
    // and its time is not the pull request's.
    let item_number = (matches!(item_kind, "issue" | "pull_request") && !dequeued)
        .then(|| payload["number"].to_string());
    let vendor_event_id = item_number.as_deref().unwrap_or(&event.delivery_id);
    let mut inserted_any = false;
    let mut duplicate_event_id = None;
    let mut delivery_id = Some(event.delivery_id.as_str());
    let mut gap = app_watch
        .as_ref()
        .is_some_and(|watch| watch.gap_since_ms.is_some());
    for target in &targets {
        let (project, other_projects) = relay_projects(conn, &repo, target, action)?;
        let headers = EventHeaders {
            project,
            other_projects,
            ..headers.clone()
        };
        let identity = KeyedEventIdentity {
            headers: &headers,
            ..identity
        };
        let inserted = insert_keyed_event_row(
            conn,
            &target.principal,
            &target.connection,
            &target.subscription,
            &KeyedPollEventInput {
                event: PollEventInput {
                    vendor_event_id,
                    payload,
                    observed_at_ms: received,
                    item_kind: Some(item_kind),
                    activity_at_ms: Some(activity),
                    actor: &actor,
                },
                identity: Some(identity),
                delivery_id: delivery_id.take(),
                envelope_context: crate::event_envelope::EnvelopeContext {
                    source: crate::event_envelope::EnvelopeSource::Webhook(event.action.clone()),
                    comment: event.body.get("comment").cloned(),
                    ci_run: (item_kind == "ci_job")
                        .then(|| ci_runs.for_job(&repo, payload, received))
                        .flatten(),
                },
            },
        )?;
        match inserted {
            TriggerEventInsertOutcome::Duplicate { event_id, .. } => {
                duplicate_event_id = Some(event_id);
            }
            TriggerEventInsertOutcome::Inserted { event_id } => {
                inserted_any = true;
                gap = gap && !github_app::tell_gap(conn, repo_id, &event_id)?;
            }
        }
    }
    inserted_any |= insert_review_notice(conn, event, &repo, repo_id, received, &targets)?;
    // Failed poll resolutions leave a cache row with a null id. Seed that row too,
    // so a polled copy can derive the same key; never overwrite a known identity.
    conn.execute("INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms,resolved_at_ms) VALUES (lower(?1),?2,?3,?3)
        ON CONFLICT(repo) DO UPDATE SET repo_id=excluded.repo_id,
            last_attempt_at_ms=excluded.last_attempt_at_ms,resolved_at_ms=excluded.resolved_at_ms
        WHERE github_repo_id_cache.repo_id IS NULL", (&repo, repo_id, received))?;
    Ok(if !inserted_any {
        *late_ci = duplicate_event_id
            .and_then(|id| late_ci_delivery(conn, &id, &key, item_kind, payload, received, repo));
        Err(DropReason::AlreadyDelivered)
    } else {
        Ok(())
    })
}

fn admit_security_report<I>(
    conn: &Connection,
    event: &Event<I>,
    repo: &str,
    repo_id: i64,
    received: i64,
) -> rusqlite::Result<Result<(), DropReason>> {
    use crate::event_key::{derive_event_key, GITHUB_SECURITY_REPORT_SUBMITTED};

    // GitHub puts action in the webhook body and the relay copies it onto the
    // frame. Accept only reported; published and unknown actions stay unsupported.
    if event.body.get("action").and_then(Value::as_str) != Some("reported")
        || event
            .action
            .as_deref()
            .is_some_and(|action| action != "reported")
    {
        return Ok(Err(DropReason::UnsupportedEvent));
    }
    let advisory = event
        .body
        .get("repository_advisory")
        .filter(|value| value.is_object());
    let ghsa_id = advisory
        .and_then(|item| item.get("ghsa_id"))
        .and_then(Value::as_str)
        .filter(|id| crate::security_body::valid_ghsa_id(id));
    let Some((advisory, ghsa_id)) = advisory.zip(ghsa_id) else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    let fields = json!({"repo_id": repo_id, "ghsa_id": ghsa_id});
    let Ok(key) = derive_event_key(GITHUB_SECURITY_REPORT_SUBMITTED, &fields) else {
        return Ok(Err(DropReason::InvalidPayload));
    };
    let (payload, activity) = crate::security_body::notice(&key, repo, ghsa_id, advisory);

    // Deliver to the same watches as an issue change: paired active list_issues
    // watches within one principal and project, never outside-repository watches.
    let targets = paired_watches(conn, repo, "list_issues")?;
    if targets.is_empty() {
        return Ok(Err(DropReason::UnwatchedRepository));
    }
    let mut inserted_any = false;
    for target in &targets {
        let headers = EventHeaders {
            repo: repo.to_owned(),
            project: target.project.clone(),
            other_projects: target.other_projects.clone(),
            pr: None,
            branch: None,
            conclusion: None,
        };
        // The notice is standalone, so there is no item-change row to own the
        // delivery id. Store only the semantic key in vendor_event_id, never
        // source fields, and deduplicate by (subscription, event_key).
        let outcome = insert_keyed_event_row(
            conn,
            &target.principal,
            &target.connection,
            &target.subscription,
            &KeyedPollEventInput {
                event: PollEventInput {
                    vendor_event_id: &key,
                    payload: &payload,
                    observed_at_ms: received,
                    item_kind: Some("security_report"),
                    activity_at_ms: activity,
                    actor: &ActorAttribution::NotEnriched,
                },
                identity: Some(KeyedEventIdentity {
                    event_key: &key,
                    event_name: GITHUB_SECURITY_REPORT_SUBMITTED,
                    repo_id,
                    change: None,
                    headers: &headers,
                }),
                delivery_id: None,
                envelope_context: Default::default(),
            },
        )?;
        inserted_any |= !matches!(outcome, TriggerEventInsertOutcome::Duplicate { .. });
    }
    if !inserted_any {
        return Ok(Err(DropReason::AlreadyDelivered));
    }
    conn.execute("INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms,resolved_at_ms) VALUES (lower(?1),?2,?3,?3)
        ON CONFLICT(repo) DO UPDATE SET repo_id=excluded.repo_id,
            last_attempt_at_ms=excluded.last_attempt_at_ms,resolved_at_ms=excluded.resolved_at_ms
        WHERE github_repo_id_cache.repo_id IS NULL", (repo, repo_id, received))?;
    Ok(Ok(()))
}

fn insert_review_notice<I>(
    conn: &Connection,
    event: &Event<I>,
    repo: &str,
    repo_id: i64,
    received: i64,
    targets: &[Watch],
) -> rusqlite::Result<bool> {
    use crate::event_key::*;
    let (kind, item, id_field, timestamp) = match event.event.as_str() {
        "pull_request_review" if event.action.as_deref() == Some("submitted") => (
            GITHUB_PR_REVIEW_SUBMITTED,
            "review",
            "review_id",
            "submitted_at",
        ),
        "pull_request_review_comment" if event.action.as_deref() == Some("created") => (
            GITHUB_PR_REVIEW_COMMENT_CREATED,
            "comment",
            "comment_id",
            "created_at",
        ),
        _ => return Ok(false),
    };
    let fields = json!({"repo_id": repo_id, (id_field): event.body[item]["id"]});
    let Ok(key) = derive_event_key(kind, &fields) else {
        return Ok(false);
    };
    let payload = crate::review_body::notice(kind, &key, repo, &event.body);
    let activity = event.body[item][timestamp]
        .as_str()
        .and_then(parse_to_millis);
    let mut inserted = false;
    for target in targets {
        let headers = EventHeaders {
            repo: repo.to_owned(),
            project: target.project.clone(),
            other_projects: target.other_projects.clone(),
            pr: payload["pr"].as_u64().map(|pr| pr.to_string()),
            ..Default::default()
        };
        // The item-change row already owns the delivery id. The supplemental
        // notice deduplicates by its semantic key, including across deliveries.
        let outcome = insert_keyed_event_row(
            conn,
            &target.principal,
            &target.connection,
            &target.subscription,
            &KeyedPollEventInput {
                event: PollEventInput {
                    vendor_event_id: &key,
                    payload: &payload,
                    observed_at_ms: received,
                    item_kind: Some(item),
                    activity_at_ms: activity,
                    actor: &ActorAttribution::NotEnriched,
                },
                identity: Some(KeyedEventIdentity {
                    event_key: &key,
                    event_name: kind,
                    repo_id,
                    change: None,
                    headers: &headers,
                }),
                delivery_id: None,
                envelope_context: Default::default(),
            },
        )?;
        inserted |= !matches!(outcome, TriggerEventInsertOutcome::Duplicate { .. });
    }
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    mod dequeue_tests {
        include!("relay_dequeue_tests.rs");
    }
    mod item_version_tests {
        include!("relay_item_version_tests.rs");
    }
    use super::*;

    #[test]
    fn marker_due_logging_is_limited_to_once_per_minute_and_counts_suppressed_marks() {
        let mut log = MarkerLog::default();
        let now = Instant::now();
        assert_eq!(log.record(0, now), None);
        assert_eq!(log.record(2, now), Some((1, 2)));
        assert_eq!(
            log.record(3, now + Duration::from_secs(59)),
            None,
            "marker logs must be limited to once per minute"
        );
        assert_eq!(log.record(4, now + Duration::from_secs(60)), Some((2, 7)));
        assert_eq!(log.record(1, now + Duration::from_secs(61)), None);
        assert_eq!(log.record(5, now + Duration::from_secs(120)), Some((2, 6)));
    }

    #[test]
    fn ci_and_release_inherit_only_their_principals_issue_project() {
        let store = ci_relay_store();
        for principal in ["direct", "other"] {
            store
                .insert_connection(principal, "issues", "github", "active", &json!({}))
                .unwrap();
        }
        store.inner.with_conn_fenced(|conn| {
            for (id,principal,action,project) in [
                ("0-other","other","list_issues",Some("other-project")),
                ("9-own","direct","list_issues",Some("own-project")),
                ("0-item","direct","list_issues",None),
                ("0-flow","direct","get_latest_release",Some("flow-project")),
                ("release","direct","get_latest_release",None),
            ] {
                conn.execute("INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args,project_id,project_source)
                    VALUES (?1,?2,'issues',?3,300,'scalar_diff','hash','active',0,'{\"owner\":\"cortexkit\",\"repo\":\"aft\"}',?4,?5)",
                    rusqlite::params![id,principal,action,project,project.map(|_| "hand")])?;
            }
            // These two were asked for by flows. They sort first by their id, but
            // must not be taken for the project's own watches.
            conn.execute("UPDATE trigger_subscriptions SET outside_github_watch=1
                WHERE subscription_id IN ('0-item','0-flow')", [])?;
            // The issue watch has several projects. The CI watch doesn't have
            // them yet: the ownership pass copies them there last.
            conn.execute("UPDATE trigger_subscriptions
                SET project_source='entorhinal', other_projects='[\"second-project\"]'
                WHERE subscription_id='9-own'", [])?;
            Ok(())
        }).unwrap();
        let run = ci_webhook(
            1,
            "completed",
            "workflow_run",
            capture("webhook_ci_run"),
            "2030-10-08T09:00:00.000Z",
        );
        store.commit_relay_event("github", "stream", &run).unwrap();
        let release: Event = serde_json::from_value(json!({"seq":2,"delivery_id":"release-own","event":"release","action":"published","installation_id":42,
            "received_at":"2030-10-08T09:00:00.000Z","stub":null,"body":{"repository":{"id":183627762,"full_name":"cortexkit/aft"},"release":{"id":7,"published_at":"2030-10-08T09:00:00Z"}}})).unwrap();
        // The release must carry the same numeric repository identity as the run.
        let mut release = release;
        release.body["repository"]["id"] = run.body["repository"]["id"].clone();
        store
            .commit_relay_event("github", "stream", &release)
            .unwrap();
        let events = store.drain_event_outbox(10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events.iter().all(
                |event| event.headers.project.as_deref() == Some("own-project")
                    && event.headers.other_projects == ["second-project"]
            ),
            "CI/release routing inherits only the target principal's issue annotation"
        );
    }

    #[tokio::test]
    async fn paired_relay_fanout_keeps_one_canonical_notice_and_wake() {
        let store = ci_relay_store();
        for principal in ["alpha", "beta", "lonely"] {
            let status = if principal == "alpha" {
                "degraded"
            } else {
                "active"
            };
            store
                .insert_connection(principal, "github", "github", status, &json!({}))
                .unwrap();
        }
        store.inner.with_conn_fenced(|conn| {
            for (id,principal,action,project) in [
                ("a-issue","alpha","list_issues","a"),
                ("a-issue-extra","alpha","list_issues","a"),
                ("z-pr","alpha","list_pull_requests","a"),
                ("z-issue","beta","list_issues","b"),
                ("a-pr","beta","list_pull_requests","b"),
                ("unpaired","lonely","list_issues","a"),
            ] {
                conn.execute("INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args,project_id,project_source)
                    VALUES (?1,?2,'github',?3,300,'ordered_timestamp','hash','active',0,'{\"owner\":\"org\",\"repo\":\"repo\"}',?4,'hand')",
                    (id,principal,action,project))?;
            }
            Ok(())
        }).unwrap();
        let mut event: Event = serde_json::from_value(json!({
            "seq":1,"delivery_id":"issue-1","event":"issues","action":"edited","installation_id":42,
            "received_at":"2030-10-08T09:00:00.000Z","stub":null,
            "body":{"repository":{"id":101,"full_name":"org/repo"},"sender":{"login":"octocat"},
                "issue":{"number":7,"created_at":"2030-10-07T09:00:00Z","updated_at":"2030-10-08T09:00:00Z"}}
        })).unwrap();
        store
            .commit_relay_event("github", "stream", &event)
            .unwrap();
        assert_eq!(
            stored_count(&store, "trigger_events"),
            3,
            "every valid target gets visibility, never a mixed-principal pair"
        );
        assert_eq!(
            stored_count(&store, "event_outbox"),
            1,
            "fanout must not duplicate the notice that wakes an agent"
        );
        let canonical = store.drain_event_outbox(10).unwrap();
        assert_eq!(canonical.len(), 1);
        tokio::time::timeout(crate::bounded::HANG_GUARD, store.outbox_committed())
            .await
            .unwrap();
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(20),
            store.outbox_committed()
        )
        .await
        .is_err());
        event.seq = 2;
        event.delivery_id = "issue-replay".into();
        store
            .commit_relay_event("github", "stream", &event)
            .unwrap();
        assert_eq!(
            store.drain_event_outbox(10).unwrap(),
            canonical,
            "fanout/replay must not rewrite first-writer bytes"
        );
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(20),
            store.outbox_committed()
        )
        .await
        .is_err());
    }

    fn paired_item_relay_store() -> PlexusStore {
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        store
            .insert_connection("direct", "github", "github", "active", &json!({}))
            .unwrap();
        store
            .inner
            .with_conn_fenced(|conn| {
                for action in ["list_issues", "list_pull_requests"] {
                    conn.execute(
                        "INSERT INTO trigger_subscriptions (subscription_id, principal, connection_id,
                            action, cadence_s, cursor_kind, schema_hash, status, created_at_ms, fixed_args)
                         VALUES (?1, 'direct', 'github', ?1, 300, 'ordered_timestamp', 'hash',
                            'active', 0, '{\"owner\":\"org\",\"repo\":\"repo\"}')",
                        [action],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        store
            .relay_hello("github", &hello("stream", 1, 1, 0))
            .unwrap();
        store
    }

    /// A flow can follow an issue of a repository that a project watches. The
    /// webhook still goes to the project's watch and not to the flow's.
    #[test]
    fn a_flows_own_watch_takes_no_issue_from_the_projects_watch() {
        let store = paired_item_relay_store();
        let now = now_ms();
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO trigger_subscriptions (subscription_id, principal, connection_id,
                        action, cadence_s, cursor_kind, schema_hash, status, created_at_ms,
                        fixed_args, outside_github_watch)
                     VALUES ('a-flow', 'direct', 'github', 'list_issues', 900,
                        'ordered_timestamp', 'hash', 'active', 0,
                        '{\"owner\":\"org\",\"repo\":\"repo\"}', 1)",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO github_outside_watches VALUES
                     ('flow','agent','org/repo','issue',7,?1,'a-flow',0,?2,?2,101)",
                    [now + 3_600_000, now],
                )
            })
            .unwrap();
        let event: Event = serde_json::from_value(json!({
            "seq":1,"delivery_id":"issue-followed","event":"issues","action":"edited",
            "installation_id":42,"received_at":"2030-10-08T09:00:00.000Z","stub":null,
            "body":{"repository":{"id":101,"full_name":"org/repo"},"sender":{"login":"octocat"},
                "issue":{"number":7,"created_at":"2030-10-07T09:00:00Z","updated_at":"2030-10-08T09:00:00Z"}}
        }))
        .unwrap();
        store
            .commit_relay_event("github", "stream", &event)
            .unwrap();
        let notices = store.drain_event_outbox(10).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].subscription_id, "list_issues");
        assert_eq!(stored_count(&store, "trigger_events"), 1);
    }

    #[test]
    fn relay_queues_opened_envelope_when_status_changed_commits_first() {
        let store = paired_item_relay_store();
        let mut event: Event = serde_json::from_value(json!({
            "seq":1,"delivery_id":"issue-status","event":"issues","action":"status_changed",
            "installation_id":42,"received_at":"2026-12-03T15:50:00.100Z",
            "body":{"repository":{"id":101,"full_name":"org/repo"},"sender":{"login":"status-bot"},
                "issue":{"number":7,"created_at":"2026-12-03T15:50:00Z","updated_at":"2026-12-03T15:50:00Z"}}
        })).unwrap();
        assert_eq!(
            store
                .commit_relay_event_with_outcome("github", "stream", &event)
                .unwrap(),
            CommitOutcome::Stored
        );

        event.seq = 2;
        event.delivery_id = "issue-opened".into();
        event.action = Some("opened".into());
        event.received_at = "2026-12-03T15:50:00.200Z".into();
        event.body["sender"]["login"] = json!("issue-author");
        assert_eq!(
            store
                .commit_relay_event_with_outcome("github", "stream", &event)
                .unwrap(),
            CommitOutcome::Dropped(DropReason::AlreadyDelivered)
        );

        let pending = store.drain_event_outbox_version(10, 2).unwrap();
        assert_eq!(pending.len(), 1);
        let body: Value = serde_json::from_str(pending[0].envelope_v2.as_deref().unwrap()).unwrap();
        assert_eq!(body["actor_logins"], json!(["status-bot"]));
        assert_eq!(body["action"], "opened");
    }

    fn relay_issue_change_pair(
        closed_at: &str,
        actions: [&str; 2],
    ) -> event_outbox::CanonicalEvent {
        let store = paired_item_relay_store();
        let mut event: Event = serde_json::from_value(json!({
            "seq":1,"delivery_id":"first","event":"issues","action":actions[0],
            "installation_id":42,"received_at":"2026-12-03T15:50:01.100Z",
            "body":{"repository":{"id":101,"full_name":"org/repo"},"sender":{"login":"first-actor"},
                "issue":{"number":7,"created_at":"2026-12-03T15:49:50Z","updated_at":"2026-12-03T15:50:01Z",
                    "closed_at":closed_at,"state":"closed","title":"Example"}}
        }))
        .unwrap();
        let commit = |event: &Event| {
            store
                .commit_relay_event_with_outcome("github", "stream", event)
                .unwrap()
        };
        assert_eq!(commit(&event), CommitOutcome::Stored);
        let before_duplicate = store.drain_event_outbox_version(10, 2).unwrap();
        assert_eq!(before_duplicate.len(), 1);

        event.seq = 2;
        event.delivery_id = "second".into();
        event.action = Some(actions[1].into());
        event.received_at = "2026-12-03T15:50:01.200Z".into();
        event.body["sender"]["login"] = json!("second-actor");
        assert_eq!(
            commit(&event),
            CommitOutcome::Dropped(DropReason::AlreadyDelivered)
        );

        assert_eq!(
            store.drain_event_outbox_version(10, 2).unwrap(),
            before_duplicate
        );
        before_duplicate.into_iter().next().unwrap()
    }

    fn assert_relay_change(row: &event_outbox::CanonicalEvent, change: &str, action: &str) {
        assert_eq!(row.change.as_deref(), Some(change));
        let body: Value = serde_json::from_str(row.envelope_v2.as_deref().unwrap()).unwrap();
        assert_eq!(body["action"], action);
        assert_eq!(body["actor_logins"], json!(["first-actor"]));
    }

    #[test]
    fn relay_issue_change_status_then_closed() {
        let row = relay_issue_change_pair("2026-12-03T15:50:01Z", ["status_changed", "closed"]);
        assert_relay_change(&row, "closed", "closed");
        assert_eq!(
            row.envelope_v2.as_deref().unwrap(),
            concat!(
                r#"{"action":"closed","actor_logins":["first-actor"],"actor_unknown":null,"author":null,"author_is_agent_bot":null,"#,
                r#""comment_author":null,"comment_created_at":null,"comment_excerpt":null,"comment_updated_at":null,"comment_url":null,"#,
                r#""event_key":"4c14287c54b69f3bd3ccc9fd3752fff8bb330047b52df3aa243f4ab5db820ad4","#,
                r#""kind":"issue","number":7,"observed_at":"2026-12-03T15:50:01.100Z","repo":"org/repo","#,
                r#""state":"closed","title":"Example","updated_at":"2026-12-03T15:50:01Z","url":"https://github.com/org/repo/issues/7"}"#,
            )
        );
    }

    #[test]
    fn relay_issue_change_closed_then_status() {
        let row = relay_issue_change_pair(
            "2026-12-03T16:50:01.099+01:00",
            ["closed", "status_changed"],
        );
        assert_relay_change(&row, "closed", "closed");
    }

    #[test]
    fn relay_issue_change_after_an_earlier_close_is_updated() {
        let row = relay_issue_change_pair("2026-12-03T15:50:00Z", ["status_changed", "labeled"]);
        assert_relay_change(&row, "updated", "status_changed");
    }

    #[test]
    fn unwatched_relay_repositories_do_not_change_cached_identity() {
        let store = ci_relay_store();
        store
            .record_repo_id_resolution("org/away", Some(10), 1)
            .unwrap();
        let event: Event = serde_json::from_value(json!({
            "seq":1,"delivery_id":"away","event":"issues","action":"edited","installation_id":42,
            "received_at":"2030-10-08T09:00:00.000Z","stub":null,
            "body":{"repository":{"id":20,"full_name":"org/away"}}
        }))
        .unwrap();
        store
            .commit_relay_event("github", "stream", &event)
            .unwrap();
        let health = store.event_outbox_health().unwrap();
        assert_eq!(
            health.relay_drops.get("relay_drop_unwatched_repository"),
            Some(&1)
        );
        assert_eq!(health.repository_identity_changed, 0);
        assert_eq!(
            store.repo_id_cache("org/away").unwrap().unwrap().repo_id,
            Some(10)
        );
    }

    #[test]
    fn failed_relay_commit_does_not_seed_run_cache() {
        let store = ci_relay_store();
        let event = ci_webhook(
            1,
            "completed",
            "workflow_run",
            capture("webhook_ci_run"),
            "2030-10-08T09:00:00.000Z",
        );
        store.inner.with_conn_fenced(|conn| conn.execute_batch(
            "CREATE TRIGGER reject_cursor BEFORE UPDATE ON relay_cursor BEGIN SELECT RAISE(ABORT,'no commit'); END;")).unwrap();
        assert!(store
            .commit_relay_event("github", "stream", &event)
            .is_err());
        assert_eq!(
            store.ci_runs.len(),
            0,
            "cache must reflect successful commits only"
        );
        assert_eq!(
            store.relay_cursor("github").unwrap().unwrap().committed_seq,
            0
        );
        store
            .inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER reject_cursor"))
            .unwrap();
        store
            .commit_relay_event("github", "stream", &event)
            .unwrap();
        assert_eq!(store.ci_runs.len(), 1);
    }

    fn hello(stream: &str, next_seq: u64, oldest_seq: u64, last_acked_seq: u64) -> Hello {
        Hello {
            v: 1,
            source: "github".into(),
            stream_id: stream.into(),
            next_seq,
            oldest_seq,
            last_acked_seq,
        }
    }

    /// A relay whose sequence went backwards on the same stream restarts the
    /// cursor from what it still holds, instead of keeping a cursor ahead of
    /// every event it will send and discarding them all as already committed.
    #[test]
    fn a_relay_sequence_that_goes_backwards_resets_the_cursor() {
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        store
            .relay_hello("github", &hello("stream", 11, 1, 0))
            .unwrap();
        store
            .inner
            .with_conn_fenced(|conn| conn.execute("UPDATE relay_cursor SET committed_seq = 10", []))
            .unwrap();
        // Control: the same stream continuing forward keeps the cursor.
        store
            .relay_hello("github", &hello("stream", 11, 1, 10))
            .unwrap();
        assert_eq!(
            store.relay_cursor("github").unwrap().unwrap().committed_seq,
            10
        );

        store
            .relay_hello("github", &hello("stream", 5, 3, 0))
            .unwrap();
        assert_eq!(
            store.relay_cursor("github").unwrap().unwrap(),
            Cursor {
                stream_id: "stream".into(),
                committed_seq: 2
            },
            "the cursor restarts below the oldest event the relay still holds"
        );
    }
    /// A repository watched only for releases receives its release webhook:
    /// only issue and pull request events need the issue and pull request
    /// watch pair.
    #[tokio::test]
    async fn a_release_only_watch_receives_its_release_webhook() {
        // Run SQLite on a blocking thread and check the saved wake only after
        // commit completes, so the two waits fail separately.
        let commit_wait = crate::bounded::HANG_GUARD;
        let wake_wait = crate::bounded::HANG_GUARD;
        let inserted = tokio::task::spawn_blocking(|| {
            let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
                crate::test_scratch::store_path(),
            ))
            .unwrap();
            store
                .insert_connection("direct", "conn-1", "github", "active", &json!({}))
                .unwrap();
            store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "INSERT INTO trigger_subscriptions (subscription_id, principal, connection_id,
                        action, cadence_s, cursor_kind, schema_hash, status, created_at_ms, fixed_args)
                     VALUES ('release-watch', 'direct', 'conn-1', 'get_latest_release', 300,
                        'scalar_diff', 'hash-release', 'active', 1,
                        '{\"owner\":\"org\",\"repo\":\"repo\"}')",
                )
            })
            .unwrap();
            store
                .relay_hello("github", &hello("stream", 2, 1, 0))
                .unwrap();
            let time = "2030-10-08T09:00:00.000Z";
            let event: Event = serde_json::from_value(json!({
                "seq": 1, "delivery_id": "release-1", "event": "release", "action": "published",
                "installation_id": 42, "received_at": time, "stub": null,
                "body": {"repository": {"id": 101, "full_name": "org/repo"},
                         "release": {"id": 7, "published_at": time, "updated_at": time}}
            }))
            .unwrap();
            store
                .commit_relay_event("github", "stream", &event)
                .unwrap();
            let stored: Vec<String> = store
                .inner
                .with_conn(|conn| {
                    conn.prepare("SELECT subscription_id FROM trigger_events")?
                        .query_map([], |row| row.get(0))?
                        .collect()
                })
                .unwrap();
            assert_eq!(
                stored,
                vec!["release-watch".to_string()],
                "a release-only watch must receive its release webhook"
            );
            (store, event)
        });
        let (store, event) = tokio::time::timeout(commit_wait, inserted)
            .await
            .expect("relay insert must finish within the durable-work budget")
            .unwrap();
        tokio::time::timeout(wake_wait, store.outbox_committed())
            .await
            .expect("committed relay outbox row must wake the publisher");
        let store = tokio::time::timeout(
            commit_wait,
            tokio::task::spawn_blocking(move || {
                store
                    .commit_relay_event("github", "stream", &event)
                    .unwrap();
                store
            }),
        )
        .await
        .expect("relay replay must finish within the durable-work budget")
        .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                store.outbox_committed()
            )
            .await
            .is_err(),
            "relay replay must not wake an idle drain"
        );
    }

    fn capture(name: &str) -> Value {
        serde_json::from_str(match name {
            "webhook_ci_run" => {
                include_str!("../../tests/fixtures/event-envelope-v2/webhook_ci_run.json")
            }
            "webhook_ci_job" => {
                include_str!("../../tests/fixtures/event-envelope-v2/webhook_ci_job.json")
            }
            "poll_ci_run" => {
                include_str!("../../tests/fixtures/event-envelope-v2/poll_ci_run.json")
            }
            "poll_ci_job" => {
                include_str!("../../tests/fixtures/event-envelope-v2/poll_ci_job.json")
            }
            _ => panic!("unknown capture {name}"),
        })
        .unwrap()
    }

    /// A relay delivery wrapping a captured run or job object, with the
    /// repository wrapper GitHub sends alongside it.
    fn ci_webhook(seq: u64, action: &str, field: &str, item: Value, received_at: &str) -> Event {
        let repo = if field == "workflow_run" {
            item["repository"]["full_name"].clone()
        } else {
            json!("cortexkit/aft")
        };
        let mut body = json!({"repository":{"id":101,"full_name":repo},
            "sender":{"login":"octo-lantern","type":"User"}});
        body[field] = item;
        Event {
            seq,
            delivery_id: format!("ci-{seq}"),
            event: field.into(),
            action: Some(action.into()),
            installation_id: 42,
            received_at: received_at.into(),
            stub: None,
            body,
        }
    }

    fn ci_relay_store() -> PlexusStore {
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        store
            .insert_connection("direct", "conn-1", "github_actions", "active", &json!({}))
            .unwrap();
        store
            .inner
            .with_conn_fenced(|conn| {
                for repo in ["aft", "magic-context"] {
                    conn.execute(
                        "INSERT INTO trigger_subscriptions (subscription_id, principal, connection_id,
                            action, cadence_s, cursor_kind, schema_hash, status, created_at_ms, fixed_args)
                         VALUES (?1, 'direct', 'conn-1', 'list_workflow_runs', 300, 'ci_runs',
                            'hash', 'active', 1, ?2)",
                        (
                            format!("ci-{repo}"),
                            json!({"owner":"cortexkit","repo":repo}).to_string(),
                        ),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        store
            .relay_hello("github", &hello("stream", 1, 1, 0))
            .unwrap();
        store
    }

    fn stored_count(store: &PlexusStore, table: &str) -> i64 {
        store
            .inner
            .with_read(|conn| {
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
            })
            .unwrap()
    }

    fn envelope_for(store: &PlexusStore, delivery_id: &str) -> Value {
        let stored: String = store
            .inner
            .with_read(|conn| {
                conn.query_row(
                    "SELECT o.envelope_v2 FROM event_outbox o
                     JOIN trigger_events e ON e.event_id = o.event_id WHERE e.delivery_id = ?1",
                    [delivery_id],
                    |row| row.get(0),
                )
            })
            .unwrap();
        serde_json::from_str(&stored).unwrap()
    }

    fn run_fields(envelope: &Value) -> Value {
        json!([
            envelope["actor"],
            envelope["triggering_actor"],
            envelope["event"],
            envelope["head_repo_is_fork"]
        ])
    }

    #[test]
    fn ci_run_webhook_carries_workflow_identity_or_explicit_nulls() {
        for has_identity in [true, false] {
            let store = ci_relay_store();
            let mut run = capture("webhook_ci_run");
            if has_identity {
                run["workflow_id"] = json!(123456789);
                run["path"] = json!(".github/workflows/ci.yml");
            } else {
                for field in ["workflow_id", "path"] {
                    run.as_object_mut().unwrap().remove(field);
                }
            }
            store
                .commit_relay_event(
                    "github",
                    "stream",
                    &ci_webhook(
                        1,
                        "completed",
                        "workflow_run",
                        run,
                        "2030-10-08T09:00:00.000Z",
                    ),
                )
                .unwrap();
            let envelope = envelope_for(&store, "ci-1");
            assert_eq!(envelope["kind"], "ci_run");
            let (workflow_id, workflow_path) = if has_identity {
                (json!(123456789), json!(".github/workflows/ci.yml"))
            } else {
                (Value::Null, Value::Null)
            };
            assert_eq!(envelope.get("workflow_id"), Some(&workflow_id));
            assert_eq!(envelope.get("workflow_path"), Some(&workflow_path));
        }
    }

    /// The run's own creation and start times, which show a run GitHub ended
    /// long after creating it, are copied from the `workflow_run` webhook, or
    /// `null` when it lacks them. They do not feed the event key.
    #[test]
    fn ci_run_webhook_carries_run_times_or_nulls_with_an_unchanged_event_key() {
        let mut keys = Vec::new();
        for has_times in [true, false] {
            let store = ci_relay_store();
            let mut run = capture("webhook_ci_run");
            if !has_times {
                for field in ["created_at", "run_started_at"] {
                    run.as_object_mut().unwrap().remove(field);
                }
            }
            store
                .commit_relay_event(
                    "github",
                    "stream",
                    &ci_webhook(
                        1,
                        "completed",
                        "workflow_run",
                        run,
                        "2030-10-08T09:00:00.000Z",
                    ),
                )
                .unwrap();
            let envelope = envelope_for(&store, "ci-1");
            assert_eq!(envelope["kind"], "ci_run");
            let (created_at, run_started_at) = if has_times {
                (json!("2026-10-11T00:06:14Z"), json!("2026-10-11T00:36:20Z"))
            } else {
                (Value::Null, Value::Null)
            };
            assert_eq!(envelope.get("created_at"), Some(&created_at));
            assert_eq!(envelope.get("run_started_at"), Some(&run_started_at));
            keys.push(envelope["event_key"].clone());
        }
        assert!(keys[0].is_string());
        assert_eq!(
            keys[0], keys[1],
            "a run's event key must not depend on its created_at or run_started_at"
        );
    }

    /// `workflow_run` webhooks that are not completed publish nothing, but the
    /// relay remembers their run values. A later job webhook for the same run
    /// attempt carries them in its v2 envelope; a job for an unseen run gets
    /// nulls. Covers a push run, a re-run by someone other than the pusher,
    /// and a pull request from a fork.
    #[test]
    fn a_job_webhook_takes_run_values_from_earlier_run_webhooks_that_publish_nothing() {
        let store = ci_relay_store();
        let time = "2030-10-08T09:00:00.000Z";
        let mut push_run = capture("webhook_ci_run");
        push_run["id"] = json!(38098639025_i64);
        push_run["run_attempt"] = json!(1);
        push_run["status"] = json!("queued");
        push_run["conclusion"] = Value::Null;
        let mut rerun = push_run.clone();
        rerun["run_attempt"] = json!(2);
        rerun["triggering_actor"]["login"] = json!("ualtinok");
        let mut in_progress = push_run.clone();
        in_progress["status"] = json!("in_progress");
        // The fork pull-request run that the captured polled job belongs to.
        let mut fork_run = capture("poll_ci_run");
        fork_run["id"] = json!(38083735257_i64);
        fork_run["status"] = json!("queued");
        fork_run["conclusion"] = Value::Null;
        let runs = [
            ("requested", push_run),
            ("in_progress", in_progress),
            ("requested", rerun),
            ("requested", fork_run),
        ];
        for (seq, (action, run)) in (1..).zip(runs) {
            store
                .commit_relay_event(
                    "github",
                    "stream",
                    &ci_webhook(seq, action, "workflow_run", run, time),
                )
                .unwrap();
        }
        assert_eq!(
            (
                stored_count(&store, "trigger_events"),
                stored_count(&store, "event_outbox")
            ),
            (0, 0),
            "run webhooks that are not completed must publish nothing"
        );
        assert_eq!(store.ci_runs.len(), 3, "one entry per run attempt");

        let job = capture("webhook_ci_job");
        let mut rerun_job = job.clone();
        rerun_job["id"] = json!(114349743681_i64);
        rerun_job["run_attempt"] = json!(2);
        // GitHub skipped the captured one, and a skipped job is never announced.
        let mut fork_job = capture("poll_ci_job");
        fork_job["conclusion"] = json!("failure");
        fork_job.as_object_mut().unwrap().remove("run");
        let mut uncached_job = job.clone();
        uncached_job["id"] = json!(114349743682_i64);
        uncached_job["run_id"] = json!(38098639026_i64);
        uncached_job.as_object_mut().unwrap().remove("started_at");
        let mut fork_job_event = ci_webhook(8, "completed", "workflow_job", fork_job, time);
        fork_job_event.body["repository"]["full_name"] = json!("CortexKit/Magic-Context");
        for event in [
            ci_webhook(5, "completed", "workflow_job", job, time),
            ci_webhook(6, "completed", "workflow_job", rerun_job, time),
            ci_webhook(7, "completed", "workflow_job", uncached_job, time),
            fork_job_event,
        ] {
            store
                .commit_relay_event("github", "stream", &event)
                .unwrap();
        }
        let mut skipped_job = capture("webhook_ci_job");
        skipped_job["id"] = json!(114349743683_i64);
        skipped_job["conclusion"] = json!("skipped");
        let stored = stored_count(&store, "trigger_events");
        assert_eq!(
            store
                .commit_relay_event_with_outcome(
                    "github",
                    "stream",
                    &ci_webhook(9, "completed", "workflow_job", skipped_job, time),
                )
                .unwrap(),
            CommitOutcome::Dropped(DropReason::SkippedJob)
        );
        assert_eq!(stored_count(&store, "trigger_events"), stored);
        const CACHED: &str = "a job webhook must carry its cached run's values";
        assert_eq!(
            run_fields(&envelope_for(&store, "ci-5")),
            json!(["octo-lantern", "octo-lantern", "push", false]),
            "{CACHED}"
        );
        assert_eq!(
            run_fields(&envelope_for(&store, "ci-6")),
            json!(["octo-lantern", "ualtinok", "push", false]),
            "{CACHED}: a re-run keeps the pusher as actor"
        );
        assert_eq!(
            run_fields(&envelope_for(&store, "ci-8")),
            json!([
                "octo-checks[bot]",
                "octo-checks[bot]",
                "pull_request_target",
                true
            ]),
            "{CACHED}: the repository name matches whatever its case"
        );
        let uncached = envelope_for(&store, "ci-7");
        assert_eq!(
            run_fields(&uncached),
            json!([null, null, null, null]),
            "a job whose run was not seen carries nulls"
        );
        for field in ["actor", "triggering_actor", "event", "head_repo_is_fork"] {
            assert!(uncached.get(field).is_some(), "{field} must be present");
        }
        // The job's own start time comes from the job webhook; its run's
        // creation time from the remembered run webhook.
        let times = |delivery: &str| {
            let envelope = envelope_for(&store, delivery);
            json!([envelope.get("started_at"), envelope.get("run_created_at")])
        };
        assert_eq!(
            times("ci-5"),
            json!(["2026-10-11T00:30:15Z", "2026-10-11T00:06:14Z"]),
            "{CACHED}"
        );
        assert_eq!(
            times("ci-8"),
            json!(["2026-10-10T20:26:10Z", "2026-10-10T20:26:18Z"]),
            "{CACHED}"
        );
        assert_eq!(
            times("ci-7"),
            json!([null, null]),
            "a job without started_at and an unseen run carries nulls"
        );
        for field in ["started_at", "run_created_at"] {
            assert!(uncached.get(field).is_some(), "{field} must be present");
        }
    }

    #[test]
    fn the_run_cache_is_bounded_by_count_and_by_a_day_of_receipt_age() {
        let run = |id: i64| Event {
            seq: 1,
            delivery_id: "run".into(),
            event: "workflow_run".into(),
            action: Some("requested".into()),
            installation_id: 42,
            received_at: "2030-10-08T09:00:00.000Z".into(),
            stub: None,
            body: json!({"repository":{"id":101,"full_name":"CortexKit/AFT"},
                "workflow_run":{"id":id,"run_attempt":1,"actor":{"login":"octo-lantern"}}}),
        };
        let job = |id: i64| json!({"run_id":id,"run_attempt":1});
        let start = 1_000_000_000;
        let cache = CiRunCache::default();
        for id in 1..=CI_RUN_CACHE_CAPACITY as i64 + 1 {
            cache.remember(&run(id), start);
        }
        assert_eq!(cache.len(), CI_RUN_CACHE_CAPACITY);
        assert_eq!(
            cache.for_job("cortexkit/aft", &job(1), start),
            None,
            "the oldest entry is evicted first"
        );
        assert_eq!(
            cache
                .for_job("cortexkit/aft", &job(2), start)
                .and_then(|run| run.actor),
            Some("octo-lantern".into()),
            "the repository key ignores ASCII case"
        );

        let cache = CiRunCache::default();
        cache.remember(&run(1), start);
        let last_valid = start + CI_RUN_CACHE_MAX_AGE_MS;
        assert!(cache
            .for_job("cortexkit/aft", &job(1), last_valid)
            .is_some());
        assert!(cache
            .for_job("cortexkit/aft", &job(1), last_valid + 1)
            .is_none());
        cache.remember(&run(2), last_valid + 1);
        assert_eq!(cache.len(), 1, "storing prunes entries older than a day");
    }

    #[test]
    fn migration_46_forward_rollback_and_reforward_preserve_cursor_and_prior_writes() {
        let scratch = crate::test_scratch::Scratch::database("relay-migration");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let inner = open_sqlite(&descriptor).unwrap();
        let prior = &MIGRATIONS[..23];
        assert_eq!(inner.migrate("plexus", prior).unwrap().recorded, 45);
        const INSERT: &str =
            "INSERT INTO audit_journal(ts,principal,actor,acting_principal,decision,reason_code)
            VALUES (1,'direct','direct','direct','allow','prior_binary')";
        inner
            .with_conn_fenced(|conn| conn.execute_batch(INSERT))
            .unwrap();
        let forward = inner.migrate("plexus", &MIGRATIONS[..24]).unwrap();
        assert_eq!((forward.applied, forward.recorded), (1, 46));
        inner
            .with_conn_fenced(|conn| {
                conn.execute_batch("INSERT INTO relay_cursor VALUES ('github','stream',3)")
            })
            .unwrap();
        let rollback = inner.migrate("plexus", prior).unwrap();
        assert!(
            rollback.store_ahead(),
            "prior binary must serve the ahead store"
        );
        assert_eq!(rollback.applied, 0);
        inner
            .with_conn_fenced(|conn| conn.execute_batch(INSERT))
            .unwrap();
        assert_eq!(
            inner.migrate("plexus", &MIGRATIONS[..24]).unwrap().applied,
            0
        );
        inner
            .with_conn(|conn| {
                assert_eq!(
                    cursor(conn, "github")?.unwrap(),
                    Cursor {
                        stream_id: "stream".into(),
                        committed_seq: 3
                    }
                );
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM audit_journal WHERE reason_code='prior_binary'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )?,
                    2
                );
                Ok(())
            })
            .unwrap();
    }
}
