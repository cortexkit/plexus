//! Stores keyed event publication markers, repository ids and GitHub request
//! reservations; decides event visibility, retention and request quota admission.
//! Every write checks the single-writer lease epoch in a fenced transaction and
//! is refused if another process holds a newer lease. Send a GitHub request only
//! after its quota reservation commits, so a failed or competing reservation
//! cannot leave a sent request uncounted against the shared quota.

use super::*;

const EVENT_BODY_FLOOR_MS: i64 = 7 * AUDIT_MILLIS_PER_DAY;
const QUOTA_WINDOW_MS: i64 = 3_600_000;
// Ordered timestamp polling can widen its lookback to one hour. Retention
// must preserve the full ceiling, not only the currently selected window.
pub(crate) const RETENTION_MAX_WINDOW_MS: i64 = 3_600_000;
/// Payloads in this vendor-time window are needed for sorted-head replay dedupe.
pub(crate) const SORTED_HEAD_REPLAY_WINDOW_MS: i64 = 60_000;
const REPO_RETRY_MS: i64 = 3_600_000;
const REPO_REFRESH_MS: i64 = 24 * REPO_RETRY_MS;

// A terminal failure is not a publication, but it no longer needs the outbox
// to keep its body for a retry. Another version of the same notice still might.
const PENDING_NOTICE: &str = "(
    (o.published_at_ms IS NULL AND NOT EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version=1))
    OR (o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL AND NOT EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version=2)))";

// Name each partial index to keep the planner from scanning published rows.
// UNION counts a notice pending in both versions once, after excluding each
// version's terminal failures. Include the rowid so distinct NULL keys
// (allowed by SQLite's TEXT PRIMARY KEY) stay distinct.
const PENDING_NOTICE_COUNT: &str = "SELECT COUNT(*) FROM (
    SELECT o.event_key, o.rowid FROM event_outbox o INDEXED BY idx_event_outbox_pending_v1
    WHERE o.published_at_ms IS NULL AND o.created_at_ms >= ?1 AND NOT EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version=1)
    UNION
    SELECT o.event_key, o.rowid FROM event_outbox o INDEXED BY idx_event_outbox_pending_v2
    WHERE o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL
      AND o.created_at_ms >= ?1 AND NOT EXISTS (
        SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version=2))";

// SQLite's non-STRICT INTEGER column can also hold reals. Start the seek at
// negative infinity so it includes every non-NULL timestamp, not just integers.
const PENDING_NOTICE_BEGIN: f64 = f64::NEG_INFINITY;

const OUTBOX_COUNTER_VALUE: &str = "SELECT value FROM event_outbox_counters WHERE name = ?1";
const RELAY_DROP_COUNTERS: &str =
    "SELECT name,value FROM event_outbox_counters WHERE name LIKE 'relay_drop_%' ORDER BY name";

// SQLite does not reorder CROSS JOINs. Start with the small outbox and seek
// matching events by key rather than scanning the retained trigger history.
const OVERLAPPING_KEY_ROWS: &str = "SELECT COUNT(*) FROM event_outbox o
    CROSS JOIN trigger_events canonical ON canonical.event_id = o.event_id
    CROSS JOIN trigger_subscriptions s ON s.subscription_id = canonical.subscription_id
        AND s.status = 'active'
    CROSS JOIN trigger_events e ON e.event_key = o.event_key AND e.event_id != o.event_id";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventHeaders {
    pub repo: String,
    pub project: Option<String>,
    pub pr: Option<String>,
    pub branch: Option<String>,
    pub conclusion: Option<String>,
}

#[derive(Clone, Copy)]
pub struct KeyedEventIdentity<'a> {
    pub event_key: &'a str,
    pub event_name: &'a str,
    pub repo_id: i64,
    pub change: Option<&'a str>,
    pub headers: &'a EventHeaders,
}

pub struct KeyedPollEventInput<'a> {
    pub event: PollEventInput<'a>,
    pub identity: Option<KeyedEventIdentity<'a>>,
    pub delivery_id: Option<&'a str>,
    pub envelope_context: crate::event_envelope::EnvelopeContext,
}

pub struct PollGapInput<'a> {
    pub from_ms: i64,
    pub to_ms: i64,
    pub reason: &'a str,
}

/// A stable keyset position in the ordered pending outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxCursor {
    pub created_at_ms: i64,
    pub event_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxVersion {
    V1 = 1,
    V2 = 2,
}

impl TryFrom<u8> for OutboxVersion {
    type Error = StoreError;

    fn try_from(version: u8) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err(StoreError::Backend("unsupported outbox version".into())),
        }
    }
}

impl OutboxVersion {
    fn published_column(self) -> &'static str {
        match self {
            Self::V1 => "published_at_ms",
            Self::V2 => "published_v2_at_ms",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalEvent {
    pub event_key: String,
    pub event_id: String,
    pub event_name: String,
    pub repo_id: i64,
    pub change: Option<String>,
    pub headers: EventHeaders,
    /// Binding snapshot for notice filtering, not part of event read replies.
    #[serde(skip)]
    pub notice_agent: Option<String>,
    pub published_at_ms: Option<i64>,
    pub body: String,
    pub digest: String,
    pub principal: String,
    pub connection_id: String,
    pub subscription_id: String,
    #[serde(skip)]
    pub envelope_v2: Option<String>,
    #[serde(skip)]
    pub digest_v2: Option<String>,
    #[serde(skip)]
    pub published_v2_at_ms: Option<i64>,
    #[serde(skip)]
    pub hub_omitted_bodies: i64,
}

impl CanonicalEvent {
    pub fn body_omitted(&self, version: u8) -> bool {
        let version = if version == 2 {
            super::hub_events::OMITTED_V2
        } else {
            super::hub_events::OMITTED_V1
        };
        self.hub_omitted_bodies & version != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventLookupOutcome {
    Found(Box<CanonicalEvent>),
    NotFound,
    NotVisible,
}

/// Module callers must first check an accepted route binding for the call's
/// channel and epoch: only `reserved:basal` may relay flow calls, and its route
/// must carry a flow scope. For an agent-owned flow, this store checks the
/// event's repository name against the agent's live, enabled bot repository
/// binding, not the event's stored project or the repository-id cache.
pub enum EventReader<'a> {
    Agent { agent_id: &'a str },
    AgentFlow { agent_id: &'a str, flow_id: &'a str },
    Consumer { principal: &'a str },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OutboxHealth {
    pub depth: i64,
    pub dropped_on_unsubscribe: i64,
    pub dropped_on_delete: i64,
    pub orphaned_markers: i64,
    pub relay_drops: std::collections::BTreeMap<String, i64>,
    pub repository_identity_changed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoIdCacheEntry {
    pub repo: String,
    pub repo_id: Option<i64>,
    pub last_attempt_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
}

impl RepoIdCacheEntry {
    pub fn resolution_due(&self, now: i64) -> bool {
        self.resolved_at_ms
            .is_none_or(|at| now.saturating_sub(at) >= REPO_REFRESH_MS)
            && now.saturating_sub(self.last_attempt_at_ms) >= REPO_RETRY_MS
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaRequest {
    CiCycle,
    GetRepository,
    FlowRead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaAdmission {
    Inactive,
    Reserved {
        /// Identifies the persisted debit for diagnostics, not a refundable token.
        reservation_id: String,
        /// Records the cost admitted by the quota decision.
        requests: i64,
    },
    Deferred {
        retry_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoResolutionAdmission {
    Reserved {
        /// The same reservation id persisted in the shared quota ledger.
        reservation_id: String,
        cached_repo_id: Option<i64>,
    },
    NotDue,
    Deferred,
    /// The watch is missing or no longer active. Nothing was claimed or
    /// reserved; the poller ends the cycle as not eligible, which is neither a
    /// store nor a vendor failure.
    Inactive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoIdUpdate {
    Resolved,
    Failed,
    /// Describes the identity transition already logged and applied to watches.
    IdentityChanged {
        old_repo_id: i64,
        new_repo_id: i64,
        suspended: usize,
    },
}

pub(super) fn validate_identity(identity: &KeyedEventIdentity<'_>) -> rusqlite::Result<()> {
    let key = identity.event_key;
    if key.len() != 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !crate::event_key::PUBLISHED_EVENTS
            .iter()
            .any(|event| event.name == identity.event_name)
        || identity.headers.repo.is_empty()
    {
        return Err(rusqlite::Error::InvalidParameterName(
            "invalid event identity".into(),
        ));
    }
    Ok(())
}

/// Resolve the header and the bot credential reference from the same binding.
pub(super) fn agent_binding(
    conn: &Connection,
    identity: &KeyedEventIdentity<'_>,
) -> rusqlite::Result<Option<(String, String)>> {
    if !crate::event_key::has_agent_header(identity.event_name) {
        return Ok(None);
    }
    conn.query_row(
        "SELECT h.agent_id, h.credential_reference
         FROM github_repo_binding b INDEXED BY idx_github_binding_lower_repo
         JOIN github_app_handle h ON h.app_handle_id = b.app_handle_id
         WHERE lower(b.repository) = lower(?1) AND h.status = 'enabled' AND h.agent_id <> ''",
        [&identity.headers.repo],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

pub(super) fn insert_marker(
    conn: &Connection,
    event_id: &str,
    identity: &KeyedEventIdentity<'_>,
    now: i64,
    envelope: &str,
    body_v1: &str,
    agent: Option<&str>,
) -> rusqlite::Result<()> {
    let h = identity.headers;
    let envelope =
        (!crate::event_key::is_normalized_notice(identity.event_name)).then_some(envelope);
    // Keep an eager v1 snapshot: retention can move visibility to an overlapping
    // watch with different payload bytes, but published digests must stay valid.
    conn.execute("INSERT INTO event_outbox
        (event_key, event_id, event_name, repo_id, change, repo, project, pr, branch, conclusion, created_at_ms, envelope_v2, digest_v2, body_v1, digest_v1, agent)
         VALUES (?1, ?2, ?3, ?4, ?5, lower(?6), ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        ON CONFLICT(event_key) DO NOTHING", rusqlite::params![identity.event_key, event_id,
        identity.event_name, identity.repo_id, identity.change, h.repo, h.project, h.pr, h.branch, h.conclusion, now,
        envelope, envelope.map(|body| crate::jcs::sha256_hex(body.as_bytes())),body_v1,crate::jcs::sha256_hex(body_v1.as_bytes()), agent])?;
    if identity.event_name.starts_with("github_ci_") {
        conn.execute(
            "INSERT INTO github_repo_id_cache (repo, repo_id, last_attempt_at_ms, resolved_at_ms)
            VALUES (lower(?1), ?2, ?3, ?3) ON CONFLICT(repo) DO NOTHING",
            (&h.repo, identity.repo_id, now),
        )?;
    }
    Ok(())
}

pub(super) fn increment(conn: &Connection, name: &str, count: i64) -> rusqlite::Result<()> {
    if count > 0 {
        conn.execute(
            "INSERT INTO event_outbox_counters(name, value) VALUES (?1, ?2)
            ON CONFLICT(name) DO UPDATE SET value = value + excluded.value",
            (name, count),
        )?;
    }
    Ok(())
}

// Current deletes remove markers atomically. Sweep legacy/imported orphans in
// bounded keyset pages instead of rechecking the entire outbox every hour.
pub(super) fn cleanup_orphans(
    conn: &Connection,
    after: Option<&str>,
) -> rusqlite::Result<Option<String>> {
    let comparison = if after.is_some() { ">" } else { ">=" };
    let start = after.unwrap_or("");
    let mut query = conn.prepare(&format!(
        "SELECT event_id FROM event_outbox WHERE event_id {comparison} ?1 ORDER BY event_id LIMIT 1000"
    ))?;
    let ids = query
        .query_map([start], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    #[cfg(test)]
    record_retention_work(&query);
    let Some(last) = ids.last() else {
        return Ok(None);
    };
    let mut delete = conn.prepare(&format!(
        "DELETE FROM event_outbox WHERE event_id {comparison} ?1 AND event_id <= ?2 AND NOT EXISTS
        (SELECT 1 FROM trigger_events e WHERE e.event_id = event_outbox.event_id)"
    ))?;
    let deleted = delete.execute((start, last))?;
    #[cfg(test)]
    record_retention_work(&delete);
    increment(conn, "orphaned_markers", deleted as i64)?;
    Ok((ids.len() == 1000).then(|| last.clone()))
}

/// Repoint visibility before deleting a canonical watch, without changing the
/// notice's stored bytes or routing hints. Legacy v1 bodies are captured from
/// the original row before it disappears; an unavailable body gets an empty
/// digest marker, so a later fetch cannot substitute the surviving row's body.
pub(super) fn preserve_overlapping_markers(
    conn: &Connection,
    predicate: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<()> {
    let mut statement=conn.prepare(&format!(
        "SELECT o.event_key,survivor.event_id,o.body_v1,o.digest_v1,
        CASE WHEN typeof(original.payload)='text' THEN original.payload ELSE NULL END
        FROM event_outbox o LEFT JOIN trigger_events original ON original.event_id=o.event_id
        JOIN trigger_events survivor ON survivor.event_id=(
            SELECT e.event_id FROM trigger_events e JOIN trigger_subscriptions s ON s.subscription_id=e.subscription_id
            WHERE e.event_key=o.event_key AND s.status='active'
              AND e.event_id NOT IN (SELECT event_id FROM trigger_events WHERE {predicate})
            ORDER BY e.created_at_ms,e.event_id LIMIT 1)
        WHERE o.event_id IN (SELECT event_id FROM trigger_events WHERE {predicate})"
    ))?;
    type TransferRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<TransferRow> = statement
        .query_map(params, |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(statement);
    for (key, event_id, body, digest, original) in rows {
        let (body, digest) = if body.is_none() && digest.is_none() {
            match original.filter(|body| !body.is_empty()) {
                Some(body) => {
                    let digest = crate::jcs::sha256_hex(body.as_bytes());
                    (Some(body), Some(digest))
                }
                None => (None, Some(String::new())),
            }
        } else {
            (body, digest)
        };
        conn.execute(
            "UPDATE event_outbox SET event_id=?2,body_v1=?3,digest_v1=?4 WHERE event_key=?1",
            rusqlite::params![key, event_id, body, digest],
        )?;
    }
    Ok(())
}

pub(super) fn count_dropped(
    conn: &Connection,
    predicate: &str,
    params: (&str, &str),
    counter: &str,
) -> rusqlite::Result<()> {
    preserve_overlapping_markers(conn, predicate, params)?;
    let count: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM event_outbox WHERE (published_at_ms IS NULL OR (envelope_v2 IS NOT NULL AND published_v2_at_ms IS NULL))
        AND event_id IN (SELECT event_id FROM trigger_events WHERE {predicate})"
        ),
        params,
        |r| r.get(0),
    )?;
    increment(conn, counter, count)
}

const CANONICAL_SELECT: &str = "SELECT o.event_key, o.event_id, o.event_name, o.repo_id, o.change,
    o.repo, o.project, o.pr, o.branch, o.conclusion, o.published_at_ms,
    CASE WHEN o.digest_v1='' OR (o.hub_omitted_bodies&1)!=0 THEN NULL WHEN typeof(COALESCE(o.body_v1,e.payload))='text' THEN COALESCE(o.body_v1,e.payload) ELSE NULL END,
    e.principal, e.connection_id, e.subscription_id, o.envelope_v2, o.digest_v2, o.published_v2_at_ms,o.digest_v1, o.agent, o.hub_omitted_bodies
    FROM event_outbox o JOIN trigger_events e ON e.event_id = o.event_id";

// Select only metadata so denied lookups never read the stored body. Unknown
// and invisible keys should do the same lookup work; otherwise response time
// can reveal that an event exists.
const LOOKUP_METADATA: &str = "SELECT o.repo, e.principal, e.connection_id, e.subscription_id
    FROM event_outbox o JOIN trigger_events e ON e.event_id = o.event_id
    WHERE o.event_key = ?1";

const KEY_FOR_TRIGGER_EVENT: &str =
    "SELECT event_key FROM event_outbox WHERE event_id = ?1 LIMIT 1";

pub(super) const BINDING_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM github_repo_binding WHERE lower(repository) = lower(?1))";

const AGENT_EVENT_VISIBILITY_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM github_repo_binding b INDEXED BY idx_github_binding_lower_repo
    JOIN github_app_handle h ON h.app_handle_id = b.app_handle_id
    WHERE lower(b.repository) = lower(?1) AND h.agent_id = ?2 AND h.status = 'enabled')";

const OUTSIDE_FLOW_EVENT_VISIBILITY_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM github_outside_watches w JOIN trigger_subscriptions s ON s.subscription_id=w.subscription_id
    JOIN event_outbox o ON o.event_key=?1 JOIN trigger_events e ON e.event_id=o.event_id
    WHERE w.flow_id=?2 AND w.agent_id=?3 AND w.expires_at_ms>?4 AND w.last_public_check_at_ms>?5
      AND s.status='active' AND w.repository=lower(o.repo) AND w.repo_id=o.repo_id
      AND e.activity_at_ms>w.created_at_ms
      AND CASE o.event_name
        WHEN 'github_release_published' THEN w.kind='release'
         WHEN 'github_issue_changed' THEN w.kind='issue' AND w.number=COALESCE(
             o.hub_item_number,json_extract(o.envelope_v2,'$.number'), CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.number') END)
         WHEN 'github_pr_changed' THEN w.kind='pull_request' AND w.number=COALESCE(
             o.hub_item_number,json_extract(o.envelope_v2,'$.number'), CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.number') END)
        ELSE 0 END)";

fn canonical_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CanonicalEvent> {
    let body: String = row.get::<_, Option<String>>(11)?.unwrap_or_default();
    let hub_omitted_bodies: i64 = row.get("hub_omitted_bodies")?;
    let digest = if body.is_empty() && hub_omitted_bodies & super::hub_events::OMITTED_V1 == 0 {
        String::new()
    } else {
        row.get::<_, Option<String>>(18)?
            .unwrap_or_else(|| crate::jcs::sha256_hex(body.as_bytes()))
    };
    Ok(CanonicalEvent {
        event_key: row.get(0)?,
        event_id: row.get(1)?,
        event_name: row.get(2)?,
        repo_id: row.get(3)?,
        change: row.get(4)?,
        headers: EventHeaders {
            repo: row.get(5)?,
            project: row.get(6)?,
            pr: row.get(7)?,
            branch: row.get(8)?,
            conclusion: row.get(9)?,
        },
        notice_agent: row.get("agent")?,
        published_at_ms: row.get(10)?,
        body,
        digest,
        principal: row.get(12)?,
        connection_id: row.get(13)?,
        subscription_id: row.get(14)?,
        envelope_v2: row.get(15)?,
        digest_v2: row.get(16)?,
        published_v2_at_ms: row.get(17)?,
        hub_omitted_bodies,
    })
}

impl PlexusStore {
    /// Wait for a committed outbox insert. A stored permit covers an insert
    /// between the drain's last read and its next wait; wakes may coalesce.
    pub async fn outbox_committed(&self) {
        self.outbox_ready.notified().await;
    }

    /// Lookup without a visibility check, for internal callers only.
    /// User-facing reads must use `event_by_key` to enforce access permissions.
    /// It reads the stored body; a caller that only needs to know whether the
    /// event exists should use `canonical_event_exists`.
    pub fn canonical_event_by_key(&self, key: &str) -> Result<Option<CanonicalEvent>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                &format!("{CANONICAL_SELECT} WHERE o.event_key = ?1"),
                [key],
                canonical_row,
            )
            .optional()
        })
    }

    /// Find the detail handle for an already-authorized trigger event without
    /// reading its body. Legacy events may have no outbox copy. This does not
    /// authorize detail reads; those must still use `event_by_key`.
    pub fn event_key_for_trigger_event(
        &self,
        event_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(KEY_FOR_TRIGGER_EVENT, [event_id], |row| row.get(0))
                .optional()
        })
    }

    /// Whether `canonical_event_by_key` would find this key, without reading
    /// the body. The CI poller asks this for every run on every page it lists,
    /// so reading each stored body there was most of a poll's disk reads.
    pub fn canonical_event_exists(&self, key: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM event_outbox o
                 JOIN trigger_events e ON e.event_id = o.event_id
                 WHERE o.event_key = ?1)",
                [key],
                |row| row.get(0),
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn event_by_key(
        &self,
        key: &str,
        reader: EventReader<'_>,
        now: i64,
    ) -> Result<EventLookupOutcome, StoreError> {
        self.event_by_key_version(key, reader, now, 1)
    }

    /// Fetch the requested immutable wire version. An unavailable legacy v1 body
    /// cannot fall back to another watch's body; a stored v2 remains readable.
    pub fn event_by_key_version(
        &self,
        key: &str,
        reader: EventReader<'_>,
        now: i64,
        version: u8,
    ) -> Result<EventLookupOutcome, StoreError> {
        OutboxVersion::try_from(version)?;
        self.inner.with_read(|conn| {
            let metadata = conn.query_row(LOOKUP_METADATA, [key], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?, r.get::<_, String>(3)?))
            }).optional()?;
            // Run the visibility query even for a missing key, using empty metadata.
            // Returning early would make missing keys faster than invisible ones,
            // revealing which events exist through response time.
            let (repo, owner, connection, subscription) = metadata.clone().unwrap_or_default();
            let visible = match reader {
                EventReader::Agent { agent_id } => conn.query_row(AGENT_EVENT_VISIBILITY_SQL,
                    (&repo, agent_id), |r| r.get::<_, bool>(0))?,
                EventReader::AgentFlow { agent_id, flow_id } => {
                    let bot_bound = conn.query_row(AGENT_EVENT_VISIBILITY_SQL, (&repo, agent_id), |r| r.get::<_, bool>(0))?;
                    let watching = conn.query_row(OUTSIDE_FLOW_EVENT_VISIBILITY_SQL,
                        (key, flow_id, agent_id, now, now.saturating_sub(crate::github_watch::HOUR_MS)), |r| r.get::<_, bool>(0))?;
                    bot_bound || watching
                }
                EventReader::Consumer { principal } => {
                     let mut query = conn.prepare("SELECT g.action_selectors, s.action FROM call_grants g
                        JOIN trigger_subscriptions s ON s.subscription_id = ?1
                            AND s.principal = g.principal AND s.connection_id = g.connection_id
                        WHERE g.principal = ?2 AND g.connection_id = ?3 AND g.authority_kind = 'events_consume'
                            AND g.grantee_principal = ?4 AND g.grantee_principal <> '*'
                            AND (g.expires_at IS NULL OR g.expires_at > ?5)")?;
                    let grants = query.query_map(rusqlite::params![subscription, owner,
                        connection, principal, now], |r| Ok((parse_string_list(&r.get::<_, String>(0)?)?, r.get::<_, String>(1)?)))?;
                    let mut admitted = false;
                    for grant in grants {
                        let (selectors, action) = grant?;
                        admitted |= selectors.iter().any(|selector| selector == "*" || selector == &action);
                    }
                    admitted
                }
            };
            if metadata.is_none() {
                return Ok(EventLookupOutcome::NotFound);
            }
            if !visible {
                return Ok(EventLookupOutcome::NotVisible);
            }
            let event = conn.query_row(&format!("{CANONICAL_SELECT} WHERE o.event_key = ?1"), [key], canonical_row)?;
            if !event.body_omitted(version) && ((version!=2 && event.digest.is_empty()) || (version==2 && (event.envelope_v2.is_none() || event.digest_v2.is_none()))) {
                return Ok(EventLookupOutcome::NotVisible);
            }
            Ok(EventLookupOutcome::Found(Box::new(event)))
        })
    }

    /// Read pending markers without a write transaction or writer fence. Orphan
    /// repair belongs to retention; the join never publishes a missing body.
    #[cfg(any(test, feature = "test-support"))]
    pub fn drain_event_outbox(&self, limit: usize) -> Result<Vec<CanonicalEvent>, StoreError> {
        self.drain_event_outbox_version(limit, 1)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn drain_event_outbox_version(
        &self,
        limit: usize,
        version: u8,
    ) -> Result<Vec<CanonicalEvent>, StoreError> {
        OutboxVersion::try_from(version)?;
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&pending_query(version))?;
            let rows = query
                .query_map(rusqlite::params![limit as i64, i64::MIN], canonical_row)?
                .collect();
            rows
        })
    }

    /// Read only rows beyond the last attempted publication, including ties in
    /// creation time. A failing row cannot force later pages to rescan a prefix.
    pub fn drain_event_outbox_version_after(
        &self,
        limit: usize,
        version: u8,
        after: Option<&OutboxCursor>,
    ) -> Result<Vec<(CanonicalEvent, OutboxCursor)>, StoreError> {
        OutboxVersion::try_from(version)?;
        let (created, key) = after.map_or((i64::MIN, ""), |cursor| {
            (cursor.created_at_ms, cursor.event_key.as_str())
        });
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&pending_after_query(version))?;
            let rows = query
                .query_map(rusqlite::params![limit as i64, created, key], |row| {
                    let event = canonical_row(row)?;
                    let cursor = OutboxCursor {
                        created_at_ms: row.get("created_at_ms")?,
                        event_key: event.event_key.clone(),
                    };
                    Ok((event, cursor))
                })?
                .collect();
            rows
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn mark_event_published(&self, key: &str, at_ms: i64) -> Result<bool, StoreError> {
        self.mark_event_version_published(key, 1, at_ms)
    }

    pub fn mark_event_version_published(
        &self,
        key: &str,
        version: u8,
        at_ms: i64,
    ) -> Result<bool, StoreError> {
        let version = OutboxVersion::try_from(version)?;
        self.mark_events_published(&[key], version, at_ms)
            .map(|count| count != 0)
    }

    /// Stamp an acknowledged batch in one fenced transaction. Existing stamps
    /// and canonical bodies stay unchanged when a publish is retried.
    pub fn mark_events_published(
        &self,
        keys: &[&str],
        version: OutboxVersion,
        at_ms: i64,
    ) -> Result<usize, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let column = version.published_column();
            let mut update = conn.prepare(&format!(
                "UPDATE event_outbox SET {column}=?2 WHERE event_key=?1 AND {column} IS NULL"
            ))?;
            let mut count = 0;
            for key in keys {
                count += update.execute((key, at_ms))?;
            }
            Ok(count)
        })
    }

    /// Persist a terminal publication failure without pretending it was sent.
    /// The reason is a fixed diagnostic code, never payload or backend text.
    pub fn mark_outbox_unpublishable(
        &self,
        event_key: &str,
        version: OutboxVersion,
        reason: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if reason.is_empty()
            || reason.len() > 64
            || !reason
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(StoreError::Backend("invalid outbox failure code".into()));
        }
        self.inner.with_conn_fenced(|conn| {
            let column = version.published_column();
            conn.execute(&format!("INSERT INTO event_outbox_failures(event_key,version,failed_at_ms,failure_reason)
                SELECT event_key,?2,?3,?4 FROM event_outbox WHERE event_key=?1 AND {column} IS NULL
                ON CONFLICT(event_key,version) DO NOTHING"),
                rusqlite::params![event_key, version as u8, now_ms, reason])?;
            Ok(())
        })
    }

    pub fn unpublishable_outbox_count(&self) -> Result<u64, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT COUNT(DISTINCT event_key) FROM event_outbox_failures",
                [],
                |row| {
                    let count: i64 = row.get(0)?;
                    u64::try_from(count)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, count))
                },
            )
        })
    }

    /// Watches that can lose a row to this retention pass. The per-watch delete
    /// only removes rows older than the age cutoff or beyond the row cap, and
    /// protection (unpublished markers, the body floor, cursor windows) only
    /// removes rows from that set. A watch whose rows are all newer than the
    /// cutoff and within the cap therefore loses nothing, so skipping it is
    /// exact, not a heuristic. One grouped read over the subscription-ordered
    /// event index replaces a full per-watch scan for every watch.
    pub(super) const EVENT_RETENTION_CANDIDATES_SQL: &str =
        "SELECT principal, subscription_id FROM trigger_events
         GROUP BY principal, subscription_id
         HAVING MIN(created_at_ms) < ?1 OR COUNT(*) > ?2";

    /// Maintenance is independent of polling success or watch status. Repair
    /// one page of orphaned markers and the repository-id cache first, then prune
    /// one watch per transaction so the writer is not held for the
    /// whole history. Retention windows are days long, so the scheduler runs
    /// this pass hourly, not every minute: the candidate query above keeps an
    /// idle pass to one indexed read instead of a scan per watch.
    pub fn prune_all_events(
        &self,
        max_age_ms: i64,
        max_rows: usize,
        now: i64,
    ) -> Result<usize, StoreError> {
        self.prune_all_events_until(max_age_ms, max_rows, now, || false)
    }

    pub(crate) fn prune_all_events_until(
        &self,
        max_age_ms: i64,
        max_rows: usize,
        now: i64,
        stop_requested: impl Fn() -> bool,
    ) -> Result<usize, StoreError> {
        // Hold the sweep cursor through commit: a failed transaction must not
        // advance past markers that still need repair.
        let mut orphan_after = self.orphan_sweep_after.lock().unwrap();
        let next = self.inner.with_conn_fenced(|conn| {
            let next = cleanup_orphans(conn, orphan_after.as_deref())?;
            conn.execute("DELETE FROM github_repo_id_cache WHERE repo NOT IN (
                SELECT lower(json_extract(fixed_args,'$.owner') || '/' || json_extract(fixed_args,'$.repo'))
                FROM trigger_subscriptions WHERE status <> 'retired' AND json_valid(fixed_args)
                AND json_extract(fixed_args,'$.owner') IS NOT NULL AND json_extract(fixed_args,'$.repo') IS NOT NULL)", [])?;
            Ok(next)
        })?;
        *orphan_after = next;
        drop(orphan_after);
        let cutoff = now.saturating_sub(max_age_ms.max(0));
        let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let watches: Vec<(String, String)> = self.inner.with_read(|conn| {
            conn.prepare(Self::EVENT_RETENTION_CANDIDATES_SQL)?
                .query_map(rusqlite::params![cutoff, cap], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect()
        })?;
        let mut removed = 0;
        for (principal, subscription) in watches {
            if stop_requested() {
                break;
            }
            removed += self.inner.with_conn_fenced(|conn| {
                prune_events(conn, &principal, &subscription, max_age_ms, max_rows, now)
            })?;
        }
        Ok(removed)
    }

    /// Read pending depth and counters without consulting the event history.
    pub fn event_outbox_health(&self) -> Result<OutboxHealth, StoreError> {
        self.inner.with_read(|conn| {
            let count = |name: &str| -> rusqlite::Result<i64> {
                Ok(conn
                    .query_row(OUTBOX_COUNTER_VALUE, [name], |r| r.get(0))
                    .optional()?
                    .unwrap_or(0))
            };
            Ok(OutboxHealth {
                depth: conn
                    .query_row(PENDING_NOTICE_COUNT, [PENDING_NOTICE_BEGIN], |r| r.get(0))?,
                dropped_on_unsubscribe: count("dropped_on_unsubscribe")?,
                dropped_on_delete: count("dropped_on_delete")?,
                orphaned_markers: count("orphaned_markers")?,
                relay_drops: conn
                    .prepare(RELAY_DROP_COUNTERS)?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?,
                repository_identity_changed: count("repository_identity_changed")?,
            })
        })
    }

    /// Count other events sharing the key of an outbox event from an active watch.
    pub fn outbox_overlapping_key_rows(&self) -> Result<i64, StoreError> {
        self.inner
            .with_read(|conn| conn.query_row(OVERLAPPING_KEY_ROWS, [], |row| row.get(0)))
    }

    /// Reserve the whole maximum cycle before dispatch. Unspent capacity is not
    /// refunded: conservative reservations keep the trailing-hour bound simple.
    pub fn reserve_github_actions_quota(
        &self,
        principal: &str,
        subscription_id: &str,
        request: QuotaRequest,
        now: i64,
    ) -> Result<QuotaAdmission, StoreError> {
        self.inner.with_conn_fenced(
            |conn| match require_active(conn, principal, subscription_id) {
                Ok(()) => quota_admit(conn, request, now),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(QuotaAdmission::Inactive),
                Err(error) => Err(error),
            },
        )
    }

    /// Reserves one GitHub Actions request for a flow read. Flow reads belong to no
    /// watch, but they spend the same operator token as CI polling, so they draw on
    /// the same rolling one-hour request ledger and use the same admission and
    /// retry-time calculation as `reserve_github_actions_quota`.
    pub fn reserve_github_actions_flow_read_quota(
        &self,
        now: i64,
    ) -> Result<QuotaAdmission, StoreError> {
        self.inner
            .with_conn_fenced(|conn| quota_admit(conn, QuotaRequest::FlowRead, now))
    }

    /// Commit the last-attempt time for this case-insensitive owner/name and
    /// its GitHub request quota reservation together. Watches sharing the name
    /// cannot both resolve it within an hour; successful resolutions are refreshed
    /// after a day. Quota deferral leaves the attempt time unchanged for retry.
    pub fn reserve_repo_id_resolution(
        &self,
        principal: &str,
        subscription_id: &str,
        repo: &str,
        now: i64,
    ) -> Result<RepoResolutionAdmission, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            match require_active(conn, principal, subscription_id) {
                Ok(()) => {}
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    return Ok(RepoResolutionAdmission::Inactive)
                }
                Err(error) => return Err(error),
            }
            let entry = cache_entry(conn, repo)?;
            if entry
                .as_ref()
                .is_some_and(|entry| !entry.resolution_due(now))
            {
                return Ok(RepoResolutionAdmission::NotDue);
            }
            let cached_repo_id = entry.and_then(|entry| entry.repo_id);
            let QuotaAdmission::Reserved { reservation_id, .. } =
                quota_admit(conn, QuotaRequest::GetRepository, now)?
            else {
                return Ok(RepoResolutionAdmission::Deferred);
            };
            conn.execute(
                "INSERT INTO github_repo_id_cache(repo, last_attempt_at_ms) VALUES (lower(?1), ?2)
                ON CONFLICT(repo) DO UPDATE SET last_attempt_at_ms = excluded.last_attempt_at_ms",
                (repo, now),
            )?;
            Ok(RepoResolutionAdmission::Reserved {
                reservation_id,
                cached_repo_id,
            })
        })
    }

    pub fn repo_id_cache(&self, repo: &str) -> Result<Option<RepoIdCacheEntry>, StoreError> {
        self.inner.with_read(|conn| cache_entry(conn, repo))
    }

    /// Record a resolution or failed refresh. If the id changes, update the cache
    /// and suspend active watches for that owner/name in the same transaction.
    /// Retained events keep the id of the repository they were stored for;
    /// visibility uses their stored repository name and a live binding or consume
    /// grant, not the cache's replacement id.
    pub fn record_repo_id_resolution(
        &self,
        repo: &str,
        repo_id: Option<i64>,
        at_ms: i64,
    ) -> Result<RepoIdUpdate, StoreError> {
        self.inner
            .with_conn_fenced(|conn| record_repo_id_resolution_on_conn(conn, repo, repo_id, at_ms))
    }
}

pub(super) fn record_repo_id_resolution_on_conn(
    conn: &Connection,
    repo: &str,
    repo_id: Option<i64>,
    at_ms: i64,
) -> rusqlite::Result<RepoIdUpdate> {
    let old: Option<i64> = conn
        .query_row(
            "SELECT repo_id FROM github_repo_id_cache WHERE repo = lower(?1)",
            [repo],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    conn.execute("INSERT INTO github_repo_id_cache(repo, repo_id, last_attempt_at_ms, resolved_at_ms)
                VALUES (lower(?1), ?2, ?3, CASE WHEN ?2 IS NULL THEN NULL ELSE ?3 END)
                ON CONFLICT(repo) DO UPDATE SET repo_id = COALESCE(excluded.repo_id, repo_id),
                    last_attempt_at_ms = excluded.last_attempt_at_ms,
                    resolved_at_ms = CASE WHEN excluded.repo_id IS NULL THEN resolved_at_ms ELSE excluded.resolved_at_ms END",
                (repo, repo_id, at_ms))?;
    if let (Some(old_repo_id), Some(new_repo_id)) = (old, repo_id) {
        if old_repo_id != new_repo_id {
            let suspended = conn.execute("UPDATE trigger_subscriptions SET status = 'suspended',
                        suspended_reason = 'repository_identity_changed', generation = generation + 1
                        WHERE lower(json_extract(fixed_args, '$.owner') || '/' || json_extract(fixed_args, '$.repo')) = lower(?1)
                            AND status = 'active'", [repo])?;
            increment(conn, "repository_identity_changed", 1)?;
            crate::diag!(warn storage: "repository {repo} identity changed from {old_repo_id} to {new_repo_id}; suspended {suspended} watches");
            return Ok(RepoIdUpdate::IdentityChanged {
                old_repo_id,
                new_repo_id,
                suspended,
            });
        }
    }
    Ok(if repo_id.is_some() {
        RepoIdUpdate::Resolved
    } else {
        RepoIdUpdate::Failed
    })
}

fn pending_after_query(version: u8) -> String {
    let predicate = if version == 2 {
        "o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL"
    } else {
        "o.published_at_ms IS NULL"
    };
    let select = CANONICAL_SELECT.replace(
        "FROM event_outbox o",
        ", o.created_at_ms FROM event_outbox o",
    );
    format!("{select} WHERE o.hub_phase=2 AND {predicate} AND NOT EXISTS (SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version={version}) AND (o.created_at_ms,o.event_key)>(?2,?3) ORDER BY o.created_at_ms,o.event_key LIMIT ?1")
}

#[cfg(any(test, feature = "test-support"))]
fn pending_query(version: u8) -> String {
    let pending = if version == 2 {
        "o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL"
    } else {
        "o.published_at_ms IS NULL"
    };
    // Seek from the smallest SQLite integer, including negative timestamps.
    // This gives both partial indexes a range search and preserves batch order.
    format!(
        "{CANONICAL_SELECT} WHERE {pending} AND NOT EXISTS (SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version={version}) AND o.created_at_ms >= ?2
        ORDER BY o.created_at_ms, o.event_key LIMIT ?1"
    )
}

#[cfg(test)]
thread_local! {
    // Count selection and orphan-sweep work. The remaining deletes operate on
    // an already bounded ID set rather than searching the retained history.
    static RETENTION_SQL_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_retention_work(query: &rusqlite::Statement<'_>) {
    RETENTION_SQL_STEPS.with(|steps| {
        steps.set(steps.get() + query.get_status(rusqlite::StatementStatus::VmStep) as usize);
    });
}

fn prunable_event_range_sql(aged: bool) -> String {
    let comparison = if aged { "<" } else { ">=" };
    // Retention protects event bodies for seven days after creation or the last
    // publication, whichever is later. Events created after the ?3 cutoff are
    // always protected, so SQLite can skip that part of the index.
    format!(
        "SELECT e.event_id,
            CASE WHEN e.kind='gap' THEN COALESCE(e.gap_from_ms,e.observed_at_ms) ELSE e.observed_at_ms END AS coverage_from,
            e.acked_at_ms IS NULL AND (o.published_at_ms IS NULL OR (o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL)) AS undelivered,
            CASE WHEN e.kind='gap' THEN COALESCE(e.gap_to_ms,e.observed_at_ms) ELSE e.observed_at_ms END AS coverage_to
             FROM trigger_events e LEFT JOIN event_outbox o ON o.event_id=e.event_id
             LEFT JOIN trigger_subscriptions s ON s.subscription_id=e.subscription_id
             WHERE e.principal=?1 AND e.subscription_id=?2 AND e.created_at_ms {comparison} ?5
             AND e.created_at_ms <= ?3
             AND NOT COALESCE((o.event_id IS NOT NULL AND {PENDING_NOTICE})
            OR max(e.created_at_ms,COALESCE(o.published_at_ms,e.created_at_ms),COALESCE(o.published_v2_at_ms,e.created_at_ms))>?3
            OR (s.status <> 'retired' AND e.activity_at_ms IS NOT NULL AND ((s.cursor_kind='ordered_timestamp' AND e.activity_at_ms>=json_extract(s.cursor_state,'$.watermark_ms')-?4)
                OR (s.cursor_kind='sorted_head' AND e.activity_at_ms>=json_extract(s.cursor_state,'$.watermark_ms')-?7))),0)
             ORDER BY e.created_at_ms,e.event_id LIMIT ?6"
    )
}

/// Select at most one retention batch in SQLite, then delete that id set.
/// Publication, body-floor and cursor protections still contribute to the row
/// cap, but are never removed just to meet it. The caller owns the transaction.
pub(super) fn prune_events(
    conn: &Connection,
    principal: &str,
    subscription_id: &str,
    max_age_ms: i64,
    max_rows: usize,
    now: i64,
) -> rusqlite::Result<usize> {
    let cutoff = now.saturating_sub(max_age_ms.max(0));
    let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
    let select = |aged: bool, limit: usize| -> rusqlite::Result<Vec<(String, i64, bool, i64)>> {
        let mut query = conn.prepare(&prunable_event_range_sql(aged))?;
        let rows = query
            .query_map(
                rusqlite::params![
                    principal,
                    subscription_id,
                    now.saturating_sub(EVENT_BODY_FLOOR_MS),
                    RETENTION_MAX_WINDOW_MS,
                    cutoff,
                    limit as i64,
                    SORTED_HEAD_REPLAY_WINDOW_MS
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?
            .collect();
        #[cfg(test)]
        record_retention_work(&query);
        rows
    };
    // Seek the aged range before joining payload-bearing tables. Most watches
    // are below the cap: count recent rows using only the existing index,
    // without loading their event or outbox rows.
    let mut rows = select(true, 1000)?;
    if rows.len() < 1000 {
        let mut count = conn.prepare(
            "SELECT count(*) FROM trigger_events WHERE principal=?1 AND subscription_id=?2",
        )?;
        let total: i64 = count.query_row((principal, subscription_id), |row| row.get(0))?;
        #[cfg(test)]
        record_retention_work(&count);
        // Protected rows still count toward the cap. Aged eligible rows leave
        // first; only the remaining excess can consume recent eligible rows.
        let excess = total.saturating_sub(cap).saturating_sub(rows.len() as i64);
        if excess > 0 {
            let remaining = usize::try_from(excess).unwrap_or(usize::MAX);
            rows.extend(select(false, remaining.min(1000 - rows.len()))?);
        }
    }
    let interval = rows
        .iter()
        .filter(|row| row.2)
        .fold((None, None), |interval, row| {
            merge_intervals(interval, (Some(row.1), Some(row.3)))
        });
    let ids: Vec<_> = rows.iter().map(|row| &row.0).collect();
    let mut removed = 0;
    for chunk in ids.chunks(900) {
        let keys = (1..=chunk.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(",");
        preserve_overlapping_markers(
            conn,
            &format!("event_id IN ({keys})"),
            rusqlite::params_from_iter(chunk.iter()),
        )?;
        conn.execute(
            &format!("DELETE FROM event_outbox WHERE event_id IN ({keys})"),
            rusqlite::params_from_iter(chunk.iter()),
        )?;
        removed += conn.execute(
            &format!("DELETE FROM trigger_events WHERE event_id IN ({keys})"),
            rusqlite::params_from_iter(chunk.iter()),
        )?;
    }
    if let (Some(from), Some(to)) = interval {
        let connection:Option<String>=conn.query_row("SELECT connection_id FROM trigger_subscriptions WHERE principal=?1 AND subscription_id=?2",(principal,subscription_id),|row|row.get(0)).optional()?;
        if let Some(connection) = connection {
            insert_gap_row(
                conn,
                principal,
                &connection,
                subscription_id,
                from,
                to,
                "retention_pruned",
                now,
            )?;
        }
    }
    Ok(removed)
}

fn require_active(
    conn: &Connection,
    principal: &str,
    subscription_id: &str,
) -> rusqlite::Result<()> {
    let active: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM trigger_subscriptions
        WHERE principal = ?1 AND subscription_id = ?2 AND status = 'active')",
        (principal, subscription_id),
        |r| r.get(0),
    )?;
    if active {
        Ok(())
    } else {
        Err(rusqlite::Error::QueryReturnedNoRows)
    }
}

/// Most GitHub Actions requests plexus sends in any trailing hour, including
/// repository id lookups. Every GitHub read plexus makes, and every agent's
/// `gh` read, share one personal token whose REST quota is 5,000 an hour, so
/// CI polling is held to a small share of it. A cycle that would go over is
/// deferred, which delays CI failure reports rather than losing them. Webhooks
/// will replace most of this polling.
const GITHUB_ACTIONS_HOURLY_REQUESTS: i64 = 600;

/// Requests one CI polling cycle reserves against that hourly limit.
pub(crate) const CI_CYCLE_REQUESTS: i64 = 8;

pub(super) fn effective_ci_ceiling(conn: &Connection) -> rusqlite::Result<i64> {
    let names: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT
        lower(json_extract(fixed_args, '$.owner') || '/' || json_extract(fixed_args, '$.repo')))
        FROM trigger_subscriptions WHERE status = 'active' AND json_valid(fixed_args)
        AND json_extract(fixed_args, '$.owner') IS NOT NULL
        AND json_extract(fixed_args, '$.repo') IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(GITHUB_ACTIONS_HOURLY_REQUESTS.saturating_sub(names).max(0))
}

fn quota_admit(
    conn: &Connection,
    request: QuotaRequest,
    now: i64,
) -> rusqlite::Result<QuotaAdmission> {
    conn.execute(
        "DELETE FROM github_actions_quota WHERE reserved_at_ms < ?1",
        [now.saturating_sub(QUOTA_WINDOW_MS)],
    )?;
    let used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(requests), 0) FROM github_actions_quota",
        [],
        |r| r.get(0),
    )?;
    let (requests, ceiling) = match request {
        QuotaRequest::CiCycle => {
            // A cached id outlives the watches that resolved it. Only a repository
            // that something still watches will ever be re-resolved, so only
            // those may hold back hourly requests from CI polling; counting every
            // repository ever cached would shrink the CI share for good.
            // Maintenance removes stale cache rows independently of admission.
            (CI_CYCLE_REQUESTS, effective_ci_ceiling(conn)?)
        }
        QuotaRequest::GetRepository => (1, GITHUB_ACTIONS_HOURLY_REQUESTS),
        QuotaRequest::FlowRead => (1, GITHUB_ACTIONS_HOURLY_REQUESTS),
    };
    if used + requests > ceiling {
        let mut remaining = used;
        let mut statement = conn.prepare("SELECT reserved_at_ms, SUM(requests) FROM github_actions_quota GROUP BY reserved_at_ms ORDER BY reserved_at_ms")?;
        let expirations =
            statement.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        for expiration in expirations {
            let (reserved_at_ms, units) = expiration?;
            remaining -= units;
            if remaining + requests <= ceiling {
                // Admission removes rows strictly older than the hour, so the
                // first admissible millisecond is one past their expiry.
                return Ok(QuotaAdmission::Deferred {
                    retry_at_ms: reserved_at_ms
                        .saturating_add(QUOTA_WINDOW_MS)
                        .saturating_add(1),
                });
            }
        }
        // More watched repositories than the CI allowance can support means
        // expiration alone cannot admit a cycle. Re-evaluate that topology on
        // the next quota window rather than retrying every scheduler tick.
        return Ok(QuotaAdmission::Deferred {
            retry_at_ms: now.saturating_add(QUOTA_WINDOW_MS).saturating_add(1),
        });
    }
    let reservation_id = new_id("actions-quota");
    conn.execute(
        "INSERT INTO github_actions_quota VALUES (?1, ?2, ?3)",
        (&reservation_id, now, requests),
    )?;
    Ok(QuotaAdmission::Reserved {
        reservation_id,
        requests,
    })
}

fn cache_entry(conn: &Connection, repo: &str) -> rusqlite::Result<Option<RepoIdCacheEntry>> {
    conn.query_row(
        "SELECT repo, repo_id, last_attempt_at_ms, resolved_at_ms
        FROM github_repo_id_cache WHERE repo = lower(?1)",
        [repo],
        |r| {
            Ok(RepoIdCacheEntry {
                repo: r.get(0)?,
                repo_id: r.get(1)?,
                last_attempt_at_ms: r.get(2)?,
                resolved_at_ms: r.get(3)?,
            })
        },
    )
    .optional()
}

#[cfg(test)]
#[path = "event_outbox_health_tests.rs"]
mod health_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::Digest;

    const KEY: &str = "90408920809451f415f29865340b3b6d57d032c1d13f5a8d2062742300645740";

    #[test]
    fn unknown_outbox_versions_never_read_or_stamp_v1() {
        let store = store();
        subscription(&store, "a", "scalar_diff");
        commit(
            &store,
            "a",
            &[input(&json!({"number":7}), KEY, &headers("p"))],
        );
        for version in [0, 3, 255] {
            assert!(store.drain_event_outbox_version(10, version).is_err());
            assert!(store
                .drain_event_outbox_version_after(10, version, None)
                .is_err());
            assert!(store
                .mark_event_version_published(KEY, version, 1234)
                .is_err());
        }
        assert_eq!(store.drain_event_outbox(10).unwrap().len(), 1);
    }

    #[test]
    fn retention_keeps_the_original_unacked_gap_extent() {
        let store = store();
        subscription(&store, "a", "scalar_diff");
        store
            .inner
            .with_conn_fenced(|conn| {
                insert_gap_row(conn, "direct", "a", "a", 11, 99, "poll_gap", 100)?;
                prune_events(conn, "direct", "a", 0, 0, EVENT_BODY_FLOOR_MS + 200)
            })
            .unwrap();
        let extent: (i64, i64) = store
            .inner
            .with_read(|conn| {
                conn.query_row(
                    "SELECT gap_from_ms,gap_to_ms FROM trigger_events WHERE kind='gap'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(
            extent,
            (11, 99),
            "retention must preserve vendor-time coverage, not observation time"
        );
    }

    #[test]
    fn retention_created_at_bound_is_exact_for_age_and_cap() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        let floor = 33 * AUDIT_MILLIS_PER_DAY;
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_subscriptions SET cursor_state=?1 WHERE subscription_id='a'",
                    [json!({"watermark_ms": floor}).to_string()],
                )?;
                for (id, created, activity) in [
                    ("aged", floor - 100, None),
                    ("below-floor", floor - 1, None),
                    ("on-floor", floor, None),
                    ("above-floor", floor + 1, None),
                    ("pending", floor - 100, None),
                    ("recent-publication", floor - 100, None),
                    ("cursor-window", floor - 100, Some(floor)),
                ] {
                    conn.execute(
                        "INSERT INTO trigger_events (event_id, principal, connection_id,
                         subscription_id, vendor_event_id, payload_hash, payload, kind,
                         observed_at_ms, created_at_ms, activity_at_ms)
                         VALUES (?1, 'direct', 'a', 'a', ?1, 'hash', '{}', 'event', ?2, ?2, ?3)",
                        rusqlite::params![id, created, activity],
                    )?;
                }
                for (id, published) in [("pending", None), ("recent-publication", Some(floor + 1))] {
                    conn.execute(
                        "INSERT INTO event_outbox (event_key, event_id, event_name, repo_id, repo,
                         created_at_ms, published_at_ms) VALUES (?1, ?1, 'event', 1, 'o/r', ?2, ?3)",
                        rusqlite::params![id, floor - 100, published],
                    )?;
                }
                Ok(())
            })
            .unwrap();

        store
            .inner
            .with_read(|conn| {
                for (aged, cutoff, expected) in [
                    (true, floor - 10, vec!["aged"]),
                    (false, floor - 10, vec!["below-floor", "on-floor"]),
                    (true, floor + 10, vec!["aged", "below-floor", "on-floor"]),
                    (false, floor + 10, vec![]),
                ] {
                    let bounded = prunable_event_range_sql(aged);
                    let original = bounded.replace("AND e.created_at_ms <= ?3", "");
                    let params = rusqlite::params![
                        "direct",
                        "a",
                        floor,
                        RETENTION_MAX_WINDOW_MS,
                        cutoff,
                        1000,
                        SORTED_HEAD_REPLAY_WINDOW_MS,
                    ];
                    let ids = |sql: &str| -> rusqlite::Result<Vec<String>> {
                        conn.prepare(sql)?
                            .query_map(params, |row| row.get(0))?
                            .collect()
                    };
                    assert_eq!(ids(&bounded)?, expected);
                    assert_eq!(ids(&bounded)?, ids(&original)?);
                    if !aged {
                        let plan: Vec<String> = conn
                            .prepare(&format!("EXPLAIN QUERY PLAN {bounded}"))?
                            .query_map(params, |row| row.get(3))?
                            .collect::<rusqlite::Result<_>>()?;
                        assert!(
                            plan.iter().any(|line| {
                                line.contains("idx_trigger_events_subscription")
                                    && line.contains("created_at_ms>? AND created_at_ms<?")
                            }),
                            "cap selection must seek both ends of the eligible range: {plan:?}"
                        );
                    }
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn queued_audit_commits_between_retention_writes() {
        let store = store();
        old_row(&store, "ci_runs", 0, Some(8 * AUDIT_MILLIS_PER_DAY));
        std::thread::scope(|scope| {
            let (start_audit, wait_for_start) = std::sync::mpsc::channel();
            let audit_store = &store;
            let audit = scope.spawn(move || {
                wait_for_start.recv().unwrap();
                audit_store
                    .audit_github_control(
                        "direct",
                        None,
                        None,
                        "github.bindings.read_for_agent",
                        "audit-between-retention-writes",
                        None,
                    )
                    .unwrap();
            });
            store
                .inner
                .with_conn_fenced(move |conn| {
                    start_audit.send(()).unwrap();
                    assert!(
                        audit_store.inner.wait_for_queued_writer_for_test(),
                        "audit must queue while the first retention transaction holds the writer"
                    );
                    cleanup_orphans(conn, None)
                })
                .unwrap();
            // Ask for the next turn immediately, without sleeping or yielding.
            let removed = store
                .inner
                .with_conn_fenced(|conn| {
                    let audit_rows: i64 = conn.query_row(
                        "SELECT count(*) FROM audit_journal WHERE request_id='audit-between-retention-writes'",
                        [],
                        |row| row.get(0),
                    )?;
                    assert_eq!(audit_rows, 1, "the already queued audit must commit first");
                    prune_events(conn, "direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1000, now_ms())
                })
                .unwrap();
            assert_eq!(removed, 1);
            audit.join().unwrap();
        });
    }

    #[test]
    fn quota_cycle_request_cost_is_accepted_by_schema() {
        let store = store();
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO github_actions_quota VALUES ('cycle',0,?1)",
                    [CI_CYCLE_REQUESTS],
                )?;
                assert!(conn
                    .execute(
                        "INSERT INTO github_actions_quota VALUES ('invalid',0,0)",
                        []
                    )
                    .is_err());
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn case_insensitive_binding_lookups_use_the_expression_index() {
        let store = store();
        store
            .inner
            .with_read(|conn| {
                for sql in [BINDING_EXISTS_SQL, AGENT_EVENT_VISIBILITY_SQL] {
                    let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                    let mut rows = query.raw_query();
                    let mut plan = Vec::new();
                    while let Some(row) = rows.next()? {
                        plan.push(row.get::<_, String>(3)?);
                    }
                    assert!(
                        plan.iter().any(|row| row.contains("SEARCH")
                            && row.contains("idx_github_binding_lower_repo")),
                        "case-insensitive binding lookup must search its index: {plan:?}"
                    );
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn dead_letters_are_durable_versioned_and_keep_unpublished_bodies() {
        let scratch = crate::test_scratch::Scratch::database("outbox-failure-reopen");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.path().to_string_lossy().into_owned());
        {
            let store = PlexusStore::open(&descriptor).unwrap();
            old_row(&store, "ci_runs", 0, None);
            let event = store.pending_hub_events(1).unwrap().pop().unwrap();
            store.consume_hub_event(&event).unwrap();
            let original = store.canonical_event_by_key(KEY).unwrap().unwrap();
            assert!(store
                .mark_outbox_unpublishable(KEY, OutboxVersion::V1, "raw SQL: payload", 10)
                .is_err());
            store
                .mark_outbox_unpublishable(KEY, OutboxVersion::V1, "invalid_headers", 10)
                .unwrap();
            store
                .mark_outbox_unpublishable(KEY, OutboxVersion::V1, "invalid_body", 20)
                .unwrap();
            assert!(store.drain_event_outbox_version(10, 1).unwrap().is_empty());
            assert!(store
                .drain_event_outbox_version_after(10, 1, None)
                .unwrap()
                .is_empty());
            assert_eq!(
                store
                    .drain_event_outbox_version_after(10, 2, None)
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(store.unpublishable_outbox_count().unwrap(), 1);
            assert_eq!(
                store.prune_all_events(0, 0, now_ms()).unwrap(),
                0,
                "failed is not published"
            );
            assert_eq!(
                store.canonical_event_by_key(KEY).unwrap().unwrap(),
                original,
                "failure cannot change published bytes or stamps"
            );
            let failure: (String, i64) = store
                .inner
                .with_read(|conn| {
                    conn.query_row(
                        "SELECT failure_reason,failed_at_ms FROM event_outbox_failures",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                })
                .unwrap();
            assert_eq!(failure, ("invalid_headers".into(), 10));
        }
        let store = PlexusStore::open(&descriptor).unwrap();
        assert_eq!(store.unpublishable_outbox_count().unwrap(), 1);
        assert!(store
            .drain_event_outbox_version_after(10, 1, None)
            .unwrap()
            .is_empty());
        store.unsubscribe("direct", "a").unwrap();
        assert_eq!(
            store.unpublishable_outbox_count().unwrap(),
            0,
            "marker deletion must cascade failure metadata"
        );
    }

    #[test]
    fn batch_publication_is_atomic_and_preserves_first_ack_time() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        let other = "a".repeat(64);
        for key in [KEY, other.as_str()] {
            let payload = json!({"number":key});
            let h = headers("p");
            let mut row = input(&payload, key, &h);
            row.event.vendor_event_id = key;
            commit(&store, "a", &[row]);
        }
        store.inner.with_conn_fenced(|conn| conn.execute_batch(&format!(
            "CREATE TRIGGER reject_batch BEFORE UPDATE ON event_outbox WHEN NEW.event_key='{other}' BEGIN SELECT RAISE(ABORT,'rejected'); END;"))).unwrap();
        assert!(store
            .mark_events_published(&[KEY, &other], OutboxVersion::V1, 100)
            .is_err());
        assert!(store
            .canonical_event_by_key(KEY)
            .unwrap()
            .unwrap()
            .published_at_ms
            .is_none());
        store
            .inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER reject_batch"))
            .unwrap();
        assert_eq!(
            store
                .mark_events_published(&[KEY, &other], OutboxVersion::V1, 100)
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .mark_events_published(&[KEY, &other], OutboxVersion::V1, 200)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .canonical_event_by_key(KEY)
                .unwrap()
                .unwrap()
                .published_at_ms,
            Some(100)
        );
        assert_eq!(store.drain_event_outbox_version(10, 2).unwrap().len(), 2);
    }

    #[test]
    fn scheduler_retention_reaches_retired_events_and_ceremony_history() {
        let store = std::sync::Arc::new(store());
        old_row(&store, "ci_runs", 0, Some(8 * AUDIT_MILLIS_PER_DAY));
        let now = now_ms();
        store.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE trigger_subscriptions SET status='retired'", [])?;
            conn.execute("INSERT INTO action_requests(request_id,principal,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,settled_at_ms)
                SELECT 'old-ceremony',principal,connection_id,'read','{}','hash',principal,'denied',0,0,?1 FROM trigger_subscriptions LIMIT 1",
                [now - 31 * AUDIT_MILLIS_PER_DAY])?;
            Ok(())
        }).unwrap();
        assert_eq!(count(&store, "trigger_events"), 1);
        assert_eq!(count(&store, "action_requests"), 1);
        let engine = crate::governance::GovernanceEngine::new(
            std::sync::Arc::clone(&store),
            std::sync::Arc::new(crate::credentials::StubCredentialSource::default()),
            std::sync::Arc::new(crate::transport::MockTransport::default()),
        );
        let scheduler = crate::scheduler::Scheduler::new(engine, 30 * AUDIT_MILLIS_PER_DAY);
        assert!(scheduler.run_pass(&[], now).is_empty());
        assert_eq!(
            count(&store, "trigger_events"),
            0,
            "scheduler must prune retired event history"
        );
        assert_eq!(
            count(&store, "action_requests"),
            0,
            "scheduler must independently prune ceremony history"
        );
    }

    #[test]
    fn scheduler_event_retention_runs_hourly_not_minutely() {
        let store = std::sync::Arc::new(store());
        old_row(&store, "ci_runs", 0, Some(8 * AUDIT_MILLIS_PER_DAY));
        let now = now_ms();
        let engine = crate::governance::GovernanceEngine::new(
            std::sync::Arc::clone(&store),
            std::sync::Arc::new(crate::credentials::StubCredentialSource::default()),
            std::sync::Arc::new(crate::transport::MockTransport::default()),
        );
        let scheduler = crate::scheduler::Scheduler::new(engine, 30 * AUDIT_MILLIS_PER_DAY);
        // The first pass runs event retention: the hourly gate starts unset.
        assert!(scheduler.run_pass(&[], now).is_empty());
        assert_eq!(
            count(&store, "trigger_events"),
            0,
            "the first pass must prune the expired row"
        );
        // A minute later the hourly gate holds, so a newly expired row
        // survives the pass. Moving event retention back under the minute
        // gate prunes here and fails this assertion.
        old_event(&store, 0, Some(8 * AUDIT_MILLIS_PER_DAY));
        assert_eq!(count(&store, "trigger_events"), 1);
        assert!(scheduler.run_pass(&[], now + 60_000).is_empty());
        assert_eq!(
            count(&store, "trigger_events"),
            1,
            "event retention must not run every minute"
        );
        // Once the hourly gate opens, the next pass prunes again: the
        // throttle delays retention, it never disables it.
        scheduler.reset_event_retention_for_test();
        assert!(scheduler.run_pass(&[], now + 61_000).is_empty());
        assert_eq!(
            count(&store, "trigger_events"),
            0,
            "the hourly pass must still prune expired rows"
        );
    }

    fn retention_candidates(store: &PlexusStore, cutoff: i64, cap: i64) -> Vec<(String, String)> {
        store
            .inner
            .with_read(|conn| {
                conn.prepare(PlexusStore::EVENT_RETENTION_CANDIDATES_SQL)?
                    .query_map(rusqlite::params![cutoff, cap], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })?
                    .collect()
            })
            .unwrap()
    }

    #[test]
    fn retention_candidates_search_the_index_without_a_table_scan() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        let plan: Vec<String> = store
            .inner
            .with_read(|conn| {
                conn.prepare(&format!(
                    "EXPLAIN QUERY PLAN {}",
                    PlexusStore::EVENT_RETENTION_CANDIDATES_SQL
                ))?
                .query_map(rusqlite::params![0_i64, 1000_i64], |row| row.get(3))?
                .collect()
            })
            .unwrap();
        assert!(
            plan.iter()
                .any(|line| line.contains("idx_trigger_events_subscription")),
            "the candidate query must use the subscription-ordered index: {plan:?}"
        );
        assert!(
            plan.iter()
                .all(|line| !line.contains("SCAN") || line.contains("INDEX")),
            "the candidate query must not scan the event table: {plan:?}"
        );
    }

    #[test]
    fn retention_candidates_skip_idle_watches_without_changing_pruning() {
        let store = store();
        // One watch with an aged, published row: prunable.
        old_row(&store, "ci_runs", 0, Some(8 * AUDIT_MILLIS_PER_DAY));
        // One watch with only a recent row inside the cap: nothing to prune.
        subscription(&store, "recent", "ci_runs");
        let h = headers("p");
        let other = "b".repeat(64);
        commit(
            &store,
            "recent",
            &[input(&json!({"number": 1}), &other, &h)],
        );
        let now = now_ms();
        let cutoff = now - 30 * AUDIT_MILLIS_PER_DAY;
        assert_eq!(
            retention_candidates(&store, cutoff, 1000),
            vec![("direct".to_string(), "a".to_string())],
            "only the watch with an aged row may be visited"
        );
        assert_eq!(
            store
                .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                .unwrap(),
            1
        );
        assert_eq!(
            count(&store, "trigger_events"),
            1,
            "the recent watch keeps its row"
        );
        assert!(
            retention_candidates(&store, cutoff, 1000).is_empty(),
            "after pruning, no watch may be visited"
        );
    }

    struct SqlWork;

    impl SqlWork {
        fn start() -> Self {
            RETENTION_SQL_STEPS.with(|steps| steps.set(0));
            Self
        }

        fn steps(&self) -> usize {
            RETENTION_SQL_STEPS.with(|steps| steps.get())
        }
    }

    #[test]
    fn retention_range_work_does_not_join_recent_history() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 10_000, 8 * AUDIT_MILLIS_PER_DAY, 0);
        let now = now_ms();
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_events SET created_at_ms=?1 WHERE event_id='row-0000'",
                    [now - 40 * AUDIT_MILLIS_PER_DAY],
                )?;
                for expected in [1, 0] {
                    let work = SqlWork::start();
                    let removed =
                        prune_events(conn, "direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 20_000, now)?;
                    assert_eq!(removed, expected);
                    // Counting through the index takes few SQLite virtual-machine
                    // steps per row. Joining and ranking exceeds this budget.
                    assert!(
                        (1..50_000).contains(&work.steps()),
                        "retention executed {} VM steps",
                        work.steps()
                    );
                    println!(
                        "retention selection removed={removed} vm_steps={}",
                        work.steps()
                    );
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(count(&store, "trigger_events"), 9_999);
        assert_eq!(count(&store, "event_outbox"), 9_999);
    }

    #[test]
    fn retention_range_age_and_cap_keep_protections_and_delete_atomically() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 1102, 8 * AUDIT_MILLIS_PER_DAY, 0);
        let now = now_ms();
        store.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE trigger_events SET created_at_ms=?1 WHERE event_id IN ('row-0000','row-0001')", [now - 40 * AUDIT_MILLIS_PER_DAY])?;
            conn.execute("UPDATE event_outbox SET published_at_ms=NULL WHERE event_id='row-0000'", [])?;
            conn.execute("UPDATE event_outbox SET published_at_ms=?1 WHERE event_id='row-1101'", [now])?;
            conn.execute("INSERT INTO event_outbox_failures(event_key,version,failed_at_ms,failure_reason)
                SELECT event_key,1,1,'invalid' FROM event_outbox WHERE event_id='row-0001'", [])?;
            conn.execute_batch("CREATE TRIGGER reject_retention BEFORE DELETE ON trigger_events
                WHEN OLD.event_id='row-0002' BEGIN SELECT RAISE(ABORT,'retention rollback'); END;")
        }).unwrap();
        assert!(store
            .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1100)
            .is_err());
        assert_eq!(count(&store, "trigger_events"), 1102);
        assert_eq!(count(&store, "event_outbox"), 1102);
        assert_eq!(count(&store, "event_outbox_failures"), 1);
        store
            .inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER reject_retention"))
            .unwrap();
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1100)
                .unwrap(),
            2
        );
        store
            .inner
            .with_read(|conn| {
                let ids: Vec<String> = conn
                    .prepare(
                        "SELECT event_id FROM trigger_events WHERE event_id IN
                ('row-0000','row-0001','row-0002','row-1101') ORDER BY event_id",
                    )?
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                assert_eq!(ids, ["row-0000", "row-1101"]);
                Ok(())
            })
            .unwrap();
        assert_eq!(count(&store, "event_outbox"), 1100);
        assert_eq!(count(&store, "event_outbox_failures"), 0);
    }

    #[test]
    fn orphan_repair_bounds_examined_markers_and_wraps() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 10_000, 8 * AUDIT_MILLIS_PER_DAY, 0);
        store.inner.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms)
                VALUES ('first','!orphan','github_issue_changed',101,'owner/repo',1),
                       ('last','~orphan','github_issue_changed',101,'owner/repo',1)", [])?;
            let mut after = None;
            let mut pages = 0;
            loop {
                let work = SqlWork::start();
                after = cleanup_orphans(conn, after.as_deref())?;
                assert!((1..40_000).contains(&work.steps()), "orphan page executed {} VM steps", work.steps());
                pages += 1;
                if after.is_none() { break; }
            }
            assert_eq!(pages, 11);
            assert_eq!(cleanup_orphans(conn, None)?, Some("row-0999".into()));
            Ok(())
        }).unwrap();
        assert_eq!(count(&store, "event_outbox"), 10_000);
        assert_eq!(store.event_outbox_health().unwrap().orphaned_markers, 2);
    }

    #[test]
    fn orphan_repair_advances_only_after_commit() {
        let store = store();
        store.inner.with_conn_fenced(|conn| {
            conn.execute_batch("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<1000)
                INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms)
                SELECT printf('%064x',i),printf('orphan-%04d',i),'github_issue_changed',101,'owner/repo',1 FROM n;
                CREATE TRIGGER reject_orphan_repair BEFORE DELETE ON event_outbox
                WHEN OLD.event_id='orphan-0000' BEGIN SELECT RAISE(ABORT,'repair rollback'); END;")
        }).unwrap();
        let now = now_ms();
        assert!(store.prune_all_events(0, 0, now).is_err());
        assert_eq!(count(&store, "event_outbox"), 1001);
        store
            .inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER reject_orphan_repair"))
            .unwrap();
        assert_eq!(store.prune_all_events(0, 0, now).unwrap(), 0);
        assert_eq!(count(&store, "event_outbox"), 1);
        assert_eq!(store.prune_all_events(0, 0, now).unwrap(), 0);
        assert_eq!(count(&store, "event_outbox"), 0);
        assert_eq!(store.event_outbox_health().unwrap().orphaned_markers, 1001);
    }

    #[test]
    fn stop_between_watches_leaves_later_retention_transactions_unstarted() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        subscription(&store, "b", "ci_runs");
        bulk_ci(&store, 2, 40 * AUDIT_MILLIS_PER_DAY, 0);
        store.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE trigger_events SET subscription_id='b', connection_id='b' WHERE event_id='row-0001'", [])
        }).unwrap();
        let checks = std::cell::Cell::new(0);

        let removed = store
            .prune_all_events_until(30 * AUDIT_MILLIS_PER_DAY, 1000, now_ms(), || {
                let checked = checks.get();
                checks.set(checked + 1);
                checked > 0
            })
            .unwrap();

        assert_eq!(removed, 1, "finish one watch but do not start the second");
        assert_eq!(count(&store, "trigger_events"), 1);
        assert_eq!(count(&store, "event_outbox"), 1);
    }

    #[test]
    fn terminal_outbox_versions_do_not_count_as_pending_or_block_retention() {
        use OutboxVersion::{V1, V2};
        for failed in [V1, V2] {
            let store = store();
            let now = now_ms();
            old_row(&store, "ci_runs", 0, None);
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute("UPDATE event_outbox SET envelope_v2='{}'", [])
                })
                .unwrap();
            store
                .mark_outbox_unpublishable(KEY, failed, "notice_invalid", now)
                .unwrap();
            assert_eq!(
                store.event_outbox_health().unwrap().depth,
                1,
                "the other version is still pending"
            );
            assert_eq!(
                store
                    .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                    .unwrap(),
                0
            );

            let other = if failed == V1 { V2 } else { V1 };
            assert_eq!(
                store
                    .mark_events_published(&[KEY], other, now - 8 * AUDIT_MILLIS_PER_DAY)
                    .unwrap(),
                1
            );

            let depth = store.event_outbox_health().unwrap().depth;
            let removed = store
                .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                .unwrap();
            assert_eq!(
                (depth, removed),
                (0, 1),
                "v{} is terminal, not pending",
                failed as u8
            );
            assert_eq!(count(&store, "event_outbox_failures"), 0);
        }
    }

    #[test]
    fn maintenance_prunes_all_watch_statuses_but_keeps_pending_and_recent_publications() {
        for status in ["active", "suspended", "retired"] {
            for published in [false, true] {
                let store = store();
                old_row(
                    &store,
                    "ci_runs",
                    0,
                    published.then_some(8 * AUDIT_MILLIS_PER_DAY),
                );
                store
                    .inner
                    .with_conn_fenced(|conn| {
                        conn.execute("UPDATE trigger_subscriptions SET status=?1", [status])
                    })
                    .unwrap();
                assert_eq!(
                    store.prune_all_events(0, 0, now_ms()).unwrap(),
                    usize::from(published),
                    "status={status}, published={published}"
                );
                assert_eq!(count(&store, "event_outbox"), i64::from(!published));
            }
        }
        let store = store();
        old_row(&store, "ci_runs", 0, Some(6 * AUDIT_MILLIS_PER_DAY));
        assert_eq!(
            store.prune_all_events(0, 0, now_ms()).unwrap(),
            0,
            "recent publication keeps its body floor"
        );
    }

    #[test]
    fn overlapping_watch_keeps_pending_publication_after_canonical_withdrawal() {
        for delete_connection in [false, true] {
            for published in [false, true] {
                let store = store();
                for id in ["a", "b"] {
                    store
                        .insert_connection("direct", id, "fixture", "active", &json!({}))
                        .unwrap();
                    subscription(&store, id, "ordered_timestamp");
                    store
                        .set_subscription_project("direct", id, Some(id))
                        .unwrap();
                    commit(
                        &store,
                        id,
                        &[input(&json!({"number":7,"title":id}), KEY, &headers(id))],
                    );
                }
                grant(
                    &store,
                    "consume-b",
                    "consumer",
                    "b",
                    "direct",
                    "[\"list_issues\"]",
                    None,
                );
                let original = store.canonical_event_by_key(KEY).unwrap().unwrap();
                if published {
                    for version in [1, 2] {
                        store
                            .mark_event_version_published(KEY, version, 1234)
                            .unwrap();
                    }
                }
                if delete_connection {
                    store.revoke_connection("direct", "a").unwrap();
                    assert!(matches!(
                        store.delete_connection("direct", "a", true).unwrap(),
                        DeleteConnectionOutcome::Deleted { .. }
                    ));
                } else {
                    assert!(store.unsubscribe("direct", "a").unwrap());
                }
                for version in [1, 2] {
                    let EventLookupOutcome::Found(event) = store
                        .event_by_key_version(
                            KEY,
                            EventReader::Consumer {
                                principal: "consumer",
                            },
                            now_ms(),
                            version,
                        )
                        .unwrap()
                    else {
                        panic!("surviving watch must retain canonical visibility");
                    };
                    assert_eq!(event.subscription_id, "b");
                    assert_eq!(
                        event.body, original.body,
                        "transfer must not rebuild canonical v1 bytes"
                    );
                    assert_eq!(event.digest, original.digest);
                    assert_eq!(
                        event.envelope_v2, original.envelope_v2,
                        "transfer must not rebuild canonical v2 bytes"
                    );
                    assert_eq!(event.digest_v2, original.digest_v2);
                    assert_eq!(event.headers, original.headers);
                    assert_eq!(
                        store.drain_event_outbox_version(10, version).unwrap().len(),
                        usize::from(!published),
                        "surviving overlapping watch must keep its pending publication"
                    );
                }
                let health = store.event_outbox_health().unwrap();
                assert_eq!(health.dropped_on_unsubscribe + health.dropped_on_delete, 0);
            }
        }
    }

    #[test]
    fn legacy_v1_lookup_keeps_original_bytes_and_refuses_unrecoverable_transfer() {
        let store = store();
        for id in ["a", "b"] {
            subscription(&store, id, "ordered_timestamp");
            commit(
                &store,
                id,
                &[input(&json!({"number":7,"title":id}), KEY, &headers("p"))],
            );
            grant(
                &store,
                &format!("consume-{id}"),
                "consumer",
                id,
                "direct",
                "[\"list_issues\"]",
                None,
            );
        }
        let original = store.canonical_event_by_key(KEY).unwrap().unwrap();
        for version in [1, 2] {
            store
                .mark_event_version_published(KEY, version, 1234)
                .unwrap();
        }
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE event_outbox SET body_v1=NULL,digest_v1=NULL", [])
            })
            .unwrap();
        let EventLookupOutcome::Found(before) = store
            .event_by_key(
                KEY,
                EventReader::Consumer {
                    principal: "consumer",
                },
                now_ms(),
            )
            .unwrap()
        else {
            panic!("ordinary legacy v1 must work without backfill");
        };
        assert_eq!(before.body, original.body);
        // Some legacy stores have already lost the original source body. The
        // surviving watch's different copy cannot satisfy a published digest.
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_events SET payload='' WHERE subscription_id='a'",
                    [],
                )
            })
            .unwrap();
        store.unsubscribe("direct", "a").unwrap();
        assert!(
            matches!(
                store
                    .event_by_key(
                        KEY,
                        EventReader::Consumer {
                            principal: "consumer"
                        },
                        now_ms()
                    )
                    .unwrap(),
                EventLookupOutcome::NotVisible
            ),
            "unrecoverable legacy v1 must never substitute the surviving body"
        );
        let EventLookupOutcome::Found(v2) = store
            .event_by_key_version(
                KEY,
                EventReader::Consumer {
                    principal: "consumer",
                },
                now_ms(),
                2,
            )
            .unwrap()
        else {
            panic!("legacy v2 bytes remain available");
        };
        assert_eq!(v2.envelope_v2, original.envelope_v2);
        assert_eq!(v2.digest_v2, original.digest_v2);
    }

    #[test]
    fn hub_migration_preserves_published_versions_and_queues_only_pending_records() {
        let scratch = crate::test_scratch::Scratch::database("hub-outbox-upgrade");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let before_hub = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 91)
            .unwrap();
        let inner = open_sqlite(&descriptor).unwrap();
        inner.migrate("plexus", &MIGRATIONS[..before_hub]).unwrap();
        inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "INSERT INTO trigger_events (event_id,principal,connection_id,subscription_id,
                vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms)
             VALUES ('first','direct','conn','sub','first','hash','{}','event',1,1),
                    ('second','direct','conn','sub','second','hash','{}','event',1,1);
             INSERT INTO event_outbox (event_key,event_id,event_name,repo_id,repo,created_at_ms,
                published_at_ms,published_v2_at_ms,body_v1,agent,envelope_v2,digest_v2)
             VALUES (printf('%064x',1),'first','github_issue_changed',1,'owner/repo',1,
                     123,124,'{}','agent','{}','digest'),
                    (printf('%064x',2),'second','github_issue_changed',1,'owner/repo',1,
                     125,NULL,'{}','agent','{}','digest');",
                )
            })
            .unwrap();
        drop(inner);
        let store = PlexusStore::open(&descriptor).unwrap();
        let pending = store.pending_hub_events(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].event_key, format!("{:064x}", 2));
        assert!(store
            .drain_event_outbox_version_after(10, 2, None)
            .unwrap()
            .is_empty());
        store.consume_hub_event(&pending[0]).unwrap();
        assert!(store
            .drain_event_outbox_version_after(10, 1, None)
            .unwrap()
            .is_empty());
        let notices = store.drain_event_outbox_version_after(10, 2, None).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].0.published_at_ms, Some(125));
        assert_eq!(notices[0].0.envelope_v2.as_deref(), Some("{}"));
        assert_eq!(notices[0].0.notice_agent.as_deref(), Some("agent"));
    }

    #[test]
    fn keyset_drain_pages_ties_strictly_and_uses_partial_searches() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        for n in 1..=5 {
            commit(
                &store,
                "a",
                &[input(
                    &json!({"number":n}),
                    &format!("{n:064x}"),
                    &headers("p"),
                )],
            );
        }
        store
            .inner
            .with_conn_fenced(|conn| conn.execute("UPDATE event_outbox SET created_at_ms=7", []))
            .unwrap();
        for event in store.pending_hub_events(5).unwrap() {
            store.consume_hub_event(&event).unwrap();
        }
        for version in [1, 2] {
            let first = store
                .drain_event_outbox_version_after(2, version, None)
                .unwrap();
            let second = store
                .drain_event_outbox_version_after(2, version, Some(&first[1].1))
                .unwrap();
            let third = store
                .drain_event_outbox_version_after(2, version, Some(&second[1].1))
                .unwrap();
            assert_eq!(
                third.len(),
                1,
                "keyset pages must neither skip nor repeat tied timestamps"
            );
            let keys: Vec<_> = first
                .iter()
                .chain(&second)
                .chain(&third)
                .map(|(_, cursor)| cursor.event_key.clone())
                .collect();
            assert_eq!(
                keys,
                (1..=5).map(|n| format!("{n:064x}")).collect::<Vec<_>>()
            );
            assert!(store
                .drain_event_outbox_version_after(2, version, Some(&third[0].1))
                .unwrap()
                .is_empty());
            let plan = store
                .inner
                .with_read(|conn| {
                    let mut query = conn.prepare(&format!(
                        "EXPLAIN QUERY PLAN {}",
                        pending_after_query(version)
                    ))?;
                    let rows = query
                        .query_map(rusqlite::params![2, 7, first[1].1.event_key], |row| {
                            row.get::<_, String>(3)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(rows.join("; "))
                })
                .unwrap();
            println!("keyset v{version}: {plan}");
            assert!(
                plan.contains(&format!(
                    "SEARCH o USING INDEX idx_event_outbox_local_v{version}"
                )),
                "keyset drain must SEARCH the ordered partial index: {plan}"
            );
            assert!(!plan.contains("TEMP B-TREE"));
        }
    }

    // File-backed like production, including for the ignored measurement.
    pub(super) fn store() -> PlexusStore {
        PlexusStore::open(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap()
    }

    fn subscription(store: &PlexusStore, id: &str, kind: &str) {
        store.inner.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO trigger_subscriptions
                (subscription_id, principal, connection_id, action, cadence_s, cursor_kind, cursor_state, schema_hash, status, created_at_ms, fixed_args)
                VALUES (?1, 'direct', ?1, 'list_issues', 300, ?2, '{\"watermark_ms\":10000000}', 'hash', 'active', 1, '{\"owner\":\"OWNER\",\"repo\":\"Repo\"}')", (id, kind))?;
            Ok(())
        }).unwrap();
    }

    #[test]
    fn idle_scheduler_relay_health_keeps_store_calls_constant() {
        struct Relay;
        impl crate::scheduler::RelayPollingHealth for Relay {
            fn slow_polling(&self) -> bool {
                true
            }
        }
        for watches in [1, 200] {
            let store = std::sync::Arc::new(store());
            store
                .insert_connection("direct", "github", "github", "active", &json!({}))
                .unwrap();
            for i in 0..watches {
                subscription(&store, &format!("idle-{i}"), "ordered_timestamp");
            }
            let now = now_ms();
            store.inner.with_conn_fenced(|conn| {
                conn.execute("UPDATE trigger_subscriptions SET connection_id='github',last_polled_at_ms=?1", [now - 300_000])?;
                conn.execute("INSERT INTO trigger_subscriptions
                    (subscription_id,principal,connection_id,action,cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args,last_polled_at_ms)
                    VALUES ('counterpart','direct','github','list_pull_requests',300,'sorted_head','hash','active',1,
                    '{\"owner\":\"OWNER\",\"repo\":\"Repo\"}',?1)", [now - 300_000])?;
                Ok(())
            }).unwrap();
            let engine = crate::GovernanceEngine::new(
                store.clone(),
                std::sync::Arc::new(crate::StubCredentialSource::default()),
                std::sync::Arc::new(crate::MockTransport::default()),
            );
            let scheduler = crate::Scheduler::new(engine, 86_400_000)
                .with_relay_health(std::sync::Arc::new(Relay));
            let principals = ["direct".to_string()];
            // Warm the minute and hourly maintenance gates. All watches are
            // base-cadence due but held by the relay floor, as on an idle daemon.
            assert!(scheduler.run_pass(&principals, now).is_empty());
            let calls = store.count_store_calls_for_test(|| {
                assert!(scheduler.run_pass(&principals, now).is_empty());
            });
            println!("idle relay scheduler watches={watches} store_calls={calls}");
            assert_eq!(
                calls, 4,
                "fixed reconciliation/approval work, due selection and one pairing snapshot must not grow per watch"
            );
        }
    }

    fn headers(project: &str) -> EventHeaders {
        EventHeaders {
            repo: "OWNER/Repo".into(),
            project: Some(project.into()),
            pr: Some("7".into()),
            branch: None,
            conclusion: None,
        }
    }

    fn input<'a>(
        payload: &'a Value,
        key: &'a str,
        headers: &'a EventHeaders,
    ) -> KeyedPollEventInput<'a> {
        KeyedPollEventInput {
            event: PollEventInput {
                vendor_event_id: "7",
                payload,
                observed_at_ms: 100,
                item_kind: Some("issue"),
                activity_at_ms: Some(100),
                actor: &ActorAttribution::NotEnriched,
            },
            identity: Some(KeyedEventIdentity {
                event_key: key,
                event_name: "github_issue_changed",
                repo_id: 101,
                change: Some("updated"),
                headers,
            }),
            delivery_id: None,
            envelope_context: Default::default(),
        }
    }

    fn commit(
        store: &PlexusStore,
        sub: &str,
        inputs: &[KeyedPollEventInput<'_>],
    ) -> Vec<TriggerEventInsertOutcome> {
        store
            .commit_keyed_poll_success(
                "direct",
                sub,
                sub,
                &json!({"watermark_ms": 10000000}),
                inputs,
                1234,
                &[],
            )
            .unwrap()
    }

    pub(super) fn count(store: &PlexusStore, table: &str) -> i64 {
        store
            .inner
            .with_conn(|conn| {
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            })
            .unwrap()
    }

    #[test]
    fn denied_lookup_never_selects_payload() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        commit(
            &store,
            "a",
            &[input(&json!({"large": "body"}), KEY, &headers("p"))],
        );
        store
            .inner
            .with_conn(|conn| {
                let query = conn.prepare(LOOKUP_METADATA)?;
                assert_eq!(
                    query.column_names().collect::<Vec<_>>(),
                    ["repo", "principal", "connection_id", "subscription_id"],
                    "access metadata must never select payload"
                );
                // A blob cannot be decoded as a String by canonical_row. Denial
                // must still succeed without attempting to decode or hash it.
                conn.execute("UPDATE trigger_events SET payload = X'ff'", [])?;
                Ok(())
            })
            .unwrap();
        for reader in [
            EventReader::Agent { agent_id: "absent" },
            EventReader::Consumer {
                principal: "reserved:prefrontal",
            },
        ] {
            assert!(matches!(
                store.event_by_key(KEY, reader, 1234).unwrap(),
                EventLookupOutcome::NotVisible
            ));
        }
    }

    #[test]
    fn colliding_batch_keeps_one_marker_and_advances_with_multiple_gaps() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        let h = headers("first");
        let one = json!({"number": 7, "value": 1});
        let two = json!({"number": 7, "value": 2});
        let inputs = [input(&one, KEY, &h), input(&two, KEY, &h)];
        let gaps = [
            PollGapInput {
                from_ms: 1,
                to_ms: 2,
                reason: "ci_runs_outage",
            },
            PollGapInput {
                from_ms: 3,
                to_ms: 4,
                reason: "ci_runs_page_cap",
            },
        ];
        let outcomes = store
            .commit_keyed_poll_success(
                "direct",
                "a",
                "a",
                &json!({"advanced": true}),
                &inputs,
                1234,
                &gaps,
            )
            .unwrap();
        assert!(matches!(
            outcomes[0],
            TriggerEventInsertOutcome::Inserted { .. }
        ));
        assert!(matches!(
            outcomes[1],
            TriggerEventInsertOutcome::Duplicate { .. }
        ));
        assert_eq!(count(&store, "trigger_events"), 3);
        assert_eq!(count(&store, "event_outbox"), 1);
        let cursor: String = store
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT cursor_state FROM trigger_subscriptions WHERE subscription_id='a'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(cursor, "{\"advanced\":true}");
        let row = store.canonical_event_by_key(KEY).unwrap().unwrap();
        assert_eq!(row.body, "{\"number\":7,\"value\":1}");
        assert_eq!(
            row.digest,
            "997710638e7fd5695aa94a6168bd83b787166d80b7e0ce29635d6e1002d35f16"
        );
        assert_eq!(row.change.as_deref(), Some("updated"));
        assert!(!row.body.contains("change"));
        let duplicate = commit(&store, "a", &[input(&two, KEY, &h)]);
        assert!(matches!(
            duplicate[0],
            TriggerEventInsertOutcome::Duplicate { .. }
        ));
        assert_eq!(count(&store, "event_outbox"), 1);
    }

    #[test]
    fn failed_keyed_commit_rolls_back_events_markers_gaps_and_cursor() {
        let store = store();
        subscription(&store, "a", "probe");
        let h = headers("p");
        let body = json!({"number": 7});
        let mut bad = input(&body, KEY, &h);
        bad.event.vendor_event_id = " ";
        assert!(store
            .commit_keyed_poll_success(
                "direct",
                "a",
                "a",
                &json!({"changed": true}),
                &[input(&body, KEY, &h), bad],
                1,
                &[PollGapInput {
                    from_ms: 0,
                    to_ms: 1,
                    reason: "gap"
                }]
            )
            .is_err());
        assert_eq!(count(&store, "event_outbox"), 0);
        assert_eq!(count(&store, "trigger_events"), 0);
        let cursor: String = store
            .inner
            .with_conn(|conn| {
                conn.query_row("SELECT cursor_state FROM trigger_subscriptions", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(cursor, "{\"watermark_ms\":10000000}");
    }

    #[test]
    fn outbox_overlap_seeks_events_by_key_and_ignores_inactive_canonical() {
        let store = store();
        for id in ["a", "b", "c"] {
            subscription(&store, id, "sorted_head");
        }
        let inactive_key = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (id, key) in [
            ("a", KEY),
            ("b", KEY),
            ("c", KEY),
            ("b", inactive_key),
            ("a", inactive_key),
        ] {
            commit(
                &store,
                id,
                &[input(&json!({"title":key}), key, &headers(id))],
            );
        }
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_subscriptions SET status='suspended' WHERE subscription_id='b'",
                    [],
                )
            })
            .unwrap();
        assert_eq!(count(&store, "trigger_events"), 5);
        assert_eq!(count(&store, "event_outbox"), 2);
        let (original_count, plan) = store
            .inner
            .with_read(|conn| {
                let original_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM trigger_events e
                     JOIN event_outbox o ON o.event_key = e.event_key AND o.event_id != e.event_id
                     JOIN trigger_events canonical ON canonical.event_id = o.event_id
                     JOIN trigger_subscriptions s ON s.subscription_id = canonical.subscription_id
                     WHERE s.status = 'active'",
                    [],
                    |row| row.get(0),
                )?;
                let plan = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {OVERLAPPING_KEY_ROWS}"))?
                    .query_map([], |row| row.get::<_, String>(3))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok((original_count, plan))
            })
            .unwrap();
        assert_eq!(original_count, 2);
        assert_eq!(store.outbox_overlapping_key_rows().unwrap(), original_count);
        assert!(
            plan.first().is_some_and(|step| step.starts_with("SCAN o")),
            "start from outbox markers, not event history: {plan:?}"
        );
        assert!(
            plan.iter().any(|step| step
                .contains("SEARCH e USING INDEX idx_trigger_events_global_key (event_key=?)")),
            "seek overlapping events by key: {plan:?}"
        );
        assert_eq!(
            plan.iter().filter(|step| step.starts_with("SCAN ")).count(),
            1,
            "only the outbox may be scanned: {plan:?}"
        );
    }

    #[test]
    fn first_inserter_owns_headers_body_and_visibility_in_either_order() {
        for (first, second) in [("a", "b"), ("b", "a")] {
            let store = store();
            subscription(&store, "a", "sorted_head");
            subscription(&store, "b", "sorted_head");
            let h1 = headers(first);
            let h2 = headers(second);
            let body1 = json!({"first": first});
            let body2 = json!({"second": second});
            commit(&store, first, &[input(&body1, KEY, &h1)]);
            commit(&store, second, &[input(&body2, KEY, &h2)]);
            assert_eq!(count(&store, "trigger_events"), 2);
            assert_eq!(count(&store, "event_outbox"), 1);
            let row = store.canonical_event_by_key(KEY).unwrap().unwrap();
            assert_eq!(row.subscription_id, first);
            assert_eq!(row.headers.project.as_deref(), Some(first));
            assert_eq!(row.body, serde_json::to_string(&body1).unwrap());
            assert_eq!(store.outbox_overlapping_key_rows().unwrap(), 1);
            grant(
                &store,
                "grant",
                "consumer",
                second,
                "direct",
                "[\"list_issues\"]",
                None,
            );
            assert_eq!(
                store
                    .event_by_key(
                        KEY,
                        EventReader::Consumer {
                            principal: "consumer"
                        },
                        1
                    )
                    .unwrap(),
                EventLookupOutcome::NotVisible
            );
            grant(
                &store,
                "grant-first",
                "consumer",
                first,
                "direct",
                "[\"list_issues\"]",
                None,
            );
            assert!(matches!(
                store
                    .event_by_key(
                        KEY,
                        EventReader::Consumer {
                            principal: "consumer"
                        },
                        1
                    )
                    .unwrap(),
                EventLookupOutcome::Found(_)
            ));
            store.inner.with_conn_fenced(|conn| conn.execute("UPDATE trigger_subscriptions SET status='suspended' WHERE subscription_id=?1", [first]).map(|_| ())).unwrap();
            assert_eq!(store.outbox_overlapping_key_rows().unwrap(), 0);
        }
    }

    #[test]
    fn legacy_dedup_runs_before_keys_and_change_never_enters_body() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        let body = json!({"number": 7, "updated_at": "2026-10-07T00:00:00Z"});
        let h = headers("p");
        store
            .insert_event("direct", "a", "a", "7", &body, 100)
            .unwrap();
        assert!(matches!(
            commit(&store, "a", &[input(&body, KEY, &h)])[0],
            TriggerEventInsertOutcome::Duplicate { .. }
        ));
        assert_eq!(count(&store, "trigger_events"), 1);
        assert_eq!(count(&store, "event_outbox"), 0);
        let changed = json!({"number": 7, "updated_at": "2026-10-07T00:00:01Z"});
        commit(&store, "a", &[input(&changed, KEY, &h)]);
        assert_eq!(
            store.canonical_event_by_key(KEY).unwrap().unwrap().body,
            serde_json::to_string(&changed).unwrap()
        );
    }

    #[test]
    fn delivery_id_is_unique_when_present() {
        let store = store();
        subscription(&store, "a", "probe");
        subscription(&store, "b", "probe");
        let h = headers("p");
        let body = json!({"x": 1});
        let body2 = json!({"x": 2});
        let mut one = input(&body, KEY, &h);
        one.delivery_id = Some("delivery");
        commit(&store, "a", &[one]);
        let mut two = input(&body2, KEY, &h);
        two.delivery_id = Some("delivery");
        assert!(matches!(
            commit(&store, "b", &[two])[0],
            TriggerEventInsertOutcome::Duplicate { .. }
        ));
        assert_eq!(count(&store, "trigger_events"), 1);
    }

    #[test]
    fn schema_indices_enforce_nullable_key_and_delivery_uniqueness() {
        let store = store();
        subscription(&store, "a", "probe");
        for id in ["one", "two", "three"] {
            store
                .insert_event("direct", "a", "a", id, &json!({"id": id}), 1)
                .unwrap();
        }
        store.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE trigger_events SET event_key=?1, delivery_id='delivery' WHERE vendor_event_id='one'", [KEY])?;
            assert!(conn.execute("UPDATE trigger_events SET event_key=?1 WHERE vendor_event_id='two'", [KEY]).is_err(), "partial key index must reject a same-subscription collision");
            assert!(conn.execute("UPDATE trigger_events SET delivery_id='delivery' WHERE vendor_event_id='two'", []).is_err(), "delivery index must reject a duplicate delivery id");
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM trigger_events WHERE event_key IS NULL AND delivery_id IS NULL", [], |r| r.get::<_, i64>(0))?, 2);
            Ok(())
        }).unwrap();
    }

    fn grant(
        store: &PlexusStore,
        id: &str,
        grantee: &str,
        connection: &str,
        owner: &str,
        selectors: &str,
        expires: Option<i64>,
    ) {
        store.inner.with_conn_fenced(|conn| conn.execute("INSERT INTO grants
            (grant_id, principal, connection_id, grantee_principal, risk_ceiling, action_selectors, authority_kind, expires_at, created_at_ms)
            VALUES (?1, ?2, ?3, ?4, 'read', ?5, 'events_consume', ?6, 0)",
            rusqlite::params![id, owner, connection, grantee, selectors, expires]).map(|_| ())).unwrap();
    }

    #[test]
    fn consumer_lookup_requires_owner_connection_selector_and_live_grant() {
        let store = store();
        subscription(&store, "a", "probe");
        let h = headers("p");
        let body = json!({"number": 7});
        commit(&store, "a", &[input(&body, KEY, &h)]);
        for (id, connection, owner, selectors, expires) in [
            ("owner", "a", "other", "[\"list_issues\"]", None),
            ("connection", "other", "direct", "[\"list_issues\"]", None),
            ("selector", "a", "direct", "[\"other\"]", None),
            ("expired", "a", "direct", "[\"list_issues\"]", Some(1)),
            ("empty", "a", "direct", "[]", None),
        ] {
            grant(
                &store, id, "consumer", connection, owner, selectors, expires,
            );
        }
        assert_eq!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Consumer {
                        principal: "consumer"
                    },
                    2
                )
                .unwrap(),
            EventLookupOutcome::NotVisible
        );
        grant(
            &store,
            "yes",
            "consumer",
            "a",
            "direct",
            "[\"list_issues\"]",
            None,
        );
        let EventLookupOutcome::Found(row) = store
            .event_by_key(
                KEY,
                EventReader::Consumer {
                    principal: "consumer",
                },
                2,
            )
            .unwrap()
        else {
            panic!("grant must serve canonical body");
        };
        assert_eq!(row.headers.repo, "owner/repo");
        store
            .ack_events("direct", std::slice::from_ref(&row.event_id))
            .unwrap();
        let EventLookupOutcome::Found(acked) = store
            .event_by_key(
                KEY,
                EventReader::Consumer {
                    principal: "consumer",
                },
                2,
            )
            .unwrap()
        else {
            panic!("ack must retain body");
        };
        assert_eq!(acked.body, row.body);
        assert_eq!(acked.digest, row.digest);
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "DELETE FROM trigger_subscriptions WHERE subscription_id='a'",
                    [],
                )
                .map(|_| ())
            })
            .unwrap();
        assert_eq!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Consumer {
                        principal: "consumer"
                    },
                    2
                )
                .unwrap(),
            EventLookupOutcome::NotVisible
        );
    }

    #[test]
    fn agent_lookup_uses_case_insensitive_live_binding_not_repo_id_cache() {
        let store = store();
        subscription(&store, "a", "probe");
        let h = headers("p");
        let body = json!({"number": 7});
        commit(&store, "a", &[input(&body, KEY, &h)]);
        store.inner.with_conn_fenced(|conn| conn.execute_batch("INSERT INTO github_app_handle
            (app_handle_id, agent_id, app_id, credential_reference, status, connection_principal, connection_id)
            VALUES ('handle','agent-a',1,'github_app:reference','enabled','direct','handle-connection');
            INSERT INTO github_repo_binding VALUES ('OwNeR/RePo','handle');")).unwrap();
        assert!(matches!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Agent {
                        agent_id: "agent-a"
                    },
                    1
                )
                .unwrap(),
            EventLookupOutcome::Found(_)
        ));
        assert_eq!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Agent {
                        agent_id: "agent-b"
                    },
                    1
                )
                .unwrap(),
            EventLookupOutcome::NotVisible
        );
        store
            .record_repo_id_resolution("OWNER/REPO", Some(101), 1)
            .unwrap();
        assert_eq!(
            store
                .record_repo_id_resolution("owner/repo", Some(202), 2)
                .unwrap(),
            RepoIdUpdate::IdentityChanged {
                old_repo_id: 101,
                new_repo_id: 202,
                suspended: 1
            }
        );
        assert!(matches!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Agent {
                        agent_id: "agent-a"
                    },
                    1
                )
                .unwrap(),
            EventLookupOutcome::Found(event) if event.repo_id == 101
        ));
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE github_app_handle SET status='disabled'", [])
                    .map(|_| ())
            })
            .unwrap();
        assert_eq!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Agent {
                        agent_id: "agent-a"
                    },
                    1
                )
                .unwrap(),
            EventLookupOutcome::NotVisible
        );
        store.inner.with_conn_fenced(|conn| conn.execute_batch("UPDATE github_app_handle SET status='enabled'; DELETE FROM github_repo_binding;")).unwrap();
        assert_eq!(
            store
                .event_by_key(
                    KEY,
                    EventReader::Agent {
                        agent_id: "agent-a"
                    },
                    1
                )
                .unwrap(),
            EventLookupOutcome::NotVisible
        );
    }

    #[test]
    fn identity_change_suspends_active_repo_watches_and_preserves_other_states() {
        let store = store();
        let active = [
            ("issues", "ordered_timestamp", "list_issues", 10),
            ("prs", "sorted_head", "list_pull_requests", 20),
            ("releases", "scalar_diff", "get_latest_release", 30),
            ("ci", "ci_runs", "list_workflow_runs", 40),
        ];
        for (id, kind, action, generation) in active {
            subscription(&store, id, kind);
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "UPDATE trigger_subscriptions SET action = ?2, generation = ?3
                    WHERE subscription_id = ?1",
                        (id, action, generation),
                    )
                    .map(|_| ())
                })
                .unwrap();
        }
        subscription(&store, "other-repo", "ordered_timestamp");
        subscription(&store, "already-suspended", "sorted_head");
        store.inner.with_conn_fenced(|conn| conn.execute_batch(
            "UPDATE trigger_subscriptions SET fixed_args = '{\"owner\":\"Owner\",\"repo\":\"Else\"}',
                generation = 50 WHERE subscription_id = 'other-repo';
             UPDATE trigger_subscriptions SET status = 'suspended', suspended_reason = 'schema_hash_changed',
                generation = 60 WHERE subscription_id = 'already-suspended';"
        )).unwrap();

        let read_states = |repo: &str| {
            store.inner.with_conn(|conn| {
                let mut query = conn.prepare("SELECT subscription_id, status, suspended_reason, generation
                    FROM trigger_subscriptions
                    WHERE lower(json_extract(fixed_args, '$.owner') || '/' || json_extract(fixed_args, '$.repo')) = lower(?1)")?;
                let states = query.query_map([repo], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?, row.get(3)?))))?
                    .collect::<rusqlite::Result<std::collections::BTreeMap<String, (String, Option<String>, i64)>>>() ;
                states
            }).unwrap()
        };
        assert_eq!(
            store
                .record_repo_id_resolution("owner/repo", Some(101), 1)
                .unwrap(),
            RepoIdUpdate::Resolved
        );
        let before = read_states("OWNER/Repo");
        assert_eq!(before.len(), 5);
        for (id, _, _, generation) in active {
            assert_eq!(
                before.get(id).unwrap(),
                &("active".into(), None, generation)
            );
        }
        let other_before = read_states("owner/else");
        assert_eq!(
            other_before.get("other-repo").unwrap(),
            &("active".into(), None, 50)
        );

        assert_eq!(
            store
                .record_repo_id_resolution("OwNeR/rEpO", Some(202), 2)
                .unwrap(),
            RepoIdUpdate::IdentityChanged {
                old_repo_id: 101,
                new_repo_id: 202,
                suspended: 4
            }
        );
        // SQLite's UPDATE count proves only that rows matched. Read the persisted
        // effects so an assignment that keeps the old status cannot pass.
        let after = read_states("owner/repo");
        assert_eq!(after.len(), 5);
        for (id, _, _, _) in active {
            let (status, reason, generation) = after.get(id).unwrap();
            assert_eq!(
                status, "suspended",
                "identity change must suspend every active watch for the repository: {id}"
            );
            assert_eq!(
                reason.as_deref(),
                Some("repository_identity_changed"),
                "identity change must record its suspension reason: {id}"
            );
            assert_eq!(
                *generation,
                before.get(id).unwrap().2 + 1,
                "identity change must advance each affected generation exactly once: {id}"
            );
        }
        assert_eq!(
            after.get("already-suspended").unwrap(),
            &("suspended".into(), Some("schema_hash_changed".into()), 60),
            "already-suspended watches must keep their original reason and generation"
        );
        assert_eq!(
            read_states("OWNER/Else"),
            other_before,
            "identity change must not alter a different repository's active watch"
        );
    }

    #[test]
    fn drain_restarts_with_same_key_and_retention_deletes_orphans_once() {
        let store = store();
        subscription(&store, "a", "probe");
        let h = headers("p");
        let body = json!({"number": 7});
        commit(&store, "a", &[input(&body, KEY, &h)]);
        let first = store.drain_event_outbox(10).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(store.drain_event_outbox(10).unwrap(), first);
        assert!(store.mark_event_published(KEY, 100).unwrap());
        assert!(!store.mark_event_published(KEY, 101).unwrap());
        assert!(store.drain_event_outbox(10).unwrap().is_empty());
        store
            .inner
            .with_conn_fenced(|conn| conn.execute("DELETE FROM trigger_events", []).map(|_| ()))
            .unwrap();
        assert_eq!(
            store
                .event_by_key(KEY, EventReader::Agent { agent_id: "a" }, 1)
                .unwrap(),
            EventLookupOutcome::NotFound
        );
        assert!(store.drain_event_outbox(10).unwrap().is_empty());
        assert_eq!(
            count(&store, "event_outbox"),
            1,
            "drain must not delete orphaned markers"
        );
        store
            .prune("direct", "a", EVENT_BODY_FLOOR_MS, 100)
            .unwrap();
        assert_eq!(
            count(&store, "event_outbox"),
            1,
            "per-watch polling must not sweep the outbox"
        );
        store
            .prune_all_events(EVENT_BODY_FLOOR_MS, 100, now_ms())
            .unwrap();
        assert_eq!(count(&store, "event_outbox"), 0);
        assert_eq!(store.event_outbox_health().unwrap().orphaned_markers, 1);
        store
            .prune_all_events(EVENT_BODY_FLOOR_MS, 100, now_ms())
            .unwrap();
        assert_eq!(store.event_outbox_health().unwrap().orphaned_markers, 1);
    }

    #[test]
    fn idle_and_pending_drains_are_read_only() {
        let store = store();
        subscription(&store, "a", "probe");
        commit(
            &store,
            "a",
            &[input(&json!({"number": 7}), KEY, &headers("p"))],
        );
        store
            .inner
            .with_conn(|conn| conn.execute_batch("PRAGMA query_only=ON"))
            .unwrap();
        for version in [1, 2] {
            assert_eq!(
                store
                    .drain_event_outbox_version(50, version)
                    .expect("pending drain must be read-only")
                    .len(),
                1
            );
        }
        assert!(
            store.mark_event_published(KEY, 1).is_err(),
            "positive control: query_only must refuse the fenced writer"
        );
        store
            .inner
            .with_conn(|conn| conn.execute_batch("PRAGMA query_only=OFF"))
            .unwrap();
        store.mark_event_version_published(KEY, 1, 1).unwrap();
        store.mark_event_version_published(KEY, 2, 1).unwrap();
        store
            .inner
            .with_conn(|conn| conn.execute_batch("PRAGMA query_only=ON"))
            .unwrap();
        for version in [1, 2] {
            assert!(store
                .drain_event_outbox_version(50, version)
                .expect("idle drain must be read-only")
                .is_empty());
        }
    }

    #[test]
    fn pending_queries_search_partial_indexes_without_sorting() {
        let store = store();
        subscription(&store, "a", "probe");
        commit(
            &store,
            "a",
            &[input(&json!({"number": 7}), KEY, &headers("p"))],
        );
        store
            .inner
            .with_conn(|conn| {
                for version in [1, 2] {
                    let plan = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {}", pending_query(version)))?
                        .query_map(rusqlite::params![50, i64::MIN], |r| r.get::<_, String>(3))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    assert!(
                        plan.iter().any(|s| s.contains(&format!(
                            "SEARCH o USING INDEX idx_event_outbox_pending_v{version}"
                        ))),
                        "pending v{version} must search its partial index: {plan:?}"
                    );
                    assert!(
                        !plan
                            .iter()
                            .any(|s| s.contains("TEMP B-TREE") || s.starts_with("SCAN")),
                        "pending v{version} must not scan or sort: {plan:?}"
                    );
                }
                Ok(())
            })
            .unwrap();
        // The range seek must include the entire integer timestamp domain.
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE event_outbox SET created_at_ms=?1", [i64::MIN])
                    .map(|_| ())
            })
            .unwrap();
        assert_eq!(store.drain_event_outbox(50).unwrap().len(), 1);
    }

    #[test]
    fn scheduler_queries_use_indexes_instead_of_historical_table_scans() {
        let store = store();
        store
            .inner
            .with_conn(|conn| {
                let queries = [
                    (
                        github_store::pending_receipts_query(),
                        vec![1, 50],
                        "idx_github_receipts_pending_lease",
                        "github_bot_receipt",
                    ),
                    (
                        github_store::RECEIPT_RETENTION_DELETE.to_string(),
                        vec![1, 2, 50],
                        "idx_github_receipts_terminal_updated",
                        "github_bot_receipt",
                    ),
                    (
                        DUE_SUBSCRIPTIONS_SELECT.to_string(),
                        vec![1, 2],
                        "idx_trigger_subscriptions_active_due",
                        "trigger_subscriptions",
                    ),
                ];
                for (sql, params, index, table) in queries {
                    let plan = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                        .query_map(rusqlite::params_from_iter(params), |r| {
                            r.get::<_, String>(3)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    assert!(
                        plan.iter()
                            .any(|s| s.contains(&format!("SEARCH {table} USING"))
                                && s.contains(index)),
                        "scheduler query must search {index}: {plan:?}"
                    );
                    assert!(
                        !plan
                            .iter()
                            .any(|s| s.contains(&format!("SCAN {table}"))
                                || s.contains("TEMP B-TREE")),
                        "scheduler query must not scan historical rows or sort: {plan:?}"
                    );
                }
                Ok(())
            })
            .unwrap();
    }

    #[tokio::test]
    async fn poll_commit_wakes_only_after_success_and_keeps_a_permit() {
        // Run SQLite on a blocking thread and check the saved wake only after
        // commit completes. File-backed commits have taken about three seconds
        // in parallel suites; ten seconds allows several store operations even
        // at that latency, without charging their time to notification delivery.
        let commit_wait = std::time::Duration::from_secs(10);
        let wake_wait = std::time::Duration::from_secs(3);
        let store = tokio::time::timeout(
            commit_wait,
            tokio::task::spawn_blocking(|| {
                let store = store();
                subscription(&store, "a", "probe");
                let body = json!({"number": 7});
                let h = headers("p");
                let bad = KeyedPollEventInput {
                    event: PollEventInput {
                        vendor_event_id: "",
                        ..input(&body, KEY, &h).event
                    },
                    ..input(&body, KEY, &h)
                };
                assert!(store
                    .commit_keyed_poll_success(
                        "direct",
                        "a",
                        "a",
                        &json!({}),
                        &[input(&body, KEY, &h), bad],
                        1,
                        &[]
                    )
                    .is_err());
                store
            }),
        )
        .await
        .expect("poll rollback must finish within the durable-work budget")
        .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                store.outbox_committed()
            )
            .await
            .is_err(),
            "rolled-back inserts must not wake the publisher"
        );
        let store = tokio::time::timeout(
            commit_wait,
            tokio::task::spawn_blocking(move || {
                commit(
                    &store,
                    "a",
                    &[input(&json!({"number": 7}), KEY, &headers("p"))],
                );
                store
            }),
        )
        .await
        .expect("poll insert must finish within the durable-work budget")
        .unwrap();
        tokio::time::timeout(wake_wait, store.outbox_committed())
            .await
            .expect("committed poll outbox row must store a wake permit");
        let store = tokio::time::timeout(
            commit_wait,
            tokio::task::spawn_blocking(move || {
                commit(
                    &store,
                    "a",
                    &[input(&json!({"number": 7}), KEY, &headers("p"))],
                );
                store
            }),
        )
        .await
        .expect("duplicate poll commit must finish within the durable-work budget")
        .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                store.outbox_committed()
            )
            .await
            .is_err(),
            "duplicate events must not keep waking an idle drain"
        );
    }

    #[test]
    #[ignore = "measurement: 25,000 published rows, 100 idle passes before/after migration 50"]
    fn idle_outbox_25000_rows_before_and_after() {
        let scratch = crate::test_scratch::Scratch::database("idle-outbox-bench");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let inner = open_sqlite(&descriptor).unwrap();
        let boundary = MIGRATIONS.iter().position(|m| m.version == 50).unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        inner.with_conn_fenced(|conn| conn.execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<25000)
            INSERT INTO trigger_events(event_id,principal,connection_id,subscription_id,vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms)
            SELECT printf('%064x',i),'direct','a','a',CAST(i AS TEXT),'hash','{}','event',i,i FROM n;
            INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms,published_at_ms,envelope_v2,digest_v2,published_v2_at_ms)
            SELECT event_id,event_id,'github_issue_changed',101,'owner/repo',created_at_ms,1,'{}','digest',1 FROM trigger_events;")).unwrap();
        let start = std::time::Instant::now();
        for _ in 0..100 {
            for version in [1, 2] {
                inner.with_conn_fenced(|conn| {
                    let mut after = None;
                    loop {
                        after = cleanup_orphans(conn, after.as_deref())?;
                        if after.is_none() { break; }
                    }
                    let predicate = if version == 2 { "o.envelope_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL" } else { "o.published_at_ms IS NULL" };
                    // Every marker here is published, so the query returns no
                    // rows. Selecting event_key avoids later additive body columns.
                    let rows = conn.prepare(&format!("SELECT o.event_key FROM event_outbox o JOIN trigger_events e ON e.event_id=o.event_id WHERE {predicate} ORDER BY o.created_at_ms, o.event_key LIMIT ?1"))?
                        .query_map([50], |row|row.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    assert!(rows.is_empty());
                    Ok(())
                }).unwrap();
            }
        }
        let before = start.elapsed();
        inner.migrate("plexus", MIGRATIONS).unwrap();
        let store = PlexusStore {
            inner,
            grant_journal: None,
            plugin_recovery: Default::default(),
            outbox_ready: tokio::sync::Notify::new(),
            hub_events_ready: tokio::sync::Notify::new(),
            usage_outbox: Default::default(),
            github_bot_binding_changed: Default::default(),
            github_bot_routing: Default::default(),
            orphan_sweep_after: Default::default(),
            ci_runs: Default::default(),
            manifest_cache: Default::default(),
        };
        let start = std::time::Instant::now();
        for _ in 0..100 {
            for version in [1, 2] {
                assert!(store
                    .drain_event_outbox_version(50, version)
                    .unwrap()
                    .is_empty());
            }
        }
        println!(
            "25,000 published rows; 100 idle passes (both versions): before={before:?}, after={:?}",
            start.elapsed()
        );
        assert_eq!(count(&store, "event_outbox"), 25000);
    }

    #[test]
    #[ignore = "event-retention scaling measurement"]
    fn measure_large_event_retention_batch() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 10000, 8 * AUDIT_MILLIS_PER_DAY, 0);
        let started = std::time::Instant::now();
        let removed = store
            .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1000)
            .unwrap();
        // The batch must have pruned rows, or the timing measured an empty pass.
        assert!(removed > 0, "the retention batch removed nothing");
        println!(
            "event retention: rows=10000 removed={removed} elapsed={}us",
            started.elapsed().as_micros()
        );
    }

    #[test]
    #[ignore = "measurement: hourly retention at production scale"]
    fn measure_hourly_event_retention_at_production_scale() {
        let scratch = crate::test_scratch::Scratch::database("hourly-retention-scale");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let store = PlexusStore::open(&descriptor).unwrap();
        let now = now_ms();
        seed_idle_scale_store(&store, now);
        assert_eq!(count(&store, "trigger_subscriptions"), 200);
        assert_eq!(count(&store, "trigger_events"), 190_200);
        assert_eq!(count(&store, "event_outbox"), 190_200);
        assert!(count(&store, "audit_journal") >= 1_600_000);
        for expected in [200, 0] {
            let (wall, cpu, removed) = timed(|| {
                store
                    .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                    .unwrap()
            });
            assert_eq!(removed, expected);
            println!("hourly-retention events=190000 watches=200 wall_ms={wall} cpu_ms={cpu:?} removed={removed}");
        }
    }

    fn seed_idle_scale_store(store: &PlexusStore, now: i64) {
        let day = AUDIT_MILLIS_PER_DAY;
        store
            .inner
            .with_conn_fenced(|conn| {
                let mut subscription = conn.prepare(
                    "INSERT INTO trigger_subscriptions
                     (subscription_id, principal, connection_id, action, cadence_s, cursor_kind, cursor_state, schema_hash, status, created_at_ms, fixed_args)
                     VALUES (?1, 'direct', 'c', 'list_issues', 300, ?2, ?3, 'hash', ?4, ?5, ?6)",
                )?;
                for sub in 0..200 {
                    let kind = match sub % 3 {
                        0 => "ordered_timestamp",
                        1 => "ci_runs",
                        _ => "sorted_head",
                    };
                    let cursor = if kind == "ci_runs" {
                        "{}".to_string()
                    } else {
                        format!(r#"{{"watermark_ms":{now}}}"#)
                    };
                    let status = if sub < 104 { "active" } else { "retired" };
                    subscription.execute(rusqlite::params![
                        format!("sub-{sub:03}"),
                        kind,
                        cursor,
                        status,
                        now - 60 * day,
                        format!(r#"{{"owner":"acme","repo":"repo-{}"}}"#, sub % 20),
                    ])?;
                }
                Ok(())
            })
            .unwrap();
        store
            .inner
            .with_conn_fenced(|conn| {
                let mut event = conn.prepare(
                    "INSERT INTO trigger_events
                     (event_id, principal, connection_id, subscription_id, vendor_event_id, payload_hash, payload, kind, observed_at_ms, created_at_ms, acked_at_ms, activity_at_ms, event_key)
                     VALUES (?1, 'direct', 'c', ?2, ?3, 'hash', '{}', 'event', ?4, ?5, ?6, ?4, ?7)",
                )?;
                let mut marker = conn.prepare(
                    "INSERT INTO event_outbox
                     (event_key, event_id, event_name, repo_id, repo, created_at_ms, published_at_ms)
                     VALUES (?1, ?2, 'github_issue_changed', 101, 'acme/repo', ?3, ?4)",
                )?;
                let mut n: i64 = 0;
                for sub in 0..200 {
                    let subscription_id = format!("sub-{sub:03}");
                    for i in 0..950 {
                        let created = now - 29 * day + (i as i64 * 29 * day) / 950;
                        let event_id = format!("eid-{sub:03}-{i:04}");
                        let key = format!("{n:064x}");
                        let acked: Option<i64> =
                            (i % 2 == 0).then_some(created + 60_000);
                        event.execute(rusqlite::params![
                            event_id,
                            subscription_id,
                            format!("ev-{sub:03}-{i:04}"),
                            created,
                            created,
                            acked,
                            key,
                        ])?;
                        marker.execute(rusqlite::params![
                            key,
                            event_id,
                            created,
                            acked.map(|at| at + 3_600_000),
                        ])?;
                        n += 1;
                    }
                }
                Ok(())
            })
            .unwrap();
        seed_idle_scale_tail(store, now);
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO audit_journal (ts, principal, actor, acting_principal, decision, reason_code)
                     WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 1600000)
                     SELECT ?1 + (i * 2592000000) / 1600000, 'direct', 'seed', 'direct', 'allow', 'seed' FROM n",
                    [now - 30 * day],
                )?;
                conn.execute(
                    "INSERT INTO audit_journal (ts, principal, actor, acting_principal, decision, reason_code)
                     WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                     SELECT ?1, 'direct', 'seed', 'direct', 'allow', 'seed' FROM n",
                    [now - 40 * day],
                )?;
                for i in 0..300 {
                    conn.execute(
                        "INSERT INTO action_requests
                         (request_id, principal, connection_id, action, args_snapshot, schema_hash, requester, status, expires_at, created_at_ms, settled_at_ms)
                         VALUES (?1, 'direct', 'c', 'list_issues', '{}', 'hash', 'seed', 'denied', 0, ?2, ?2)",
                        rusqlite::params![format!("ceremony-{i:03}"), now - 40 * day],
                    )?;
                    conn.execute(
                        "INSERT INTO binding_tickets
                         (ticket_id, principal, connection_id, ref_role, expires_at, status, created_at_ms, settled_at_ms)
                         VALUES (?1, 'direct', 'c', 'api_key', ?2, 'expired', ?2, ?2)",
                        rusqlite::params![format!("ticket-{i:03}"), now - 40 * day],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        for i in 0..300 {
            store
                .insert_reservation_at_for_test(
                    "direct",
                    &format!("reservation-{i:03}"),
                    "dispatched",
                    now - 40 * day,
                )
                .unwrap();
        }
    }

    /// One aged, published row per watch: prunable, so the timed passes prove
    /// they delete rather than merely scan.
    fn seed_idle_scale_tail(store: &PlexusStore, now: i64) {
        let day = AUDIT_MILLIS_PER_DAY;
        store
            .inner
            .with_conn_fenced(|conn| {
                for sub in 0..200 {
                    let subscription_id = format!("sub-{sub:03}");
                    let event_id = format!("tail-{sub:03}");
                    let key = format!("tail-{sub:03}");
                    conn.execute(
                        "INSERT INTO trigger_events
                         (event_id, principal, connection_id, subscription_id, vendor_event_id, payload_hash, payload, kind, observed_at_ms, created_at_ms, acked_at_ms, activity_at_ms, event_key)
                         VALUES (?1, 'direct', 'c', ?2, ?1, 'hash', '{}', 'event', ?3, ?3, ?4, ?3, ?5)",
                        rusqlite::params![
                            event_id,
                            subscription_id,
                            now - 40 * day,
                            now - 40 * day + 60_000,
                            key,
                        ],
                    )?;
                    conn.execute(
                        "INSERT INTO event_outbox
                         (event_key, event_id, event_name, repo_id, repo, created_at_ms, published_at_ms)
                         VALUES (?1, ?2, 'github_issue_changed', 101, 'acme/repo', ?3, ?4)",
                        rusqlite::params![key, event_id, now - 40 * day, now - 8 * day],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }

    fn bulk_ci(store: &PlexusStore, n: usize, age: i64, unkeyed: usize) {
        let now = now_ms();
        store.inner.with_conn_fenced(|conn| {
            for i in 0..n {
                let id = format!("row-{i:04}");
                let key = format!("{i:064x}");
                conn.execute("INSERT INTO trigger_events
                    (event_id, principal, connection_id, subscription_id, vendor_event_id, payload_hash, payload, kind, observed_at_ms, created_at_ms, activity_at_ms, event_key)
                    VALUES (?1, 'direct', 'a', 'a', ?1, ?1, '{}', 'event', ?2, ?3, ?2, ?4)",
                    rusqlite::params![id, i as i64, now - age + i as i64, if i < unkeyed { None } else { Some(&key) }])?;
                if i >= unkeyed {
                    conn.execute("INSERT INTO event_outbox(event_key, event_id, event_name, repo_id, repo, created_at_ms, published_at_ms)
                        VALUES (?1, ?2, 'github_ci_run_completed', 101, 'owner/repo', ?3, ?3)", (&key, &id, now - age))?;
                }
            }
            Ok(())
        }).unwrap();
    }

    /// Production-scale idle-housekeeping measurement: about 200 watches,
    /// about 190k events with outbox markers, a 1.6M-row audit journal, and
    /// small expired ceremony and reservation tails. It times the work the
    /// minute cadence used to do every pass (a full per-watch retention loop
    /// plus the outbox overlap count) against the idle scheduler pass, the
    /// minute health read, and the hourly retention and overlap reads.
    ///
    /// Every timed section asserts it did real work, so a green run that
    /// measured an empty pass fails instead of printing a fast zero. Run
    /// explicitly; seeding takes a few minutes and the suite gate skips it.
    #[test]
    #[ignore = "measurement: production-scale idle housekeeping"]
    fn measure_idle_housekeeping_at_production_scale() {
        let scratch = crate::test_scratch::Scratch::database("idle-housekeeping-scale");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let store = std::sync::Arc::new(PlexusStore::open(&descriptor).unwrap());
        let now = now_ms();
        seed_idle_scale_store(&store, now);
        assert_eq!(count(&store, "trigger_subscriptions"), 200);
        assert!(
            count(&store, "trigger_events") >= 189_000,
            "the event history must be at live scale"
        );
        assert!(
            count(&store, "event_outbox") >= 189_000,
            "the outbox must be at live scale"
        );
        assert!(count(&store, "audit_journal") >= 1_600_000);
        let (wall, cpu, removed_old) = timed(|| {
            let mut removed = 0;
            for sub in 0..200 {
                removed += store
                    .prune(
                        "direct",
                        &format!("sub-{sub:03}"),
                        30 * AUDIT_MILLIS_PER_DAY,
                        1000,
                    )
                    .unwrap();
            }
            removed
        });
        assert_eq!(removed_old, 200, "the aged tail must be pruned");
        println!(
            "scale-housekeeping old_loop_200watches wall_ms={wall} cpu_ms={cpu:?} removed={removed_old}"
        );
        seed_idle_scale_tail(&store, now);
        let (wall, cpu, removed_new) = timed(|| {
            store
                .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                .unwrap()
        });
        assert_eq!(removed_new, 200, "the hourly pass must prune the same tail");
        println!(
            "scale-housekeeping prune_all wall_ms={wall} cpu_ms={cpu:?} removed={removed_new}"
        );
        let (wall, cpu, removed_idle) = timed(|| {
            store
                .prune_all_events(30 * AUDIT_MILLIS_PER_DAY, 1000, now)
                .unwrap()
        });
        assert_eq!(removed_idle, 0, "steady state must prune nothing");
        println!(
            "scale-housekeeping prune_all_idle wall_ms={wall} cpu_ms={cpu:?} removed={removed_idle}"
        );
        let (wall, cpu, depth) = timed(|| store.event_outbox_health().unwrap().depth);
        // Half the seeded markers are unpublished: 475 per watch over 200
        // watches, so the gauge must see about 95k pending rows.
        assert!(depth > 90_000, "the gauge must see the live-scale depth");
        println!("scale-housekeeping outbox_health wall_ms={wall} cpu_ms={cpu:?} depth={depth}");
        let (wall, cpu, overlaps) = timed(|| store.outbox_overlapping_key_rows().unwrap());
        assert_eq!(overlaps, 0, "the seeded keys do not overlap");
        println!(
            "scale-housekeeping outbox_overlap wall_ms={wall} cpu_ms={cpu:?} overlaps={overlaps}"
        );
        // The bounded deletes that stay on the minute cadence, timed before
        // the scheduler section below: its first pass would run the same
        // minute deletes through the production path and consume the tails.
        let (wall, cpu, audit_removed) =
            timed(|| store.prune_audit(now, 30 * AUDIT_MILLIS_PER_DAY).unwrap());
        assert_eq!(
            audit_removed, 1000,
            "the audit batch must delete a full batch"
        );
        println!(
            "scale-housekeeping prune_audit wall_ms={wall} cpu_ms={cpu:?} removed={audit_removed}"
        );
        let (wall, cpu, _) = timed(|| {
            store
                .prune_ceremony_history(now, 30 * AUDIT_MILLIS_PER_DAY)
                .unwrap()
        });
        assert_eq!(
            count(&store, "action_requests"),
            0,
            "expired ceremony must be gone"
        );
        assert_eq!(
            count(&store, "binding_tickets"),
            0,
            "expired tickets must be gone"
        );
        println!("scale-housekeeping prune_ceremony wall_ms={wall} cpu_ms={cpu:?}");
        let (wall, cpu, reservations_removed) = timed(|| store.prune_reservations(now).unwrap());
        assert_eq!(
            reservations_removed, 300,
            "expired reservations must be reclaimed"
        );
        println!(
            "scale-housekeeping prune_reservations wall_ms={wall} cpu_ms={cpu:?} removed={reservations_removed}"
        );
        // The new per-minute scheduler cost: both retention gates shut, no
        // subscriptions polled. The first pass opens the gates through the
        // production path; the timed pass is the idle one the fleet now pays
        // every second.
        let engine = crate::governance::GovernanceEngine::new(
            std::sync::Arc::clone(&store),
            std::sync::Arc::new(crate::credentials::StubCredentialSource::default()),
            std::sync::Arc::new(crate::transport::MockTransport::default()),
        );
        let scheduler = crate::scheduler::Scheduler::new(engine, 30 * AUDIT_MILLIS_PER_DAY);
        assert!(scheduler.run_pass(&[], now).is_empty());
        let (wall, cpu, _) = timed(|| scheduler.run_pass(&[], now + 1_000).len());
        println!("scale-housekeeping idle_pass wall_ms={wall} cpu_ms={cpu:?}");
    }

    /// Wall time plus, on Linux, the process CPU time consumed by `work`.
    /// Single-threaded SQLite work makes the two nearly equal; the CPU
    /// figure separates compute from wall-clock waits.
    fn timed<T>(work: impl FnOnce() -> T) -> (u128, Option<u128>, T) {
        let wall = std::time::Instant::now();
        let cpu_before = process_cpu_ms();
        let value = work();
        let cpu = match (cpu_before, process_cpu_ms()) {
            (Some(before), Some(after)) => Some(after.saturating_sub(before)),
            _ => None,
        };
        (wall.elapsed().as_millis(), cpu, value)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn process_cpu_ms() -> Option<u128> {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let rest = stat.rfind(')').map(|end| &stat[end + 1..])?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let utime: u128 = fields.get(11)?.parse().ok()?;
        let stime: u128 = fields.get(12)?.parse().ok()?;
        Some((utime + stime) * 10)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn process_cpu_ms() -> Option<u128> {
        None
    }

    #[test]
    fn young_ci_body_floor_overrides_count_cap() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 1100, AUDIT_MILLIS_PER_DAY, 0);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1000)
                .unwrap(),
            0
        );
        assert_eq!(count(&store, "trigger_events"), 1100);
    }

    #[test]
    fn published_ci_prunes_to_cap_without_gap() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 1100, 8 * AUDIT_MILLIS_PER_DAY, 0);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1000)
                .unwrap(),
            100
        );
        assert_eq!(count(&store, "trigger_events"), 1000);
        assert_eq!(count(&store, "event_outbox"), 1000);
        assert_eq!(count(&store, "trigger_events WHERE kind = 'gap'"), 0);
    }

    #[test]
    fn retention_gap_covers_only_fifty_undelivered_rows() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 1100, 8 * AUDIT_MILLIS_PER_DAY, 50);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 1000)
                .unwrap(),
            100
        );
        let gap: (i64, i64) = store
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT gap_from_ms, gap_to_ms FROM trigger_events WHERE kind='gap'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(gap, (0, 49));
        assert_eq!(count(&store, "trigger_events WHERE kind='event'"), 1000);
    }

    fn old_row(store: &PlexusStore, kind: &str, activity: i64, published_age: Option<i64>) {
        subscription(store, "a", kind);
        old_event(store, activity, published_age);
    }

    /// Commit and age another event under the existing subscription "a",
    /// for passes after retention already pruned the first one. The
    /// subscription row survives pruning; only its events are deleted.
    fn old_event(store: &PlexusStore, activity: i64, published_age: Option<i64>) {
        let h = headers("p");
        let body = json!({"number": 7});
        let mut event = input(&body, KEY, &h);
        event.event.activity_at_ms = Some(activity);
        commit(store, "a", &[event]);
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_events SET created_at_ms=?1",
                    [now_ms() - 40 * AUDIT_MILLIS_PER_DAY],
                )?;
                conn.execute(
                    "UPDATE event_outbox SET published_at_ms=?1, published_v2_at_ms=?1",
                    [published_age.map(|age| now_ms() - age)],
                )?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn v2_pending_marker_and_later_ack_protect_retention() {
        let store = store();
        old_row(&store, "ci_runs", 1, Some(8 * AUDIT_MILLIS_PER_DAY));
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute_batch("UPDATE event_outbox SET published_v2_at_ms=NULL")
            })
            .unwrap();
        assert_eq!(store.event_outbox_health().unwrap().depth, 1);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            0
        );
        store
            .mark_event_version_published(KEY, 2, now_ms())
            .unwrap();
        assert_eq!(store.event_outbox_health().unwrap().depth, 0);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            0
        );
        assert_eq!(count(&store, "trigger_events"), 1);
    }

    #[test]
    fn webhook_first_and_poll_first_envelopes_differ_only_in_action_and_comment_fields() {
        let webhook: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/event-envelope-v2/webhook_pull_request.json"
        ))
        .unwrap();
        let mut poll: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/event-envelope-v2/poll_pull_request.json"
        ))
        .unwrap();
        // These captures are eight seconds apart. Align the update identity to
        // model both transports observing the same change, retaining each shape.
        poll["updated_at"] = webhook["updated_at"].clone();
        let actors = ActorAttribution::Known(vec!["basal-alfonso[bot]".into()]);
        let mut winners = Vec::new();
        for webhook_first in [true, false] {
            let store = store();
            subscription(&store, "a", "sorted_head");
            let h = EventHeaders {
                repo: "CortexKit/Basal".into(),
                ..Default::default()
            };
            let make = |webhook_source: bool| {
                let mut keyed = input(if webhook_source { &webhook } else { &poll }, KEY, &h);
                keyed.identity.as_mut().unwrap().event_name = "github_pr_changed";
                keyed.event.item_kind = Some("pull_request");
                keyed.event.actor = &actors;
                if webhook_source {
                    keyed.envelope_context = crate::event_envelope::EnvelopeContext {
                        source: crate::event_envelope::EnvelopeSource::Webhook(Some(
                            "created".into(),
                        )),
                        comment: Some(
                            json!({"html_url":"https://github.com/cortexkit/basal/pull/13#issuecomment-1","user":{"login":"basal-alfonso[bot]"},"body":"The lantern is fixed.\nThe second line stays private.","created_at":"2026-10-11T00:31:00Z","updated_at":"2026-10-11T00:32:00Z"}),
                        ),
                        ci_run: None,
                    };
                }
                keyed
            };
            commit(&store, "a", &[make(webhook_first)]);
            let first = store.canonical_event_by_key(KEY).unwrap().unwrap();
            commit(&store, "a", &[make(!webhook_first)]);
            let after = store.canonical_event_by_key(KEY).unwrap().unwrap();
            assert_eq!(
                first.envelope_v2, after.envelope_v2,
                "losing insert cannot recompute envelope"
            );
            assert_eq!(first.digest_v2, after.digest_v2);
            assert_eq!(first.body, after.body);
            winners
                .push(serde_json::from_str::<Value>(after.envelope_v2.as_ref().unwrap()).unwrap());
        }
        let one = winners[0].as_object().unwrap();
        let two = winners[1].as_object().unwrap();
        assert_eq!(
            one.get("comment_excerpt"),
            Some(&json!("The lantern is fixed."))
        );
        assert_eq!(two.get("comment_excerpt"), Some(&Value::Null));
        assert_eq!(one["comment_created_at"], "2026-10-11T00:31:00Z");
        assert_eq!(one["comment_updated_at"], "2026-10-11T00:32:00Z");
        assert_eq!(two["comment_created_at"], Value::Null);
        assert_eq!(two["comment_updated_at"], Value::Null);
        assert!(one.keys().eq(two.keys()));
        let differences = one
            .keys()
            .filter(|key| one[*key] != two[*key])
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(
            differences.join(" "),
            "action comment_author comment_created_at comment_excerpt comment_updated_at comment_url"
        );
    }

    #[test]
    fn older_issue_envelope_without_comment_excerpt_is_served_byte_identical() {
        let store = store();
        subscription(&store, "a", "sorted_head");
        let item = json!({"number":7});
        let event_headers = headers("owner/repo");
        commit(&store, "a", &[input(&item, KEY, &event_headers)]);
        let historical = format!(
            concat!(
                r#"{{"action":"updated","actor_logins":null,"actor_unknown":{{"class":"unexpected","reason":"actor_source_unbound"}},"#,
                r#""author":null,"comment_author":"alice","comment_url":"https://github.com/owner/repo/issues/7#issuecomment-1","#,
                r#""event_key":"{}","kind":"issue","number":7,"observed_at":"1970-01-01T00:00:00.100Z","repo":"owner/repo","#,
                r#""state":null,"title":null,"updated_at":null,"url":"https://github.com/owner/repo/issues/7"}}"#,
            ),
            KEY
        );
        let digest = crate::jcs::sha256_hex(historical.as_bytes());
        assert_eq!(
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "UPDATE event_outbox SET envelope_v2=?1,digest_v2=?2 WHERE event_key=?3",
                        (&historical, &digest, KEY),
                    )
                })
                .unwrap(),
            1,
        );

        let served = store.drain_event_outbox_version(10, 2).unwrap();
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].envelope_v2.as_deref(), Some(historical.as_str()));
        assert_eq!(served[0].digest_v2.as_deref(), Some(digest.as_str()));
        let body: Value = serde_json::from_str(served[0].envelope_v2.as_ref().unwrap()).unwrap();
        assert_eq!(body["comment_author"], "alice");
        assert!(body.get("comment_excerpt").is_none());
        assert!(body.get("comment_created_at").is_none());
        assert!(body.get("comment_updated_at").is_none());
    }

    #[test]
    fn stored_ci_job_envelopes_include_workflow_name_from_webhooks_and_polls() {
        let webhook: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/event-envelope-v2/webhook_ci_job.json"
        ))
        .unwrap();
        let poll: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/event-envelope-v2/poll_ci_job.json"
        ))
        .unwrap();
        let cases = [
            (
                "webhook",
                &webhook,
                crate::event_envelope::EnvelopeSource::Webhook(Some("completed".into())),
                "Tests",
            ),
            (
                "poll",
                &poll,
                crate::event_envelope::EnvelopeSource::Poll,
                "Design gate",
            ),
        ];
        for (subscription_id, item, source, expected_workflow_name) in cases {
            let store = store();
            subscription(&store, subscription_id, "sorted_head");
            let event_headers = headers("owner/repo");
            let actor = ActorAttribution::NotEnriched;
            let mut keyed = input(item, KEY, &event_headers);
            keyed.event.item_kind = Some("ci_job");
            keyed.event.actor = &actor;
            let identity = keyed.identity.as_mut().unwrap();
            identity.event_name = "github_ci_job_completed";
            identity.change = Some("completed");
            keyed.envelope_context = crate::event_envelope::EnvelopeContext {
                source,
                comment: None,
                ci_run: None,
            };
            commit(&store, subscription_id, &[keyed]);

            let stored = store
                .canonical_event_by_key(KEY)
                .unwrap()
                .unwrap()
                .envelope_v2
                .unwrap();
            let envelope: Value = serde_json::from_str(&stored).unwrap();
            assert_eq!(envelope["workflow_name"], expected_workflow_name);
            assert!(stored.contains(&format!(r#""workflow_name":"{expected_workflow_name}""#)));
        }
    }

    #[test]
    fn polled_envelope_keeps_first_observation_time() {
        let store = store();
        subscription(&store, "a", "sorted_head");
        let item = json!({"number":7,"updated_at":"2026-10-24T01:00:00Z"});
        let event_headers = headers("owner/repo");
        let make = |observed_at_ms| {
            let mut keyed = input(&item, KEY, &event_headers);
            keyed.event.observed_at_ms = observed_at_ms;
            keyed
        };
        commit(&store, "a", &[make(1_000_000_000_123)]);
        let first = store.canonical_event_by_key(KEY).unwrap().unwrap();
        let body: Value = serde_json::from_str(first.envelope_v2.as_ref().unwrap()).unwrap();
        assert_eq!(
            body["observed_at"], "2001-09-09T01:46:40.123Z",
            "poll insertion must use the event's injected observation time"
        );
        assert_eq!(first.body, serde_json::to_string(&item).unwrap());
        store.mark_event_published(KEY, now_ms()).unwrap();
        store
            .mark_event_version_published(KEY, 2, now_ms())
            .unwrap();
        commit(&store, "a", &[make(1_000_086_400_123)]);
        let after = store.canonical_event_by_key(KEY).unwrap().unwrap();
        assert_eq!(after.envelope_v2, first.envelope_v2);
        assert_eq!(after.digest_v2, first.digest_v2);
        assert_eq!(after.body, first.body);
        assert_eq!(after.digest, first.digest);
    }

    #[test]
    fn normalized_notices_stored_before_observed_at_keep_their_bytes_and_digests() {
        for event_name in [
            crate::event_key::GITHUB_PR_REVIEW_SUBMITTED,
            crate::event_key::GITHUB_PR_REVIEW_COMMENT_CREATED,
            crate::event_key::GITHUB_PR_DEQUEUED,
        ] {
            let store = store();
            subscription(&store, "a", "sorted_head");
            let item = json!({"pr":7,"repo":"owner/repo"});
            let event_headers = headers("owner/repo");
            let make = |observed_at_ms| {
                let mut keyed = input(&item, KEY, &event_headers);
                keyed.event.observed_at_ms = observed_at_ms;
                keyed.identity.as_mut().unwrap().event_name = event_name;
                keyed
            };
            commit(&store, "a", &[make(1_000_000_000_123)]);
            let inserted = store.canonical_event_by_key(KEY).unwrap().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&inserted.body).unwrap()["observed_at"],
                "2001-09-09T01:46:40.123Z"
            );
            // Model a snapshot stored before observation timestamps were added.
            let old_body = "{\"repo\":\"owner/repo\",\"pr\":7}";
            let old_digest = hex::encode(sha2::Sha256::digest(old_body.as_bytes()));
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "UPDATE event_outbox SET body_v1=?1,digest_v1=?2 WHERE event_key=?3",
                        (old_body, &old_digest, KEY),
                    )
                })
                .unwrap();
            commit(&store, "a", &[make(1_000_086_400_123)]);
            grant(
                &store,
                "consume-a",
                "consumer",
                "a",
                "direct",
                "[\"list_issues\"]",
                None,
            );
            let EventLookupOutcome::Found(served) = store
                .event_by_key_version(
                    KEY,
                    EventReader::Consumer {
                        principal: "consumer",
                    },
                    now_ms(),
                    1,
                )
                .unwrap()
            else {
                panic!("old normalized notice must remain visible");
            };
            assert_eq!(served.body, old_body);
            assert_eq!(served.digest, old_digest);
            assert_eq!(served.event_key, inserted.event_key);
            assert!(served.envelope_v2.is_none());
        }
    }

    #[test]
    fn older_stored_ci_run_envelope_is_served_byte_identical() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        let item = json!({"id":7,"run_attempt":1,"status":"completed","conclusion":"success",
            "updated_at":"2026-10-15T23:52:00Z"});
        let event_headers = headers("owner/repo");
        let make = || {
            let mut keyed = input(&item, KEY, &event_headers);
            keyed.event.item_kind = Some("ci_run");
            keyed.identity.as_mut().unwrap().event_name = "github_ci_run_completed";
            keyed
        };
        commit(&store, "a", &[make()]);
        let inserted = store.canonical_event_by_key(KEY).unwrap().unwrap();
        let new_envelope: Value =
            serde_json::from_str(inserted.envelope_v2.as_ref().unwrap()).unwrap();
        assert_eq!(new_envelope["completed_at"], "2026-10-15T23:52:00Z");
        assert_eq!(new_envelope["observed_at"], "1970-01-01T00:00:00.100Z");
        assert_eq!(inserted.body, serde_json::to_string(&item).unwrap());

        // Older ci_run envelopes lack observed_at and have no completion time.
        // Rebuilding them on read would fill those fields and change the bytes;
        // fetching must return the stored bytes and digests instead.
        let old_envelope = String::from_utf8(
            crate::jcs::canonicalize_exact_integers(&json!({
                "event_key":KEY,"kind":"ci_run","repo":"owner/repo","action":"updated",
                "actor_logins":null,"actor_unknown":null,"id":7,"name":null,
                "conclusion":"success","status":"completed","head_branch":null,"head_sha":null,
                "url":null,"run_id":7,"run_attempt":1,"completed_at":null
            }))
            .unwrap(),
        )
        .unwrap();
        let old_digest = hex::encode(sha2::Sha256::digest(old_envelope.as_bytes()));
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE event_outbox SET envelope_v2=?1,digest_v2=?2 WHERE event_key=?3",
                    (&old_envelope, &old_digest, KEY),
                )
            })
            .unwrap();
        commit(&store, "a", &[make()]);
        grant(
            &store,
            "consume-a",
            "consumer",
            "a",
            "direct",
            "[\"list_issues\"]",
            None,
        );
        let EventLookupOutcome::Found(served) = store
            .event_by_key_version(
                KEY,
                EventReader::Consumer {
                    principal: "consumer",
                },
                now_ms(),
                2,
            )
            .unwrap()
        else {
            panic!("stored CI run must remain visible");
        };
        assert_eq!(served.envelope_v2.as_deref(), Some(old_envelope.as_str()));
        assert!(
            serde_json::from_str::<Value>(served.envelope_v2.as_ref().unwrap())
                .unwrap()
                .get("observed_at")
                .is_none()
        );
        assert_eq!(served.digest_v2.as_deref(), Some(old_digest.as_str()));
        assert_eq!(served.body, inserted.body);
        assert_eq!(served.digest, inserted.digest);
        assert_eq!(served.event_key, inserted.event_key);
    }

    #[test]
    fn ci_envelopes_stored_before_run_attribution_are_served_byte_identical() {
        let cases = [
            (
                "webhook_run",
                "ci_runs",
                "ci_run",
                "github_ci_run_completed",
                serde_json::from_str::<Value>(include_str!(
                    "../../tests/fixtures/event-envelope-v2/webhook_ci_run.json"
                ))
                .unwrap(),
            ),
            (
                "webhook_job",
                "ci_runs",
                "ci_job",
                "github_ci_job_completed",
                serde_json::from_str::<Value>(include_str!(
                    "../../tests/fixtures/event-envelope-v2/webhook_ci_job.json"
                ))
                .unwrap(),
            ),
        ];
        for (subscription_id, cursor_kind, item_kind, event_name, item) in cases {
            let store = store();
            subscription(&store, subscription_id, cursor_kind);
            let event_headers = headers("project-ci");
            let make = || {
                let mut keyed = input(&item, KEY, &event_headers);
                keyed.event.item_kind = Some(item_kind);
                let identity = keyed.identity.as_mut().unwrap();
                identity.event_name = event_name;
                keyed.envelope_context = crate::event_envelope::EnvelopeContext {
                    source: crate::event_envelope::EnvelopeSource::Webhook(Some(
                        "completed".into(),
                    )),
                    comment: None,
                    ci_run: Some(crate::event_envelope::CiRunAttribution {
                        actor: Some("octo-lantern".into()),
                        triggering_actor: Some("ualtinok".into()),
                        event: Some("push".into()),
                        head_repo_is_fork: Some(false),
                        run_created_at: Some("2026-10-11T00:06:14Z".into()),
                    }),
                };
                keyed
            };
            commit(&store, subscription_id, &[make()]);
            let inserted = store.canonical_event_by_key(KEY).unwrap().unwrap();
            let mut older: Value =
                serde_json::from_str(inserted.envelope_v2.as_ref().unwrap()).unwrap();
            assert_eq!(
                older["actor"], "octo-lantern",
                "a new {item_kind} envelope carries the run values"
            );
            // Rebuild the envelope an older binary, before run attribution,
            // workflow identity, job execution fields and CI times, would have stored.
            for field in [
                "actor",
                "triggering_actor",
                "event",
                "head_repo_is_fork",
                "workflow_id",
                "workflow_path",
                "runner_name",
                "steps_run",
                "created_at",
                "run_started_at",
                "started_at",
                "run_created_at",
            ] {
                older.as_object_mut().unwrap().remove(field);
            }
            let older = String::from_utf8(crate::jcs::canonicalize_exact_integers(&older).unwrap())
                .unwrap();
            let older_digest = hex::encode(sha2::Sha256::digest(older.as_bytes()));
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "UPDATE event_outbox SET envelope_v2=?1,digest_v2=?2 WHERE event_key=?3",
                        (&older, &older_digest, KEY),
                    )
                })
                .unwrap();
            // A second copy arrives with run values, workflow identity and job
            // execution fields; the stored envelope is not rewritten.
            commit(&store, subscription_id, &[make()]);
            grant(
                &store,
                &format!("consume-{subscription_id}"),
                "consumer",
                subscription_id,
                "direct",
                "[\"list_issues\"]",
                None,
            );
            let EventLookupOutcome::Found(served) = store
                .event_by_key_version(
                    KEY,
                    EventReader::Consumer {
                        principal: "consumer",
                    },
                    now_ms(),
                    2,
                )
                .unwrap()
            else {
                panic!("stored {item_kind} must remain visible");
            };
            assert_eq!(
                served.envelope_v2.as_deref(),
                Some(older.as_str()),
                "an older {item_kind} envelope must be served byte-identical"
            );
            assert_eq!(served.digest_v2.as_deref(), Some(older_digest.as_str()));
            assert_eq!(served.body, inserted.body);
            assert_eq!(served.digest, inserted.digest);
        }
    }

    #[test]
    fn migration_47_forward_rollback_and_reforward_without_backfill() {
        let scratch = crate::test_scratch::Scratch::database("envelope-migration");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let inner = open_sqlite(&descriptor).unwrap();
        let prior = &MIGRATIONS[..24];
        // Stop at migration 47, the version this test exercises.
        let through_47 = &MIGRATIONS[..=MIGRATIONS.iter().position(|m| m.version == 47).unwrap()];
        assert_eq!(inner.migrate("plexus", prior).unwrap().recorded, 46);
        const LEGACY_INSERT: &str =
            "INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms)
            VALUES ('legacy','legacy','github_issue_changed',101,'owner/repo',1)";
        inner
            .with_conn_fenced(|conn| conn.execute_batch(LEGACY_INSERT))
            .unwrap();
        let forward = inner.migrate("plexus", through_47).unwrap();
        assert_eq!((forward.applied, forward.recorded), (1, 47));
        inner.with_conn_fenced(|conn| {
            let row: (Option<String>, Option<String>, Option<i64>) = conn.query_row(
                "SELECT envelope_v2,digest_v2,published_v2_at_ms FROM event_outbox WHERE event_key='legacy'", [],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            assert_eq!(row, (None,None,None), "migration must not backfill v2");
            conn.execute_batch("INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms,envelope_v2,digest_v2,published_v2_at_ms)
                VALUES ('new','new','github_issue_changed',101,'owner/repo',1,'{}','digest',7)")
        }).unwrap();
        drop(inner);
        let older = open_sqlite(&descriptor).unwrap();
        let rollback = older.migrate("plexus", prior).unwrap();
        assert!(rollback.store_ahead());
        assert_eq!(rollback.applied, 0);
        older.with_conn_fenced(|conn| {
            conn.execute("UPDATE event_outbox SET published_at_ms=5 WHERE event_key='new'", [])?;
            conn.execute_batch("INSERT INTO event_outbox(event_key,event_id,event_name,repo_id,repo,created_at_ms)
                VALUES ('rollback','rollback','github_issue_changed',101,'owner/repo',1)")
        }).unwrap();
        drop(older);
        let newer = open_sqlite(&descriptor).unwrap();
        assert_eq!(newer.migrate("plexus", through_47).unwrap().applied, 0);
        newer.with_conn(|conn| {
            let row: (String, String, i64, i64) = conn.query_row(
                "SELECT envelope_v2,digest_v2,published_v2_at_ms,published_at_ms FROM event_outbox WHERE event_key='new'", [],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
            assert_eq!(row, ("{}".into(),"digest".into(),7,5));
            assert_eq!(conn.query_row("SELECT count(*) FROM event_outbox WHERE envelope_v2 IS NULL", [], |r| r.get::<_,i64>(0))?, 2);
            Ok(())
        }).unwrap();
    }

    #[test]
    fn unpublished_marker_protects_forty_day_row_and_writes_no_gap() {
        let store = store();
        old_row(&store, "ci_runs", 10000000, None);
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            0
        );
        assert_eq!(count(&store, "trigger_events"), 1);
    }

    #[test]
    fn body_floor_starts_at_later_publication_not_insert() {
        let store = store();
        old_row(&store, "ci_runs", 10000000, Some(6 * AUDIT_MILLIS_PER_DAY));
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            0
        );
        assert!(store.canonical_event_by_key(KEY).unwrap().is_some());
    }

    #[test]
    fn existence_check_agrees_with_the_full_lookup() {
        let store = store();
        assert!(!store.canonical_event_exists(KEY).unwrap());
        old_row(&store, "ci_runs", 10000000, None);
        assert!(store.canonical_event_by_key(KEY).unwrap().is_some());
        assert!(store.canonical_event_exists(KEY).unwrap());
        assert!(!store.canonical_event_exists("missing-key").unwrap());
    }

    #[test]
    fn trigger_event_detail_key_lookup_is_optional_and_indexed() {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        commit(
            &store,
            "a",
            &[input(&json!({"number": 7}), KEY, &headers("p"))],
        );
        let event = store.canonical_event_by_key(KEY).unwrap().unwrap();
        assert_eq!(
            store
                .event_key_for_trigger_event(&event.event_id)
                .unwrap()
                .as_deref(),
            Some(KEY)
        );
        assert_eq!(store.event_key_for_trigger_event("missing").unwrap(), None);
        store
            .insert_event("direct", "a", "a", "legacy", &json!({"legacy":true}), 1)
            .unwrap();
        let legacy = store
            .list_events("direct", None, None)
            .unwrap()
            .into_iter()
            .find(|row| row.vendor_event_id.as_deref() == Some("legacy"))
            .unwrap();
        assert_eq!(
            store.event_key_for_trigger_event(&legacy.event_id).unwrap(),
            None
        );
        let plan = store
            .inner
            .with_read(|conn| {
                let mut query =
                    conn.prepare(&format!("EXPLAIN QUERY PLAN {KEY_FOR_TRIGGER_EVENT}"))?;
                let rows = query
                    .query_map([&event.event_id], |row| row.get::<_, String>(3))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows.join("; "))
            })
            .unwrap();
        println!("trigger event detail key: {plan}");
        assert!(
            plan.contains("SEARCH event_outbox USING INDEX"),
            "lookup must use the unique event_id index: {plan}"
        );
        assert!(
            !plan.contains("SCAN"),
            "lookup must not scan the outbox: {plan}"
        );
    }

    #[test]
    fn ordered_timestamp_retains_full_window_and_boundary() {
        // Fixed vendor timestamps witness the full one-hour lookback. Deriving
        // these from the retention constant would let a shortened window pass.
        for activity in [10_000_000, 6_400_000] {
            let store = store();
            old_row(
                &store,
                "ordered_timestamp",
                activity,
                Some(8 * AUDIT_MILLIS_PER_DAY),
            );
            assert_eq!(
                store
                    .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                    .unwrap(),
                0
            );
        }
        let store = store();
        old_row(
            &store,
            "ordered_timestamp",
            6_399_999,
            Some(8 * AUDIT_MILLIS_PER_DAY),
        );
        assert_eq!(
            store
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            1
        );
    }

    #[test]
    fn sorted_head_retains_full_replay_window_and_boundary() {
        for activity in [10_000_000, 9_999_999, 9_940_000] {
            let store = store();
            old_row(
                &store,
                "sorted_head",
                activity,
                Some(8 * AUDIT_MILLIS_PER_DAY),
            );
            assert_eq!(
                store
                    .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                    .unwrap(),
                0
            );
        }
        let store2 = self::store();
        old_row(
            &store2,
            "sorted_head",
            9_939_999,
            Some(8 * AUDIT_MILLIS_PER_DAY),
        );
        assert_eq!(
            store2
                .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                .unwrap(),
            1
        );
    }

    macro_rules! non_watermark_test {
        ($name:ident, $kind:literal) => {
            #[test]
            fn $name() {
                let store = store();
                old_row(&store, $kind, 10000001, Some(8 * AUDIT_MILLIS_PER_DAY));
                assert_eq!(
                    store
                        .prune("direct", "a", 30 * AUDIT_MILLIS_PER_DAY, 0)
                        .unwrap(),
                    1
                );
                assert_eq!(count(&store, "trigger_events"), 0);
            }
        };
    }
    non_watermark_test!(sync_token_has_no_watermark_protection, "sync_token");
    non_watermark_test!(snapshot_diff_has_no_watermark_protection, "snapshot_diff");
    non_watermark_test!(scalar_diff_has_no_watermark_protection, "scalar_diff");
    non_watermark_test!(probe_has_no_watermark_protection, "probe");
    non_watermark_test!(ci_runs_has_no_watermark_protection, "ci_runs");

    #[test]
    fn unsubscribe_and_delete_connection_remove_and_count_pending_markers() {
        let store = store();
        subscription(&store, "a", "probe");
        let h = headers("p");
        let body = json!({"number": 7});
        commit(&store, "a", &[input(&body, KEY, &h)]);
        assert!(!store.unsubscribe("intruder", "a").unwrap());
        assert_eq!(count(&store, "event_outbox"), 1);
        assert!(store.unsubscribe("direct", "a").unwrap());
        assert_eq!(count(&store, "event_outbox"), 0);
        assert_eq!(
            store.event_outbox_health().unwrap().dropped_on_unsubscribe,
            1
        );
        subscription(&store, "a", "ci_runs");
        bulk_ci(&store, 4, AUDIT_MILLIS_PER_DAY, 0);
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE event_outbox SET published_at_ms=NULL WHERE event_id != 'row-0000'",
                    [],
                )
                .map(|_| ())
            })
            .unwrap();
        store
            .insert_connection("direct", "a", "github_actions", "active", &json!({}))
            .unwrap();
        let DeleteConnectionOutcome::WouldDelete { rows, .. } =
            store.delete_connection("direct", "a", false).unwrap()
        else {
            panic!("dry run");
        };
        assert_eq!(
            rows.iter()
                .find(|(name, _)| *name == "event_outbox")
                .unwrap()
                .1,
            4
        );
        assert_eq!(store.event_outbox_health().unwrap().dropped_on_delete, 0);
        assert!(matches!(
            store.delete_connection("direct", "a", true).unwrap(),
            DeleteConnectionOutcome::Deleted { .. }
        ));
        assert_eq!(count(&store, "event_outbox"), 0);
        assert_eq!(store.event_outbox_health().unwrap().dropped_on_delete, 3);
        assert!(store.drain_event_outbox(10).unwrap().is_empty());
    }

    #[test]
    fn quota_admission_fences_reservations_and_trailing_hour_limit() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        // The active watch's uncached owner/repo leaves one of the 600 hourly
        // requests available for resolving its id, rather than for CI polling.
        for _ in 0..74 {
            assert!(matches!(
                store
                    .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, 10000000)
                    .unwrap(),
                QuotaAdmission::Reserved { requests: 8, .. }
            ));
        }
        assert_eq!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, 10000000)
                .unwrap(),
            QuotaAdmission::Deferred {
                retry_at_ms: 13_600_001
            }
        );
        for _ in 0..8 {
            assert!(matches!(
                store
                    .reserve_github_actions_quota(
                        "direct",
                        "a",
                        QuotaRequest::GetRepository,
                        10000000
                    )
                    .unwrap(),
                QuotaAdmission::Reserved { requests: 1, .. }
            ));
        }
        assert_eq!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::GetRepository, 10000000)
                .unwrap(),
            QuotaAdmission::Deferred {
                retry_at_ms: 13_600_001
            }
        );
        assert_eq!(count(&store, "github_actions_quota"), 82);
        assert_eq!(
            store
                .reserve_github_actions_quota(
                    "intruder",
                    "a",
                    QuotaRequest::GetRepository,
                    10000001
                )
                .unwrap(),
            QuotaAdmission::Inactive
        );
        assert!(matches!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, 13_600_001)
                .unwrap(),
            QuotaAdmission::Reserved { .. }
        ));
        assert_eq!(count(&store, "github_actions_quota"), 1);
    }

    #[test]
    fn quota_deferral_waits_until_enough_mixed_reservations_expire() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        let now = 10_000_000;
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO github_actions_quota VALUES ('first-eight', ?1, 8)",
                    [now - 500],
                )?;
                for id in 0..8 {
                    conn.execute(
                        "INSERT INTO github_actions_quota VALUES (?1, ?2, 1)",
                        (format!("single-{id}"), now - 400 + id),
                    )?;
                }
                for id in 0..73 {
                    conn.execute(
                        "INSERT INTO github_actions_quota VALUES (?1, ?2, 8)",
                        (format!("cycle-{id}"), now),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let retry_at = now - 400 + QUOTA_WINDOW_MS + 1;
        assert_eq!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, now)
                .unwrap(),
            QuotaAdmission::Deferred {
                retry_at_ms: retry_at
            },
            "one eight-unit expiry is not enough under the repository allowance"
        );
        assert!(matches!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, retry_at - 1)
                .unwrap(),
            QuotaAdmission::Deferred { .. }
        ));
        assert!(matches!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, retry_at)
                .unwrap(),
            QuotaAdmission::Reserved { requests: 8, .. }
        ));
    }

    #[test]
    fn quota_counts_each_watched_repository_once_and_prunes_unwatched_cache_rows() {
        let store = store();
        subscription(&store, "a", "ci_runs");
        subscription(&store, "b", "ci_runs");
        // Both active watches and the cache name the same owner/repo, counted
        // once, leaving 599 of the 600 hourly requests to CI polling. Seven
        // more cached names belong to repositories nothing watches any more;
        // they must neither shrink that share nor stay cached.
        store
            .record_repo_id_resolution("owner/repo", Some(101), 1)
            .unwrap();
        for i in 0..7 {
            store
                .record_repo_id_resolution(&format!("owner/new{i}"), None, 1)
                .unwrap();
        }
        // 590 requests used: one more cycle fits under 599, but would not fit
        // under the 592 left if the seven stale names were still counted.
        store
            .inner
            .with_conn_fenced(|conn| {
                for i in 0..73 {
                    conn.execute(
                        "INSERT INTO github_actions_quota VALUES (?1, 10000000, 8)",
                        [format!("seed{i}")],
                    )?;
                }
                for i in 0..6 {
                    conn.execute(
                        "INSERT INTO github_actions_quota VALUES (?1, 10000000, 1)",
                        [format!("lookup{i}")],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        assert!(
            matches!(
                store
                    .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, 10000000)
                    .unwrap(),
                QuotaAdmission::Reserved { requests: 8, .. }
            ),
            "590 used must leave room for one more cycle under 599"
        );
        assert_eq!(
            count(&store, "github_repo_id_cache"),
            8,
            "quota admission must not garbage-collect unrelated cache rows"
        );
        store
            .prune_all_events(EVENT_BODY_FLOOR_MS, 100, 10000000)
            .unwrap();
        assert_eq!(
            count(&store, "github_repo_id_cache"),
            1,
            "unwatched cache rows must be pruned"
        );
        assert_eq!(
            store
                .repo_id_cache("owner/repo")
                .unwrap()
                .and_then(|entry| entry.repo_id),
            Some(101),
            "the watched repository keeps its recorded identity"
        );
        assert_eq!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::CiCycle, 10000000)
                .unwrap(),
            QuotaAdmission::Deferred {
                retry_at_ms: 13_600_001
            },
            "598 used: another cycle would pass the 599 left to CI polling"
        );
        assert!(matches!(
            store
                .reserve_github_actions_quota("direct", "a", QuotaRequest::GetRepository, 10000000)
                .unwrap(),
            QuotaAdmission::Reserved { .. }
        ));
    }

    #[test]
    fn repo_resolution_claims_are_shared_hourly_and_refresh_daily() {
        // Use literal clock advances, not the implementation's constants, to
        // detect changes to the one-hour retry and one-day successful-refresh
        // intervals, shared by all watches for the same repository name.
        let store = store();
        for id in ["a", "b", "c"] {
            subscription(&store, id, "probe");
        }
        let now = 10000000;
        assert!(matches!(
            store
                .reserve_repo_id_resolution("direct", "a", "OWNER/Repo", now)
                .unwrap(),
            RepoResolutionAdmission::Reserved {
                cached_repo_id: None,
                ..
            }
        ));
        for id in ["b", "c"] {
            assert_eq!(
                store
                    .reserve_repo_id_resolution("direct", id, "owner/repo", now)
                    .unwrap(),
                RepoResolutionAdmission::NotDue
            );
        }
        store
            .record_repo_id_resolution("owner/repo", None, now)
            .unwrap();
        assert_eq!(
            store
                .reserve_repo_id_resolution("direct", "a", "owner/repo", now + 3_600_000 - 1)
                .unwrap(),
            RepoResolutionAdmission::NotDue
        );
        assert!(matches!(
            store
                .reserve_repo_id_resolution("direct", "a", "owner/repo", now + 3_600_000)
                .unwrap(),
            RepoResolutionAdmission::Reserved { .. }
        ));
        store
            .record_repo_id_resolution("owner/repo", Some(101), now + 3_600_000)
            .unwrap();
        assert_eq!(
            store
                .reserve_repo_id_resolution("direct", "b", "Owner/Repo", now + 86_400_000)
                .unwrap(),
            RepoResolutionAdmission::NotDue
        );
        assert!(matches!(
            store
                .reserve_repo_id_resolution("direct", "b", "Owner/Repo", now + 90_000_000)
                .unwrap(),
            RepoResolutionAdmission::Reserved {
                cached_repo_id: Some(101),
                ..
            }
        ));
        let cache = store.repo_id_cache("OWNER/REPO").unwrap().unwrap();
        assert_eq!(cache.repo, "owner/repo");
        assert_eq!(cache.repo_id, Some(101));
        store
            .record_repo_id_resolution("owner/repo", None, now + 90_000_000)
            .unwrap();
        assert_eq!(
            store.repo_id_cache("owner/repo").unwrap().unwrap().repo_id,
            Some(101)
        );
    }

    /// A watch that went inactive before its repository claim is reported as
    /// such, not as a store error, and claims nothing: no attempt stamp and no
    /// quota debit.
    #[test]
    fn repo_resolution_for_an_inactive_watch_claims_nothing() {
        let store = store();
        subscription(&store, "a", "probe");
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE trigger_subscriptions SET status='suspended'", [])
            })
            .unwrap();
        for id in ["a", "missing"] {
            assert_eq!(
                store
                    .reserve_repo_id_resolution("direct", id, "owner/repo", 10000000)
                    .expect("an inactive watch is not a store failure"),
                RepoResolutionAdmission::Inactive
            );
        }
        assert!(store.repo_id_cache("owner/repo").unwrap().is_none());
        let debits: i64 = store
            .inner
            .with_read(|conn| {
                conn.query_row("SELECT COUNT(*) FROM github_actions_quota", [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        assert_eq!(debits, 0, "an inactive watch must not spend quota");
    }

    #[test]
    fn deferred_identity_read_does_not_claim_an_hour_or_change_cache() {
        let store = store();
        subscription(&store, "a", "probe");
        store
            .inner
            .with_conn_fenced(|conn| {
                for i in 0..300 {
                    conn.execute(
                        "INSERT INTO github_actions_quota VALUES (?1, 10000000, 8)",
                        [format!("seed{i}")],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .reserve_repo_id_resolution("direct", "a", "owner/repo", 10000000)
                .unwrap(),
            RepoResolutionAdmission::Deferred
        );
        assert!(store.repo_id_cache("owner/repo").unwrap().is_none());
        assert!(matches!(
            store
                .reserve_repo_id_resolution("direct", "a", "owner/repo", 13_600_001)
                .unwrap(),
            RepoResolutionAdmission::Reserved { .. }
        ));
    }

    #[test]
    fn migrations_preserve_rows_admit_ci_runs_and_are_idempotent() {
        let scratch = crate::test_scratch::Scratch::database("event-migrations");
        let descriptor =
            crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
        let inner = open_sqlite(&descriptor).unwrap();
        let boundary = MIGRATIONS.iter().position(|m| m.version == 44).unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        const CI_INSERT: &str = "INSERT INTO trigger_subscriptions
            (subscription_id, principal, connection_id, action, cadence_s, cursor_kind, schema_hash, status, created_at_ms)
            VALUES ('ci', 'direct', 'a', 'list_workflow_runs', 300, 'ci_runs', 'hash', 'active', 1)";
        inner.with_conn_fenced(|conn| {
            assert!(conn.execute(CI_INSERT, []).is_err(), "old CHECK must refuse ci_runs");
            conn.execute_batch("INSERT INTO trigger_subscriptions
                (subscription_id, principal, connection_id, action, cadence_s, cursor_kind, cursor_state, schema_hash, status, created_at_ms, project_id, project_source, deliver_to, actor_source_json)
                VALUES ('old','direct','a','list_issues',300,'ordered_timestamp','{\"watermark_ms\":9}','hash','suspended',1,'project','entorhinal','agent','{\"action\":\"comments\"}');
                INSERT INTO trigger_events(event_id, principal, connection_id, subscription_id, vendor_event_id, payload_hash, payload, kind, observed_at_ms, created_at_ms)
                VALUES ('old-event','direct','a','old','7','hash','{\"number\":7}','event',2,3);")
        }).unwrap();
        let old: Vec<rusqlite::types::Value> = inner
            .with_conn(|conn| {
                conn.query_row("SELECT * FROM trigger_subscriptions", [], |r| {
                    (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
                })
            })
            .unwrap();
        drop(inner);
        let store = PlexusStore::open(&descriptor).unwrap();
        store.inner.with_conn_fenced(|conn| {
            let after: Vec<rusqlite::types::Value> = conn.query_row("SELECT * FROM trigger_subscriptions", [], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect())?;
            assert_eq!(old[..], after[..old.len()], "CHECK rebuild must preserve every column; later migrations may append columns");
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM trigger_events WHERE event_key IS NULL AND delivery_id IS NULL AND payload='{\"number\":7}'", [], |r| r.get::<_, i64>(0))?, 1);
            assert_eq!(conn.execute(CI_INSERT, [])?, 1, "new CHECK must admit ci_runs");
            assert!(conn.execute("UPDATE trigger_subscriptions SET project_id=NULL WHERE subscription_id='old'", []).is_err(), "project provenance trigger must survive rebuild");
            Ok(())
        }).unwrap();
        assert_eq!(count(&store, "event_outbox"), 0);
        assert!(store.drain_event_outbox(10).unwrap().is_empty());
        let versions = count(&store, "cortexkit_schema_version");
        drop(store);
        let store = PlexusStore::open(&descriptor).unwrap();
        assert_eq!(count(&store, "trigger_subscriptions"), 2);
        assert_eq!(count(&store, "trigger_events"), 1);
        assert_eq!(count(&store, "cortexkit_schema_version"), versions);
    }
}
