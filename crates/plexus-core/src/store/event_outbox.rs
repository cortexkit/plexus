//! Stores keyed event publication markers, repository ids and GitHub request
//! reservations; decides event visibility, retention and request quota admission.
//! Every write checks the single-writer lease epoch in a fenced transaction and
//! is refused if another process holds a newer lease. Send a GitHub request only
//! after its quota reservation commits, so a failed or competing reservation
//! cannot leave a sent request uncounted against the shared quota.

use super::*;

#[path = "event_outbox_publish_retry.rs"]
mod publish_retry;

const EVENT_BODY_FLOOR_MS: i64 = 7 * AUDIT_MILLIS_PER_DAY;
const QUOTA_WINDOW_MS: i64 = 3_600_000;
// Ordered timestamp polling can widen its lookback to one hour. Retention
// must preserve the full ceiling, not only the currently selected window.
pub(crate) const RETENTION_MAX_WINDOW_MS: i64 = 3_600_000;
/// Payloads in this vendor-time window are needed for sorted-head replay dedupe.
pub(crate) const SORTED_HEAD_REPLAY_WINDOW_MS: i64 = 60_000;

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
    /// The project on the label of the watch that brought the event.
    pub project: Option<String>,
    /// The projects that had the repository beside that one when the event was
    /// stored, sorted. A computer with an older version doesn't send the member,
    /// and ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_projects: Vec<String>,
    pub pr: Option<String>,
    pub branch: Option<String>,
    pub conclusion: Option<String>,
}

impl EventHeaders {
    /// Every project of the event, the one on the label first.
    pub fn projects(&self) -> impl Iterator<Item = &String> {
        self.project.iter().chain(&self.other_projects)
    }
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
    pub(super) fn published_column(self) -> &'static str {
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
    /// Only for [`EventReader::AgentFlow`] without `projects`: neither the
    /// Fonso's bot nor the flow's watch allows the read, so its projects
    /// decide. A key that doesn't exist gives this too. Otherwise only an
    /// existing event would make the caller look the projects up, and the
    /// response time would tell the two apart.
    ProjectsNeeded,
    /// The flow has a matching watch but GitHub's last public answer is stale.
    PublicCheckPending {
        repo: String,
        event_name: String,
    },
}

/// Module callers must first check an accepted route binding for the call's
/// channel and epoch: only `reserved:basal` may relay flow calls, and its route
/// must carry a flow scope. An agent-owned flow may read an event whose
/// repository name is bound to the agent's live, enabled bot, an item the flow
/// itself watches, and an event of which one of the agent's `projects` had the
/// repository when it was stored.
/// The repository-id cache decides none of these.
pub enum EventReader<'a> {
    Agent {
        agent_id: &'a str,
    },
    AgentFlow {
        agent_id: &'a str,
        flow_id: &'a str,
        /// `None` when the caller hasn't looked them up; see
        /// [`EventLookupOutcome::ProjectsNeeded`].
        projects: Option<&'a std::collections::BTreeSet<String>>,
    },
    Consumer {
        principal: &'a str,
    },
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
    // The text itself stays in the event's own row, which readers fall back to. A
    // marker keeps its own copy only when it differs, or once that row goes (see
    // `preserve_overlapping_markers`), because published digests must stay valid.
    conn.execute("INSERT INTO event_outbox
        (event_key, event_id, event_name, repo_id, change, repo, project, pr, branch, conclusion, created_at_ms, envelope_v2, digest_v2, body_v1, digest_v1, agent, other_projects)
         VALUES (?1, ?2, ?3, ?4, ?5, lower(?6), ?7, ?8, ?9, ?10, ?11, ?12, ?13,
            CASE WHEN EXISTS (SELECT 1 FROM trigger_events WHERE event_id=?2 AND payload=?14)
                THEN NULL ELSE ?14 END, ?15, ?16, ?17)
        ON CONFLICT(event_key) DO NOTHING", rusqlite::params![identity.event_key, event_id,
        identity.event_name, identity.repo_id, identity.change, h.repo, h.project, h.pr, h.branch, h.conclusion, now,
        envelope, envelope.map(|body| crate::jcs::sha256_hex(body.as_bytes())),body_v1,crate::jcs::sha256_hex(body_v1.as_bytes()), agent,
        watch_projects::to_column(&h.other_projects)])?;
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
    let mut statement = conn.prepare(&format!(
        "SELECT o.event_key,survivor.event_id,o.body_v1,o.digest_v1,
        CASE WHEN typeof(original.payload)='text' THEN original.payload ELSE NULL END,
        (o.hub_omitted_bodies&1)!=0
        FROM event_outbox o LEFT JOIN trigger_events original ON original.event_id=o.event_id
        JOIN trigger_events survivor ON survivor.event_id=(
            SELECT e.event_id FROM trigger_events e
            WHERE e.event_key=o.event_key
              AND (EXISTS (SELECT 1 FROM trigger_subscriptions s
                    WHERE s.subscription_id=e.subscription_id AND s.status='active')
                OR EXISTS (SELECT 1 FROM github_app_watches w
                    WHERE w.subscription_id=e.subscription_id))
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
        bool,
    );
    let rows: Vec<TransferRow> = statement
        .query_map(params, |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(statement);
    for (key, event_id, body, digest, original, omitted) in rows {
        // A marker without a text of its own uses the original row's. The hub
        // leaves out texts that are too long: their digest alone stays.
        let (body, digest) = if body.is_none() && !omitted {
            let original = original.filter(|body| !body.is_empty()).map(|body| {
                let digest = crate::jcs::sha256_hex(body.as_bytes());
                (body, digest)
            });
            match original {
                Some((body, found)) if digest.as_ref().is_none_or(|kept| *kept == found) => {
                    (Some(body), Some(found))
                }
                _ => (None, Some(String::new())),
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
    e.principal, e.connection_id, e.subscription_id, o.envelope_v2, o.digest_v2, o.published_v2_at_ms,o.digest_v1, o.agent, o.hub_omitted_bodies, o.other_projects
    FROM event_outbox o JOIN trigger_events e ON e.event_id = o.event_id";

// Select only metadata so denied lookups never read the stored body. Unknown
// and invisible keys should do the same lookup work; otherwise response time
// can reveal that an event exists.
const LOOKUP_METADATA: &str =
    "SELECT o.repo, e.principal, e.connection_id, e.subscription_id, o.project, o.event_name, o.other_projects
    FROM event_outbox o JOIN trigger_events e ON e.event_id = o.event_id
    WHERE o.event_key = ?1";

pub(super) const BINDING_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM github_repo_binding WHERE lower(repository) = lower(?1))";

const AGENT_EVENT_VISIBILITY_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM github_repo_binding b INDEXED BY idx_github_binding_lower_repo
    JOIN github_app_handle h ON h.app_handle_id = b.app_handle_id
    WHERE lower(b.repository) = lower(?1) AND h.agent_id = ?2 AND h.status = 'enabled')";

/// Whether the repository is bound to this Fonso's enabled GitHub bot.
pub(super) fn bot_covers(conn: &Connection, repo: &str, agent_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(AGENT_EVENT_VISIBILITY_SQL, (repo, agent_id), |row| {
        row.get(0)
    })
}

/// Whether a Fonso sees events of `event_projects`: one of its own among them is
/// enough. The answer of
/// `events_get` and the one about a repository's coverage both come from here,
/// so that a Fonso is never promised notices it then can't read.
///
/// `without_projects` says that something other than a project allows it, such
/// as the Fonso's bot. `None` means that its projects decide and the caller
/// hasn't looked them up.
pub(super) fn agent_sees<'a>(
    without_projects: bool,
    event_projects: impl IntoIterator<Item = &'a String>,
    projects: Option<&std::collections::BTreeSet<String>>,
) -> Option<bool> {
    if without_projects {
        return Some(true);
    }
    // A blank project is no project, so it matches nothing.
    projects.map(|projects| {
        event_projects
            .into_iter()
            .any(|project| !project.trim().is_empty() && projects.contains(project))
    })
}

const OUTSIDE_FLOW_EVENT_VISIBILITY_SQL: &str = "SELECT COUNT(*)>0, COALESCE(MAX(
    w.last_public_check_at_ms>?5 AND w.last_public_check_at_ms<=?4+300000),0)
    FROM github_outside_watches w JOIN trigger_subscriptions s ON s.subscription_id=w.subscription_id
    JOIN event_outbox o ON o.event_key=?1 JOIN trigger_events e ON e.event_id=o.event_id
    WHERE w.flow_id=?2 AND w.agent_id=?3 AND w.expires_at_ms>?4
      AND s.status='active' AND w.repository=lower(o.repo) AND w.repo_id=o.repo_id
      AND e.activity_at_ms>w.created_at_ms
      AND CASE o.event_name
        WHEN 'github_release_published' THEN w.kind='release'
         WHEN 'github_issue_changed' THEN w.kind='issue' AND w.number=COALESCE(
             o.hub_item_number,json_extract(o.envelope_v2,'$.number'), CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.number') END)
         WHEN 'github_pr_changed' THEN w.kind='pull_request' AND w.number=COALESCE(
             o.hub_item_number,json_extract(o.envelope_v2,'$.number'), CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.number') END)
        ELSE 0 END";

fn canonical_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CanonicalEvent> {
    let body: String = row.get::<_, Option<String>>(11)?.unwrap_or_default();
    let hub_omitted_bodies: i64 = row.get("hub_omitted_bodies")?;
    let digest = if body.is_empty() && hub_omitted_bodies & super::hub_events::OMITTED_V1 == 0 {
        String::new()
    } else {
        row.get::<_, Option<String>>(18)?
            .unwrap_or_else(|| crate::jcs::sha256_hex(body.as_bytes()))
    };
    let project: Option<String> = row.get(6)?;
    Ok(CanonicalEvent {
        event_key: row.get(0)?,
        event_id: row.get(1)?,
        event_name: row.get(2)?,
        repo_id: row.get(3)?,
        change: row.get(4)?,
        headers: EventHeaders {
            repo: row.get(5)?,
            other_projects: watch_projects::from_column(
                project.as_deref(),
                row.get("other_projects")?,
            ),
            project,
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
    /// event exists should use `existing_canonical_events`.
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

    /// [`Self::existing_canonical_events`] for one key.
    #[cfg(any(test, feature = "test-support"))]
    pub fn canonical_event_exists(&self, key: &str) -> Result<bool, StoreError> {
        Ok(!self.existing_canonical_events(vec![key.into()])?.is_empty())
    }

    /// Which of these keys `canonical_event_by_key` would find, without reading the
    /// bodies. The CI poller asks this for every page of up to 100 runs, and most of
    /// them are known. One read for all of them locks the store file once.
    pub fn existing_canonical_events(
        &self,
        keys: Vec<String>,
    ) -> Result<BTreeSet<String>, StoreError> {
        if keys.is_empty() {
            return Ok(BTreeSet::new());
        }
        self.inner.with_read(|conn| {
            let mut exists = conn.prepare(
                "SELECT EXISTS(SELECT 1 FROM event_outbox o
                 JOIN trigger_events e ON e.event_id = o.event_id
                 WHERE o.event_key = ?1)",
            )?;
            let mut found = BTreeSet::new();
            for key in keys {
                if exists.query_row([&key], |row| row.get(0))? {
                    found.insert(key);
                }
            }
            Ok(found)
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
                    r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?, r.get::<_, Option<String>>(6)?))
            }).optional()?;
            // Run the visibility query even for a missing key, using empty metadata.
            // Returning early would make missing keys faster than invisible ones,
            // revealing which events exist through response time.
            let (repo, owner, connection, subscription, project, event_name, others) = metadata.clone().unwrap_or_default();
            let mut public_check_pending = false;
            let visible = match reader {
                EventReader::Agent { agent_id } => bot_covers(conn, &repo, agent_id)?,
                EventReader::AgentFlow { agent_id, flow_id, projects } => {
                    let bot_bound = bot_covers(conn, &repo, agent_id)?;
                    let (matching_watch, fresh): (bool, bool) = conn.query_row(OUTSIDE_FLOW_EVENT_VISIBILITY_SQL,
                        (key, flow_id, agent_id, now, now.saturating_sub(crate::github_watch::HOUR_MS)),
                        |r| Ok((r.get(0)?, r.get(1)?)))?;
                    public_check_pending = matching_watch && !fresh;
                    let others = watch_projects::from_column(project.as_deref(), others);
                    match agent_sees(bot_bound || fresh, project.iter().chain(&others), projects) {
                        Some(visible) => visible,
                        // Outside watch events have no project of their own. If
                        // there is no project to check, only the public proof is missing.
                        None if public_check_pending && project.is_none() && others.is_empty() => false,
                        None => return Ok(EventLookupOutcome::ProjectsNeeded),
                    }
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
                    // Asked for every key, so that its time tells nothing either.
                    let by_label = github_app::label_admits(conn, &owner, principal, &event_name, now)?;
                    admitted || (by_label && connection == github_app::CONNECTION)
                }
            };
            if metadata.is_none() {
                return Ok(EventLookupOutcome::NotFound);
            }
            if !visible && !public_check_pending {
                return Ok(EventLookupOutcome::NotVisible);
            }
            let event = conn.query_row(&format!("{CANONICAL_SELECT} WHERE o.event_key = ?1"), [key], canonical_row)?;
            if !event.body_omitted(version) && ((version!=2 && event.digest.is_empty()) || (version==2 && (event.envelope_v2.is_none() || event.digest_v2.is_none()))) {
                return Ok(EventLookupOutcome::NotVisible);
            }
            if !visible {
                return Ok(EventLookupOutcome::PublicCheckPending { repo, event_name });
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

    /// The events of the notices that `waiting_notices_after` gives, with their
    /// bodies.
    #[cfg(any(test, feature = "test-support"))]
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

    #[cfg(any(test, feature = "test-support"))]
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
    #[cfg(any(test, feature = "test-support"))]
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
                AND json_extract(fixed_args,'$.owner') IS NOT NULL AND json_extract(fixed_args,'$.repo') IS NOT NULL)
                AND repo NOT IN (SELECT lower(repository) FROM github_app_watches)", [])?;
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
}

/// The rows whose notice of `version` still has to go out, beyond the position
/// `?2`, `?3`, and at most `?1` of them. `o` is the outbox row and `e` its event.
pub(super) fn waiting_notices(version: u8) -> String {
    let predicate = if version == 2 {
        "o.digest_v2 IS NOT NULL AND o.published_v2_at_ms IS NULL"
    } else {
        "o.published_at_ms IS NULL"
    };
    format!("FROM event_outbox o JOIN trigger_events e ON e.event_id = o.event_id WHERE o.hub_phase=2 AND {predicate} AND NOT EXISTS (SELECT 1 FROM event_outbox_failures f WHERE f.event_key=o.event_key AND f.version={version}) AND (o.created_at_ms,o.event_key)>(?2,?3) ORDER BY o.created_at_ms,o.event_key LIMIT ?1")
}

#[cfg(any(test, feature = "test-support"))]
fn pending_after_query(version: u8) -> String {
    let (columns, _) = CANONICAL_SELECT
        .split_once("FROM event_outbox o")
        .expect("the canonical columns come from the outbox");
    format!("{columns}, o.created_at_ms {}", waiting_notices(version))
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
        // An app's watch has no row among the subscriptions.
        let connection: Option<String> = conn
            .query_row(
                "SELECT connection_id FROM trigger_subscriptions
                    WHERE principal=?1 AND subscription_id=?2
                 UNION ALL SELECT ?3 FROM github_app_watches WHERE subscription_id=?2 LIMIT 1",
                (principal, subscription_id, github_app::CONNECTION),
                |row| row.get(0),
            )
            .optional()?;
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
    // A time later than now was written while the clock was fast. Such a request
    // counts for an hour from now, not until an hour after that time.
    conn.execute(
        "UPDATE github_actions_quota SET reserved_at_ms = ?1 WHERE reserved_at_ms > ?1",
        [now],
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

#[path = "event_outbox_repo_identity.rs"]
mod repo_identity;
pub(super) use repo_identity::record_repo_id_resolution_on_conn;
pub use repo_identity::{RepoIdCacheEntry, RepoIdUpdate, RepoResolutionAdmission};

#[cfg(test)]
#[path = "event_outbox_health_tests.rs"]
mod health_tests;

#[cfg(test)]
#[path = "event_outbox_hub_tests.rs"]
mod hub_tests;

#[cfg(test)]
#[path = "several_projects_tests.rs"]
mod several_projects_tests;

#[cfg(test)]
#[path = "event_outbox_tests.rs"]
mod tests;
