//! Durable exchange of immutable GitHub event snapshots between computers.

use super::{event_outbox, fleet_watches, new_id, watch_projects, PlexusStore, StoreError};
use event_outbox::{EventHeaders, KeyedEventIdentity};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

pub(super) const OMITTED_V1: i64 = 1;
pub(super) const OMITTED_V2: i64 = 2;

/// The v1 body of an outbox row `o` joined to its trigger event `e`, or NULL
/// when the exact published bytes are no longer available.
const STORED_BODY_V1: &str = "CASE WHEN o.digest_v1='' THEN NULL
    WHEN typeof(COALESCE(o.body_v1,e.payload))='text'
      THEN COALESCE(o.body_v1,e.payload) END";

const EVENT_COLUMNS: &str = "o.event_key,o.event_name,o.repo_id,o.change,o.repo,o.project,
    o.other_projects,o.pr,o.branch,o.conclusion,o.agent,o.digest_v1,o.envelope_v2,o.digest_v2,
    e.principal,e.connection_id,e.subscription_id,e.vendor_event_id,e.payload_hash,
    e.observed_at_ms,e.activity_at_ms,e.item_kind,e.actor_logins,e.actor_unknown_reason";

/// How long the hub's copy of an event may take to come back before the event is
/// sent again. A restored store can wait for a copy that this computer took
/// long ago: the hub remembers that, and doesn't deliver it twice.
const RETURN_BOUND_MS: i64 = 10 * 60_000;

/// The outbox through the index of the rows whose notice hasn't gone out. An
/// index for [`UNRETURNED`] alone would have to read the whole table once, and
/// that is gigabytes for somebody with many repositories.
const WITHOUT_NOTICE: &str = "event_outbox INDEXED BY idx_event_outbox_pending_v1";

/// Rows that the hub took before `?1` and never gave back. Their notice hasn't
/// gone out, because it waits for that. `?2` is now: a time that is later by more
/// than the bound was written with a wrong clock.
const UNRETURNED: &str = "published_at_ms IS NULL
    AND hub_phase=1 AND (COALESCE(hub_sent_at_ms,created_at_ms)<?1
        OR COALESCE(hub_sent_at_ms,created_at_ms)>?2+600000)
    AND EXISTS (SELECT 1 FROM trigger_events e WHERE e.event_id=event_outbox.event_id)";

const _: () = assert!(RETURN_BOUND_MS == 600_000);

/// Computers can run different versions during a rollout. Mark each new field
/// `#[serde(default)]` so newer consumers can read records from older publishers.
#[derive(Debug, Serialize, Deserialize)]
pub struct HubEvent {
    pub event_key: String,
    pub event_name: String,
    pub body_v1: Option<String>,
    pub body_v2: Option<String>,
    pub digest_v1: Option<String>,
    pub digest_v2: Option<String>,
    pub omitted_bodies: i64,
    item_number: Option<i64>,
    repo_id: i64,
    change: Option<String>,
    headers: EventHeaders,
    agent: Option<String>,
    principal: String,
    connection_id: String,
    subscription_id: String,
    vendor_event_id: String,
    payload_hash: String,
    observed_at_ms: i64,
    activity_at_ms: Option<i64>,
    item_kind: Option<String>,
    actor_logins: Option<String>,
    actor_unknown_reason: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubConsumeOutcome {
    Committed,
    InvalidIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubEventReplay {
    pub next: u64,
    pub through: u64,
}

impl HubEvent {
    pub fn omit_v1(&mut self) {
        // Outside-repository watches still need the exact item number when a
        // body cannot travel. Prefer v2, just as the local read path does.
        self.item_number = self.body_v2.iter().chain(&self.body_v1).find_map(|body| {
            serde_json::from_str::<serde_json::Value>(body).ok()?["number"].as_i64()
        });
        if self.body_v1.take().is_some() {
            self.omitted_bodies |= OMITTED_V1;
        }
    }

    pub fn omit_v2(&mut self) {
        if self.body_v2.take().is_some() {
            self.omitted_bodies |= OMITTED_V2;
        }
    }

    fn identity(&self) -> KeyedEventIdentity<'_> {
        KeyedEventIdentity {
            event_key: &self.event_key,
            event_name: &self.event_name,
            repo_id: self.repo_id,
            change: self.change.as_deref(),
            headers: &self.headers,
        }
    }
}

fn pending_event(row: &Row<'_>) -> rusqlite::Result<HubEvent> {
    let body_v1: Option<String> = row.get("body_v1")?;
    let body_v2: Option<String> = row.get("envelope_v2")?;
    let digest_v1 = row.get::<_, Option<String>>("digest_v1")?.or_else(|| {
        body_v1
            .as_ref()
            .map(|body| crate::jcs::sha256_hex(body.as_bytes()))
    });
    let project: Option<String> = row.get("project")?;
    Ok(HubEvent {
        event_key: row.get("event_key")?,
        event_name: row.get("event_name")?,
        body_v1,
        body_v2,
        digest_v1,
        digest_v2: row.get("digest_v2")?,
        omitted_bodies: 0,
        item_number: None,
        repo_id: row.get("repo_id")?,
        change: row.get("change")?,
        headers: EventHeaders {
            repo: row.get("repo")?,
            other_projects: watch_projects::from_column(
                project.as_deref(),
                row.get("other_projects")?,
            ),
            project,
            pr: row.get("pr")?,
            branch: row.get("branch")?,
            conclusion: row.get("conclusion")?,
        },
        agent: row.get("agent")?,
        principal: row.get("principal")?,
        connection_id: row.get("connection_id")?,
        subscription_id: row.get("subscription_id")?,
        vendor_event_id: row.get("vendor_event_id")?,
        payload_hash: row.get("payload_hash")?,
        observed_at_ms: row.get("observed_at_ms")?,
        activity_at_ms: row.get("activity_at_ms")?,
        item_kind: row.get("item_kind")?,
        actor_logins: row.get("actor_logins")?,
        actor_unknown_reason: row.get("actor_unknown_reason")?,
    })
}

/// What this computer's own binding changes about an event; `None` keeps the
/// value the event already has.
#[derive(Default)]
struct LocalAddress {
    agent: Option<String>,
    body_v2: Option<String>,
    digest_v2: Option<String>,
}

/// The computer that watches GitHub fills the agent header and
/// `author_is_agent_bot` from its own bindings, but a Fonso's bot is bound only
/// where that Fonso lives. Notices go to this computer's own Fonsos, so its
/// enabled binding for the repository decides both.
fn address_locally(
    conn: &Connection,
    identity: &KeyedEventIdentity<'_>,
    body_v1: Option<&str>,
    body_v2: Option<&str>,
) -> rusqlite::Result<LocalAddress> {
    let Some((agent, reference)) = event_outbox::agent_binding(conn, identity)? else {
        return Ok(LocalAddress::default());
    };
    let body_v2 = match body_v2 {
        Some(body) => crate::event_envelope::rebind_author(body, body_v1, &reference)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?,
        None => None,
    };
    Ok(LocalAddress {
        agent: Some(agent),
        digest_v2: body_v2
            .as_ref()
            .map(|body| crate::jcs::sha256_hex(body.as_bytes())),
        body_v2,
    })
}

/// SQLite has no unsigned integers. The sequence numbers of the hub's event stream count from
/// one, so they never come near the end of the signed ones.
fn column(sequence: u64) -> rusqlite::Result<i64> {
    i64::try_from(sequence)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn sequence(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| {
            u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
        })
        .transpose()
}

fn finish_hub_return(
    conn: &Connection,
    identity: &KeyedEventIdentity<'_>,
    unpublished: bool,
) -> rusqlite::Result<()> {
    // The binding can have changed since insertion, but a notice already sent
    // keeps the bytes it was sent with.
    let local = if unpublished {
        let (body_v1, body_v2) = conn.query_row(
            &format!(
                "SELECT {STORED_BODY_V1},o.envelope_v2 FROM event_outbox o
                      LEFT JOIN trigger_events e ON e.event_id=o.event_id WHERE o.event_key=?1"
            ),
            [identity.event_key],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                ))
            },
        )?;
        address_locally(conn, identity, body_v1.as_deref(), body_v2.as_deref())?
    } else {
        LocalAddress::default()
    };
    conn.execute(
        "UPDATE event_outbox SET hub_phase=2, agent=COALESCE(?2,agent),
            envelope_v2=COALESCE(?3,envelope_v2), digest_v2=COALESCE(?4,digest_v2)
         WHERE event_key=?1",
        params![
            identity.event_key,
            local.agent,
            local.body_v2,
            local.digest_v2
        ],
    )?;
    Ok(())
}

impl PlexusStore {
    /// Record the comparison before starting live delivery: live messages can
    /// advance the local sequence while a replay is still filling an older gap.
    pub fn prepare_hub_event_replay(
        &self,
        ack_floor: u64,
        stream_last: u64,
    ) -> Result<Option<HubEventReplay>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let current = conn.query_row(
                "SELECT consumed_sequence,replay_next,replay_through FROM hub_event_progress WHERE id=1",
                [],
                |row| Ok((sequence(row, 0)?.unwrap_or(0), sequence(row, 1)?, sequence(row, 2)?)),
            ).optional()?;
            let ack_floor = ack_floor.min(stream_last);
            let (last, next, through) = match current {
                Some((last, next, through)) if last <= stream_last && through.is_none_or(|through| through <= stream_last) => (last, next, through),
                // There is no baseline on upgrade or when the stream sequence
                // itself starts over. The durable consumer still owns delivery.
                _ => (ack_floor, None, None),
            };
            let replay = if last < ack_floor {
                Some(HubEventReplay { next: next.unwrap_or(last + 1), through: through.unwrap_or(0).max(ack_floor) })
            } else {
                next.zip(through).map(|(next, through)| HubEventReplay { next, through })
            };
            conn.execute(
                "INSERT INTO hub_event_progress VALUES(1,?1,?2,?3)
                 ON CONFLICT(id) DO UPDATE SET consumed_sequence=excluded.consumed_sequence,
                    replay_next=excluded.replay_next,replay_through=excluded.replay_through",
                params![column(last)?, replay.map(|r| column(r.next)).transpose()?,
                    replay.map(|r| column(r.through)).transpose()?],
            )?;
            Ok(replay)
        })
    }

    /// Advance only once every event through `through` was checked. A crash
    /// before this write can replay the page again without sending notices.
    pub fn advance_hub_event_replay(
        &self,
        replay: HubEventReplay,
        through: u64,
    ) -> Result<Option<HubEventReplay>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let next = if through >= replay.through {
                None
            } else {
                Some(HubEventReplay {
                    next: through + 1,
                    ..replay
                })
            };
            conn.execute(
                "UPDATE hub_event_progress SET consumed_sequence=max(consumed_sequence,?1),
                    replay_next=?2,replay_through=?3 WHERE id=1",
                params![
                    column(through)?,
                    next.map(|r| column(r.next)).transpose()?,
                    next.map(|r| column(r.through)).transpose()?
                ],
            )?;
            Ok(next)
        })
    }

    pub async fn hub_events_committed(&self) {
        self.hub_events_ready.notified().await;
    }

    /// Read the original frozen snapshot, not the current repository binding.
    pub fn pending_hub_events(&self, limit: u32) -> Result<Vec<HubEvent>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&format!(
                "SELECT {EVENT_COLUMNS}, {STORED_BODY_V1} AS body_v1
                 FROM event_outbox o JOIN trigger_events e ON e.event_id=o.event_id
                 WHERE o.hub_phase=0 ORDER BY o.created_at_ms,o.event_key LIMIT ?1"
            ))?;
            let rows = query.query_map([limit], pending_event)?;
            rows.collect()
        })
    }

    pub fn mark_hub_published(&self, keys: &[String]) -> Result<(), StoreError> {
        self.mark_hub_publish_acks(keys, &[])
    }

    /// A duplicate acknowledgement does not add a delivery to the stream. The
    /// frozen local copy can finish the outbox entry without waiting for one.
    pub fn mark_hub_publish_acks(
        &self,
        keys: &[String],
        duplicates: &[String],
    ) -> Result<(), StoreError> {
        let changed = self.inner.with_conn_fenced(|conn| {
            let now = crate::now_ms();
            let mut stamp = conn.prepare(
                "UPDATE event_outbox SET hub_phase=1,hub_sent_at_ms=?2
                 WHERE event_key=?1 AND hub_phase=0",
            )?;
            for key in keys {
                stamp.execute((key, now))?;
            }
            let mut changed = false;
            for key in duplicates {
                let event = conn.query_row(
                    &format!("SELECT {EVENT_COLUMNS}, {STORED_BODY_V1} AS body_v1,
                                    o.published_at_ms IS NULL AND o.published_v2_at_ms IS NULL AS unpublished
                              FROM event_outbox o JOIN trigger_events e ON e.event_id=o.event_id
                              WHERE o.event_key=?1 AND o.hub_phase=0"),
                    [key],
                    |row| Ok((pending_event(row)?, row.get::<_, bool>("unpublished")?)),
                ).optional()?;
                if let Some((event, unpublished)) = event {
                    finish_hub_return(conn, &event.identity(), unpublished)?;
                    changed = true;
                }
            }
            Ok(changed)
        })?;
        if changed {
            self.outbox_ready.notify_one();
        }
        Ok(())
    }

    /// Queue the events again that the hub took and that didn't come back.
    /// Whoever has such an event already knows it by its key. Returns how many
    /// there are. One that is too old to be news gets no notice any more; a
    /// restored store or an older version can have left it.
    ///
    /// The hub delivers in order, so an event counts as lost only if a later one
    /// was delivered (`note_hub_delivery`). While nothing comes at all, the way
    /// from the hub is blocked, and sending everything again every ten minutes
    /// would only fill the hub.
    pub fn requeue_unreturned_hub_events(&self, now: i64) -> Result<usize, StoreError> {
        let before = now
            .saturating_sub(RETURN_BOUND_MS)
            .min(self.hub_delivered_up_to_ms.load(Ordering::Relaxed));
        if before <= 0 {
            // Nothing was delivered since the start.
            return Ok(0);
        }
        let any: bool = self.inner.with_read(|conn| {
            conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {WITHOUT_NOTICE} WHERE {UNRETURNED})"),
                (before, now),
                |row| row.get(0),
            )
        })?;
        if !any {
            return Ok(0);
        }
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                &format!(
                    "UPDATE {WITHOUT_NOTICE} SET hub_phase=2,published_at_ms=?2,
                         published_v2_at_ms=COALESCE(published_v2_at_ms,?2)
                     WHERE {UNRETURNED} AND created_at_ms<?3"
                ),
                (
                    before,
                    now,
                    now.saturating_sub(fleet_watches::SENT_AGAIN_FOR_MS),
                ),
            )?;
            conn.execute(
                &format!("UPDATE {WITHOUT_NOTICE} SET hub_phase=0 WHERE {UNRETURNED}"),
                (before, now),
            )
        })
    }

    /// The hub delivered an event that it got at `published_at_ms`. It can come
    /// from any computer: one that only stands by observes none itself, but may
    /// still wait for an older one of its own.
    pub fn note_hub_delivery(&self, published_at_ms: i64) {
        // The hub's clock can be ahead of this one.
        self.hub_delivered_up_to_ms
            .fetch_max(published_at_ms.min(crate::now_ms()), Ordering::Relaxed);
    }

    /// Commit the record and local notice eligibility together, addressed to
    /// this computer's own Fonsos. Only acknowledge a stored delivery after
    /// `Committed`; invalid identities never enter SQLite.
    pub fn consume_hub_event(&self, event: &HubEvent) -> Result<HubConsumeOutcome, StoreError> {
        self.store_hub_event(event, None, None)
    }

    pub fn consume_hub_event_at(
        &self,
        event: &HubEvent,
        sequence: u64,
    ) -> Result<HubConsumeOutcome, StoreError> {
        self.store_hub_event(event, Some(sequence), None)
    }

    pub fn restore_hub_event(
        &self,
        event: &HubEvent,
        published_at_ms: i64,
    ) -> Result<HubConsumeOutcome, StoreError> {
        self.store_hub_event(event, None, Some(published_at_ms))
    }

    fn store_hub_event(
        &self,
        event: &HubEvent,
        sequence: Option<u64>,
        already_announced_at: Option<i64>,
    ) -> Result<HubConsumeOutcome, StoreError> {
        if event_outbox::validate_identity(&event.identity()).is_err() {
            return Ok(HubConsumeOutcome::InvalidIdentity);
        }
        let changed = self.inner.with_conn_fenced(|conn| {
            if let Some(sequence) = sequence {
                conn.execute(
                    "INSERT INTO hub_event_progress(id,consumed_sequence) VALUES(1,?1)
                     ON CONFLICT(id) DO UPDATE SET consumed_sequence=max(consumed_sequence,excluded.consumed_sequence)",
                    [column(sequence)?],
                )?;
            }
            let known: Option<(i64, bool)> = conn.query_row(
                "SELECT hub_phase, published_at_ms IS NULL AND published_v2_at_ms IS NULL
                 FROM event_outbox WHERE event_key=?1",
                [&event.event_key], |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?;
            if let Some((phase, unpublished)) = known {
                // The watcher already has the bytes. Its consumer can arrive
                // before the publisher has stamped the hub acknowledgement.
                if phase == 2 || already_announced_at.is_some() {
                    return Ok(false);
                }
                finish_hub_return(conn, &event.identity(), unpublished)?;
                return Ok(true);
            }
            let id = new_id("event");
            let now = crate::now_ms();
            // This computer may hold the event without an outbox row: stored
            // before the outbox existed, or its notice row was pruned first. A
            // computer that has just taken over the watch lacks that history
            // and can publish the event again. It was already told here.
            let stored = conn.execute(
                "INSERT INTO trigger_events (event_id,principal,connection_id,subscription_id,
                    vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms,
                    item_kind,activity_at_ms,actor_logins,actor_unknown_reason,event_key)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,'event',?8,?9,?10,?11,?12,?13,?14)
                 ON CONFLICT DO NOTHING",
                params![id,event.principal,event.connection_id,event.subscription_id,event.vendor_event_id,
                    event.payload_hash,event.body_v1.as_deref().unwrap_or("{}"),event.observed_at_ms,now,
                    event.item_kind,event.activity_at_ms,event.actor_logins,event.actor_unknown_reason,event.event_key],
            )?;
            if stored == 0 {
                return Ok(false);
            }
            let local = address_locally(
                conn, &event.identity(), event.body_v1.as_deref(), event.body_v2.as_deref(),
            )?;
            let h = &event.headers;
            conn.execute(
                "INSERT INTO event_outbox (event_key,event_id,event_name,repo_id,change,repo,project,pr,
                    branch,conclusion,created_at_ms,envelope_v2,digest_v2,body_v1,digest_v1,agent,
                    hub_phase,hub_omitted_bodies,hub_item_number,from_hub,other_projects,
                    published_at_ms,published_v2_at_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,NULL,?14,?15,2,?16,?17,1,?18,?19,?19)",
                params![event.event_key,id,event.event_name,event.repo_id,event.change,h.repo,h.project,h.pr,
                    h.branch,h.conclusion,now,
                    local.body_v2.as_ref().or(event.body_v2.as_ref()),
                    local.digest_v2.as_ref().or(event.digest_v2.as_ref()),
                    // The text is this event's payload just above, so it isn't stored again.
                    event.digest_v1,
                    local.agent.as_ref().or(event.agent.as_ref()),event.omitted_bodies,event.item_number,
                    watch_projects::to_column(&h.other_projects),already_announced_at],
            )?;
            Ok(true)
        })?;
        if changed && already_announced_at.is_none() {
            self.outbox_ready.notify_one();
        }
        Ok(HubConsumeOutcome::Committed)
    }
}
