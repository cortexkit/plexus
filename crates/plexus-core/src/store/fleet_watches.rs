//! Durable watch edits and the local projection of the hub's last-per-key records.

use super::*;
use rusqlite::params;
use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::atomic::Ordering;

// Match the hub-backed subscription even when its connection is not installed
// here. A watch kept local after a sync conflict is not a fleet mirror.
macro_rules! mirrored_fleet_watch {
    ($extra:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM fleet_watch_seen s
              WHERE s.key='s.' || trigger_subscriptions.subscription_id
                AND s.body->>'kind'='subscription'",
            $extra,
            " AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only l WHERE l.key=s.key))"
        )
    };
}
pub(super) use mirrored_fleet_watch;

pub(crate) const LOCAL_WATCH_REFUSALS: [&str; 8] = [
    "action_not_found",
    "action_risk_not_read",
    "action_disabled",
    "action_unavailable",
    "cursor_kind_unsupported",
    "connection_not_found",
    "grant_missing",
    "grant_expired",
];

pub(super) fn repair_local_watch_suspensions(store: &SqliteStore) -> Result<(), StoreError> {
    const REPAIRABLE: &str = concat!(
        "status='suspended' AND suspended_reason IN (?1,?2,?3,?4,?5,?6,?7,?8) AND ",
        mirrored_fleet_watch!(" AND s.body->>'status'='active'")
    );
    // Opening a store without anything to repair does not need the write fence.
    let needed = store.with_read(|conn| {
        conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM trigger_subscriptions WHERE {REPAIRABLE})"),
            rusqlite::params_from_iter(LOCAL_WATCH_REFUSALS),
            |r| r.get::<_, bool>(0),
        )
    })?;
    if needed {
        let repaired = store.with_conn_fenced(|conn| {
            // Match the active hub record locally without queuing an edit back to the hub.
            conn.execute("UPDATE fleet_watch_sync SET applying=1", [])?;
            let repaired = conn.execute(
                &format!(
                    "UPDATE trigger_subscriptions SET status='active', suspended_reason=NULL,
                     generation=generation+1 WHERE {REPAIRABLE}"
                ),
                rusqlite::params_from_iter(LOCAL_WATCH_REFUSALS),
            )?;
            conn.execute("UPDATE fleet_watch_sync SET applying=0", [])?;
            Ok(repaired)
        })?;
        if repaired > 0 {
            tracing::info!(
                target: "storage",
                watch_count = repaired,
                "reactivated mirrored GitHub watches suspended by local authorization"
            );
        }
    }
    Ok(())
}

/// How old an event may be that is sent to the hub again: to a new hub, for the
/// computers that hadn't fetched it from the old one, or because it never came
/// back. A notice says when it goes out, so an older one would pass for news.
pub(super) const SENT_AGAIN_FOR_MS: i64 = 7 * 86_400_000;

pub struct WatchEdit {
    pub serial: i64,
    pub key: String,
    pub body: String,
    pub previous: Option<String>,
    pub revision: u64,
    pub seed: bool,
    pub local_only: bool,
}

pub struct WatchCursorEdit {
    pub key: String,
    pub body: String,
    pub revision: u64,
}

#[derive(Default)]
pub struct GithubWatchAuthority {
    pub missing_connection: bool,
    pub missing_grants: std::collections::BTreeSet<String>,
}

pub(super) struct WatchRequirements {
    pub key: String,
    pub owner: String,
    pub operator_polls: Vec<(String, String)>,
    pub outside_poll: Option<(String, String)>,
}

fn watch_requirements(
    (key, body): (String, String),
    canonical: bool,
) -> rusqlite::Result<WatchRequirements> {
    use crate::github_watch::{PUBLIC_CHECK, PUBLIC_CONNECTION};
    let body: Value = parse_json_column(&body)?;
    let field = |key: &str| body[key].as_str().ok_or(rusqlite::Error::InvalidQuery);
    let owner = field("principal")?.to_owned();
    let connection = field("connection_id")?.to_owned();
    let action = field("action")?.to_owned();
    let outside = body["outside"] == true;
    let mut operator_polls = vec![(connection.clone(), action.clone())];
    if !canonical
        && (outside
            || (body["fixed_args"]["owner"].is_string() && body["fixed_args"]["repo"].is_string()))
    {
        operator_polls.push((PUBLIC_CONNECTION.into(), PUBLIC_CHECK.into()));
    }
    if let Some(actor) = body["actor_source_json"].as_str() {
        let actor: Value = parse_json_column(actor)?;
        if let (Some(connection), Some(action)) =
            (actor["connection_id"].as_str(), actor["action"].as_str())
        {
            operator_polls.push((connection.into(), action.into()));
        }
    }
    Ok(WatchRequirements {
        key,
        owner,
        operator_polls,
        outside_poll: outside.then_some((connection, action)),
    })
}

pub(super) fn mirrored_watch_requirements(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<Vec<WatchRequirements>> {
    conn.prepare(
        "SELECT s.key,s.body FROM fleet_watch_seen s
         WHERE s.body->>'kind'='subscription' AND s.body->>'status'='active'
           AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only l WHERE l.key=s.key)
           AND (s.body->>'outside'=0 OR EXISTS (SELECT 1 FROM fleet_watch_seen a
               WHERE a.body->>'kind'='attachment' AND a.body->>'expires_at_ms'>?1
                 AND a.body->>'subscription_id'=s.body->>'subscription_id'))",
    )?
    .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
    .map(|row| watch_requirements(row?, false))
    .collect()
}

fn revision(text: Option<&str>) -> u64 {
    text.and_then(|text| text.parse().ok()).unwrap_or_default()
}

fn without_edit(conn: &Connection, key: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM fleet_watch_edits WHERE key=?1)",
        [key],
        |r| r.get(0),
    )
}

fn local_only(conn: &Connection, key: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_watch_local_only WHERE key=?1)",
        [key],
        |r| r.get(0),
    )
}

fn mark_local_only(
    conn: &Connection,
    key: &str,
    definition_missing: bool,
) -> rusqlite::Result<bool> {
    let first = conn.execute(
        "INSERT OR IGNORE INTO fleet_watch_local_only VALUES (?1,?2)",
        (key, definition_missing),
    )? > 0;
    if definition_missing && !first {
        conn.execute(
            "UPDATE fleet_watch_local_only SET definition_missing=1 WHERE key=?1",
            [key],
        )?;
    }
    Ok(first)
}

fn clear_local_only(conn: &Connection, key: &str) -> rusqlite::Result<bool> {
    Ok(conn.execute("DELETE FROM fleet_watch_local_only WHERE key=?1", [key])? > 0)
}

impl PlexusStore {
    /// Return `None` for a local watch, or whether the mirrored watch is still
    /// active. Stamp the attempt even when the refusal precedes the usual claim
    /// so the scheduler retries at cadence rather than on every pass.
    pub(crate) fn record_mirrored_watch_refusal(
        &self,
        principal: &str,
        subscription_id: &str,
    ) -> Result<Option<bool>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let active = conn
                .query_row(
                    concat!(
                        "SELECT status='active' FROM trigger_subscriptions
                         WHERE principal=?1 AND subscription_id=?2 AND ",
                        mirrored_fleet_watch!("")
                    ),
                    (principal, subscription_id),
                    |r| r.get::<_, bool>(0),
                )
                .optional()?;
            if active == Some(true) {
                conn.execute(
                    "UPDATE trigger_subscriptions SET last_polled_at_ms=?3
                     WHERE principal=?1 AND subscription_id=?2",
                    (principal, subscription_id, now_ms()),
                )?;
            }
            Ok(active)
        })
    }

    fn with_local_only_change<T>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, isize)>,
    ) -> Result<T, StoreError> {
        self.inner.with_conn_fenced_after(work, |(value, delta)| {
            if delta > 0 {
                self.inner
                    .local_only_watches
                    .fetch_add(delta.unsigned_abs(), Ordering::Relaxed);
            } else if delta < 0 {
                self.inner
                    .local_only_watches
                    .fetch_sub(delta.unsigned_abs(), Ordering::Relaxed);
            }
            value
        })
    }

    pub async fn fleet_watch_work_queued(&self) {
        self.inner.fleet_work.notified().await;
    }

    pub fn fleet_watch_local_only_count(&self) -> usize {
        self.inner.local_only_watches.load(Ordering::Relaxed)
    }

    /// Validate local authority against the mirror. Vault readiness alone does
    /// not mean the computer has the connections and grants needed to poll.
    pub fn github_watch_authority(&self, now: i64) -> Result<GithubWatchAuthority, StoreError> {
        use crate::github_watch::{WatchKind, BASAL, OWNER, PUBLIC_CHECK, PUBLIC_CONNECTION};
        self.inner.with_read(|conn| {
            let mut rows = mirrored_watch_requirements(conn, now)?;
            if rows.is_empty() {
                rows = conn.prepare("SELECT key,body FROM fleet_watch_subscription_records r WHERE body->>'status'='active'
                      AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only l WHERE l.key=r.key)")?
                      .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                      .map(|row| watch_requirements(row?, true)).collect::<rusqlite::Result<Vec<_>>>()?;
                for (connection, action) in WatchKind::ALL.map(WatchKind::poll).into_iter()
                    .chain([(PUBLIC_CONNECTION, "list_workflow_runs"), (PUBLIC_CONNECTION, PUBLIC_CHECK)]) {
                    rows.push(WatchRequirements {
                        key: format!("{connection}/{action}"),
                        owner: OWNER.into(),
                        operator_polls: vec![(connection.into(), action.into())],
                        outside_poll: None,
                    });
                }
            }
            // The person may have removed some of the connections made for
            // their key. That is no gap in this computer's authority: it
            // watches with the ones that are left.
            let removed = github_key_auto::person_removed(conn)?;
            let mut result = GithubWatchAuthority::default();
            // Over a hundred watches share a handful of connections, so read
            // each connection and its grants once. None: it can't be used.
            let mut usable = BTreeMap::new();
            for WatchRequirements { key, owner, operator_polls, outside_poll } in rows {
                for (connection, action) in &operator_polls {
                    let grants = match usable.entry((owner.clone(), connection.clone())) {
                        Entry::Occupied(read) => read.into_mut(),
                        Entry::Vacant(unread) => {
                            // A failed health probe marks a connection degraded until a later
                            // probe succeeds. Nobody has to act on that, so it must not move
                            // the role to another computer. Every other status needs a person.
                            let live = conn.query_row("SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2 AND status IN ('active','degraded'))",
                                (&owner, connection), |r| r.get::<_, bool>(0))?;
                            unread.insert(if live {
                                Some(subscriptions_store::poll_grants_on_conn(conn, &owner, Some(connection), now)?)
                            } else {
                                None
                            })
                        }
                    };
                    let Some(grants) = grants else {
                        result.missing_connection |= owner != OWNER || !removed.contains(connection);
                        continue;
                    };
                    if subscriptions_store::poll_authority_from_grants(grants, connection, &owner, std::slice::from_ref(action), now).1 != "live" {
                        result.missing_grants.insert(key.clone());
                    }
                }
                if let Some((connection, action)) = outside_poll {
                    if !github_outside_watches_store::poll_grant(conn, BASAL, &connection, &action, now)? {
                        result.missing_grants.insert(key);
                    }
                }
            }
            Ok(result)
        })
    }

    /// Start over with `hub` when the revisions kept here came from another one.
    /// Returns whether they did.
    ///
    /// Nothing is copied between hubs, so each computer gives a new one what it
    /// has: its watches with their cursors, and the events that it observed
    /// itself. What another computer has already put there stays. Until the hub
    /// has a watch, nobody polls it.
    pub fn enter_hub(&self, hub: &str, now: i64) -> Result<bool, StoreError> {
        self.with_local_only_change(|conn| {
            let known: Option<String> =
                conn.query_row("SELECT hub_id FROM fleet_watch_sync", [], |row| row.get(0))?;
            if known.as_deref() == Some(hub) {
                return Ok((false, 0));
            }
            conn.execute("UPDATE fleet_watch_sync SET hub_id=?1", [hub])?;
            // A store from before the hub was kept: these are its revisions.
            if known.is_none() {
                return Ok((false, 0));
            }
            conn.execute("DELETE FROM hub_event_progress", [])?;
            reset_hub_revisions(conn, now)
        })
    }

    /// A bucket with the same hub id can itself have been restored. Revisions
    /// are decimal strings so that SQLite can store the full sequence range.
    pub fn reset_rewound_watch_bucket(&self, last: u64, now: i64) -> Result<bool, StoreError> {
        let changed = self.with_local_only_change(|conn| {
            let last = last.to_string();
            let rewound = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_watch_seen
                 WHERE length(revision)>length(?1) OR (length(revision)=length(?1) AND revision>?1))",
                [last],
                |row| row.get::<_, bool>(0),
            )?;
            if !rewound {
                return Ok((false, 0));
            }
            let result = reset_hub_revisions(conn, now)?;
            // Write the last local relay positions only if the bucket has no
            // position of its own. The cursor compare-and-set enforces that rule.
            conn.execute(
                "INSERT INTO fleet_watch_cursors(key,revision,body)
                 SELECT key,'0',body FROM fleet_watch_relay_records",
                [],
            )?;
            Ok(result)
        })?;
        if changed {
            self.inner.fleet_work.notify_one();
            self.hub_events_ready.notify_one();
        }
        Ok(changed)
    }
}

fn reset_hub_revisions(conn: &Connection, now: i64) -> rusqlite::Result<(bool, isize)> {
    // A change made here that the old hub didn't get yet goes out as it
    // is, also when it ended a watch.
    conn.execute(
        "INSERT OR IGNORE INTO fleet_watch_edits(key,seed,seed_body)
                 SELECT r.key,1,CASE WHEN s.body->>'kind'='subscription'
                     THEN json_set(s.body,'$.cursor_state',r.body->'$.cursor_state',
                         '$.last_success_at_ms',r.body->>'$.last_success_at_ms')
                     ELSE r.body END
                 FROM fleet_watch_records r LEFT JOIN fleet_watch_seen s ON s.key=r.key
                 WHERE r.body->>'status' IS NOT 'retired' AND r.body->>'kind'<>'relay'
                 ORDER BY CASE substr(r.key,1,1) WHEN 's' THEN 0 ELSE 1 END,r.key",
        [],
    )?;
    conn.execute("DELETE FROM fleet_watch_seen", [])?;
    conn.execute("DELETE FROM fleet_watch_cursors", [])?;
    // A relay connection that is open now goes on: its next position is
    // the first that the new hub gets.
    conn.execute("UPDATE fleet_relay_legs SET revision='0'", [])?;
    let cleared = conn.execute("DELETE FROM fleet_watch_local_only", [])?;
    conn.execute("UPDATE fleet_watch_sync SET seed_checked=1", [])?;
    conn.execute(
                "UPDATE event_outbox SET hub_phase=0
                 WHERE (hub_phase=1 OR (hub_phase=2 AND from_hub=0 AND hub_omitted_bodies=0
                         AND digest_v1 IS NOT '')) AND created_at_ms>=?1
                   AND EXISTS (SELECT 1 FROM trigger_events e WHERE e.event_id=event_outbox.event_id)",
                [now.saturating_sub(SENT_AGAIN_FOR_MS)],
            )?;
    Ok((true, -isize::try_from(cleared).unwrap_or(isize::MAX)))
}

impl PlexusStore {
    /// Only the first watch holder can import an existing installation, and
    /// only into a new bucket. These writes still use expected revision zero.
    pub fn seed_fleet_watches(&self, empty: bool) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            if conn.execute("UPDATE fleet_watch_sync SET seed_checked=1 WHERE seed_checked=0", [])? > 0 && empty {
                conn.execute(
                    "INSERT OR IGNORE INTO fleet_watch_edits(key,seed,seed_body)
                     SELECT r.key,1,r.body FROM fleet_watch_records r WHERE json_extract(r.body,'$.status') IS NOT 'retired'
                       AND NOT EXISTS (SELECT 1 FROM fleet_watch_cursors c WHERE c.key=r.key)
                     ORDER BY CASE substr(key,1,1) WHEN 's' THEN 0 ELSE 1 END,key", [],
                )?;
            }
            Ok(())
        })
    }

    pub fn pending_fleet_watch_edits(&self, limit: u32) -> Result<Vec<WatchEdit>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT e.serial,e.key,COALESCE(e.seed_body,r.body,'{\"kind\":\"removed\"}'),s.body,s.revision,e.seed,
                        EXISTS (SELECT 1 FROM fleet_watch_local_only l WHERE l.key=e.key)
                 FROM fleet_watch_edits e LEFT JOIN fleet_watch_records r ON r.key=e.key
                 LEFT JOIN fleet_watch_seen s ON s.key=e.key ORDER BY e.serial LIMIT ?1",
            )?.query_map([limit], |r| Ok(WatchEdit {
                serial: r.get(0)?, key: r.get(1)?, body: r.get(2)?, previous: r.get(3)?,
                revision: revision(r.get::<_, Option<String>>(4)?.as_deref()), seed: r.get(5)?, local_only:r.get(6)?,
            }))?.collect()
        })
    }

    pub fn pending_fleet_watch_cursors(
        &self,
        limit: u32,
    ) -> Result<Vec<WatchCursorEdit>, StoreError> {
        self.inner.with_read(|conn| {
            // A cursor may lag the events it describes, but advancing it
            // before JetStream acknowledges those events could lose them.
            conn.prepare(
                "SELECT key,body,revision FROM fleet_watch_cursors
                 WHERE NOT EXISTS (SELECT 1 FROM event_outbox WHERE hub_phase=0)
                 ORDER BY key LIMIT ?1",
            )?
            .query_map([limit], |r| {
                Ok(WatchCursorEdit {
                    key: r.get(0)?,
                    body: r.get(1)?,
                    revision: revision(Some(&r.get::<_, String>(2)?)),
                })
            })?
            .collect()
        })
    }

    pub fn observe_fleet_watch(&self, key: &str, rev: u64, body: &str) -> Result<(), StoreError> {
        let unblocked = self.with_local_only_change(|conn| {
            if !record(conn, key, rev, body)? {
                return Ok((false, 0));
            }
            if without_edit(conn, key)? {
                // A new authoritative checkpoint may come from a different
                // holder. Don't use its revision with our old local cursor.
                let superseded = conn.execute(
                    "DELETE FROM fleet_watch_local_only WHERE key=?1 AND definition_missing=0",
                    [key],
                )? > 0;
                project_seen(conn, key)?;
                Ok((false, -isize::from(superseded)))
            } else {
                Ok((true, 0))
            }
        })?;
        if unblocked {
            self.inner.fleet_work.notify_one();
        }
        Ok(())
    }

    pub fn finish_fleet_watch_edit(
        &self,
        edit: &WatchEdit,
        acknowledged: Option<(u64, &str)>,
    ) -> Result<(), StoreError> {
        self.with_local_only_change(|conn| {
            conn.execute(
                "DELETE FROM fleet_watch_edits WHERE serial=?1",
                [edit.serial],
            )?;
            if let Some((rev, body)) = acknowledged {
                record(conn, &edit.key, rev, body)?;
            }
            let cleared = acknowledged.is_some() && clear_local_only(conn, &edit.key)?;
            project_seen(conn, &edit.key)?;
            Ok(((), -isize::from(cleared)))
        })
    }

    /// Keep the local definition/cursor untouched. An optional acknowledgement
    /// records a publishable definition without projecting its older cursor.
    pub fn quarantine_fleet_watch_edit(
        &self,
        edit: &WatchEdit,
        fallback: Option<(u64, &str)>,
    ) -> Result<bool, StoreError> {
        self.with_local_only_change(|conn| {
            conn.execute(
                "DELETE FROM fleet_watch_edits WHERE serial=?1",
                [edit.serial],
            )?;
            let first = mark_local_only(conn, &edit.key, fallback.is_none())?;
            if let Some((rev, body)) = fallback {
                record(conn, &edit.key, rev, body)?;
                conn.execute(
                    "UPDATE fleet_watch_local_only SET definition_missing=0 WHERE key=?1",
                    [&edit.key],
                )?;
            }
            Ok((first, isize::from(first)))
        })
    }

    pub fn quarantine_fleet_watch_cursor(
        &self,
        edit: &WatchCursorEdit,
    ) -> Result<bool, StoreError> {
        self.with_local_only_change(|conn| {
            conn.execute(
                "DELETE FROM fleet_watch_cursors WHERE key=?1 AND revision=?2 AND body=?3",
                params![edit.key, edit.revision.to_string(), edit.body],
            )?;
            let current: Option<String> = conn
                .query_row(
                    "SELECT revision FROM fleet_watch_seen WHERE key=?1",
                    [&edit.key],
                    |r| r.get(0),
                )
                .optional()?;
            let first = revision(current.as_deref()) == edit.revision
                && mark_local_only(conn, &edit.key, false)?;
            Ok((first, isize::from(first)))
        })
    }

    pub fn finish_fleet_watch_cursor(
        &self,
        edit: &WatchCursorEdit,
        acknowledged: Option<u64>,
    ) -> Result<(), StoreError> {
        self.with_local_only_change(|conn| {
            if let Some(rev) = acknowledged {
                conn.execute("UPDATE fleet_relay_legs SET revision=?2 WHERE 'r.' || source=?1 AND revision=?3",
                    params![edit.key, rev.to_string(), edit.revision.to_string()])?;
                // More relay frames may have committed while this write was
                // in flight. They extend our acknowledged cursor on this leg.
                conn.execute("UPDATE fleet_watch_cursors SET revision=?2 WHERE key=?1 AND revision=?3 AND body<>?4",
                    params![edit.key, rev.to_string(), edit.revision.to_string(), edit.body])?;
            }
            conn.execute("DELETE FROM fleet_watch_cursors WHERE key=?1 AND revision=?2 AND body=?3",
                params![edit.key, edit.revision.to_string(), edit.body])?;
            let cleared = if let Some(rev) = acknowledged {
                record(conn, &edit.key, rev, &edit.body)?;
                clear_local_only(conn, &edit.key)?
            } else { false };
            project_seen(conn, &edit.key)?;
            Ok(((), -isize::from(cleared)))
        })
    }

    pub(crate) fn fleet_watch_poll_revision(
        &self,
        subscription: &TriggerSubscription,
    ) -> Result<Option<u64>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT coalesce(s.revision,'0') FROM trigger_subscriptions t
                 LEFT JOIN fleet_watch_seen s ON s.key='s.' || t.subscription_id
                 WHERE t.subscription_id=?1 AND t.generation=?2
                 AND (s.body->>'kind'='subscription' OR EXISTS (SELECT 1 FROM fleet_watch_local_only WHERE key='s.' || ?1))
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_cursors WHERE key='s.' || ?1)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_edits WHERE key='s.' || ?1)",
                (&subscription.subscription_id, subscription.generation),
                |r| r.get::<_, String>(0).map(|rev| revision(Some(&rev))),
            ).optional()
        })
    }

    pub fn discard_unshared_legacy_watches(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE fleet_watch_sync SET applying=1, seed_checked=1", [])?;
            conn.execute(
                "DELETE FROM github_outside_watches WHERE NOT EXISTS (
                    SELECT 1 FROM fleet_watch_seen WHERE key='s.' || subscription_id)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_edits WHERE key='s.' || subscription_id
                    OR key='a.' || subscription_id || '.' || hex(flow_id) || '.' || number)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only WHERE key='s.' || subscription_id
                    OR key='a.' || subscription_id || '.' || hex(flow_id) || '.' || number)", [],
            )?;
            // A watch carried here from another hub, for something that is
            // already watched here. This hub's own goes on.
            conn.execute(
                "UPDATE trigger_subscriptions AS t SET status='retired',generation=generation+1
                 WHERE status<>'retired' AND outside_github_watch=0
                 AND EXISTS (SELECT 1 FROM fleet_watch_edits e WHERE e.key='s.' || t.subscription_id AND e.seed=1)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_seen s WHERE s.key='s.' || t.subscription_id)
                 AND EXISTS (SELECT 1 FROM fleet_watch_seen s WHERE s.body->>'kind'='subscription'
                    AND s.body->>'status'<>'retired' AND s.body->>'outside'=0
                    AND s.body->>'principal'=t.principal AND s.body->>'connection_id'=t.connection_id
                    AND s.body->>'action'=t.action
                    AND lower(s.body->>'$.fixed_args.owner')=lower(t.fixed_args->>'owner')
                    AND lower(s.body->>'$.fixed_args.repo')=lower(t.fixed_args->>'repo'))", [],
            )?;
            conn.execute(
                "DELETE FROM fleet_watch_edits WHERE seed=1 AND EXISTS (SELECT 1 FROM trigger_subscriptions t
                    WHERE t.status='retired' AND fleet_watch_edits.key='s.' || t.subscription_id)", [],
            )?;
            conn.execute(
                "UPDATE trigger_subscriptions SET status='retired',generation=generation+1
                 WHERE status<>'retired' AND EXISTS (SELECT 1 FROM fleet_watch_subscription_records r
                    WHERE r.key='s.' || subscription_id)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_seen s WHERE s.key='s.' || subscription_id)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_edits e WHERE e.key='s.' || subscription_id)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only l WHERE l.key='s.' || subscription_id)", [],
            )?;
            conn.execute("UPDATE fleet_watch_sync SET applying=0", [])?;
            Ok(())
        })
    }

    pub fn fleet_relay_checkpoint(
        &self,
        source: &str,
        stream: &str,
        seq: u64,
    ) -> Result<bool, StoreError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(false);
        };
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_watch_seen WHERE key='r.' || ?1
             AND body->>'stream_id'=?2 AND body->>'committed_seq'>=?3)",
                (source, stream, seq),
                |r| r.get(0),
            )
        })
    }
}

fn record(conn: &Connection, key: &str, rev: u64, body: &str) -> rusqlite::Result<bool> {
    let previous: Option<String> = conn
        .query_row(
            "SELECT revision FROM fleet_watch_seen WHERE key=?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    if rev > revision(previous.as_deref()) {
        conn.execute(
            "INSERT INTO fleet_watch_seen(key,revision,body) VALUES(?1,?2,?3)
                      ON CONFLICT(key) DO UPDATE SET revision=excluded.revision,body=excluded.body",
            (key, rev.to_string(), body),
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn project_seen(conn: &Connection, key: &str) -> rusqlite::Result<()> {
    if !without_edit(conn, key)? || (!key.starts_with("r.") && local_only(conn, key)?) {
        return Ok(());
    }
    let Some(body): Option<String> = conn
        .query_row(
            "SELECT body FROM fleet_watch_seen WHERE key=?1",
            [key],
            |r| r.get(0),
        )
        .optional()?
    else {
        return Ok(());
    };
    conn.execute("UPDATE fleet_watch_sync SET applying=1", [])?;
    let result = project(conn, key, &body);
    conn.execute("UPDATE fleet_watch_sync SET applying=0", [])?;
    result
}

fn project(conn: &Connection, key: &str, body: &str) -> rusqlite::Result<()> {
    let Some((kind, id)) = key.split_once('.') else {
        return Err(rusqlite::Error::InvalidQuery);
    };
    let removed: bool =
        conn.query_row("SELECT json_extract(?1,'$.kind')='removed'", [body], |r| {
            r.get(0)
        })?;
    match (kind, removed) {
        ("s", true) => {
            conn.execute("UPDATE trigger_subscriptions SET status='retired',generation=generation+1 WHERE subscription_id=?1 AND status<>'retired'", [id])?;
        }
        ("s", false) => {
            conn.execute(
                "WITH r AS (SELECT ?2 AS b) INSERT INTO trigger_subscriptions(
                    subscription_id, principal, connection_id, action, cadence_s, cursor_kind,
                    cursor_state, fixed_args, schema_hash, status, suspended_reason, created_at_ms,
                    project_id, project_source, actor_source_json, deliver_to, outside_github_watch,
                    last_success_at_ms, last_polled_at_ms, made_for_key, other_projects)
                 SELECT ?1,b->>'principal',b->>'connection_id',b->>'action',b->>'cadence_s',b->>'cursor_kind',
                    b->'cursor_state',b->'fixed_args',b->>'schema_hash',b->>'status',b->>'suspended_reason',b->>'created_at_ms',
                    b->>'project_id',b->>'project_source',b->>'actor_source_json',b->>'deliver_to',b->>'outside',
                    b->>'last_success_at_ms',b->>'last_success_at_ms',COALESCE(b->>'made_for_key',0),
                    -- An older program leaves this member out as well.
                    iif(json_type(b,'$.other_projects')='array',b->'other_projects',NULL)
                 FROM r WHERE b->>'kind'='subscription' AND b->>'subscription_id'=?1
                 ON CONFLICT(subscription_id) DO UPDATE SET
                    connection_id=excluded.connection_id,action=excluded.action,cadence_s=excluded.cadence_s,
                    cursor_kind=excluded.cursor_kind,cursor_state=excluded.cursor_state,fixed_args=excluded.fixed_args,
                    schema_hash=excluded.schema_hash,status=excluded.status,suspended_reason=excluded.suspended_reason,
                    project_id=excluded.project_id,project_source=excluded.project_source,
                    other_projects=excluded.other_projects,actor_source_json=excluded.actor_source_json,
                    deliver_to=excluded.deliver_to,outside_github_watch=excluded.outside_github_watch,
                    last_success_at_ms=excluded.last_success_at_ms,
                    -- A poll made here counts even if another computer's record
                    -- won, so a watch is never asked faster than its cadence.
                    last_polled_at_ms=COALESCE(
                        max(trigger_subscriptions.last_polled_at_ms,excluded.last_polled_at_ms),
                        trigger_subscriptions.last_polled_at_ms,excluded.last_polled_at_ms),
                    -- An older program leaves this member out of what it writes.
                    made_for_key=max(trigger_subscriptions.made_for_key,excluded.made_for_key),
                    generation=trigger_subscriptions.generation+1
                 WHERE trigger_subscriptions.principal=excluded.principal", (id, body),
            )?;
            own_tools::pin_shared_watch(conn, id)?;
            let prefix = format!("a.{id}.");
            let mut query = conn.prepare(
                "SELECT key,body FROM fleet_watch_seen WHERE substr(key,1,?2)=?1
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_edits WHERE key=fleet_watch_seen.key)
                 AND NOT EXISTS (SELECT 1 FROM fleet_watch_local_only WHERE key=fleet_watch_seen.key)",
            )?;
            let rows = query.query_map((&prefix, prefix.len() as i64), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (key, body) = row?;
                project(conn, &key, &body)?;
            }
            retire_if_detached(conn, id)?;
        }
        ("a", true) => {
            conn.execute("DELETE FROM github_outside_watches WHERE 'a.' || subscription_id || '.' || hex(flow_id) || '.' || number=?1", [key])?;
            if let Some((subscription, _)) = id.split_once('.') {
                retire_if_detached(conn, subscription)?;
            }
        }
        ("a", false) => {
            conn.execute(
                "WITH r AS (SELECT ?2 AS b) INSERT INTO github_outside_watches(
                    flow_id,agent_id,repository,kind,number,expires_at_ms,subscription_id,created_at_ms,
                    last_public_check_at_ms,last_public_attempt_at_ms,repo_id)
                 SELECT b->>'flow_id',b->>'agent_id',b->>'repository',b->>'item_kind',b->>'number',
                    b->>'expires_at_ms',b->>'subscription_id',b->>'created_at_ms',
                    b->>'last_public_check_at_ms',b->>'last_public_attempt_at_ms',b->>'repo_id'
                 FROM r WHERE b->>'kind'='attachment'
                   AND 'a.' || (b->>'subscription_id') || '.' || hex(b->>'flow_id') || '.' || (b->>'number')=?1
                   AND EXISTS (SELECT 1 FROM trigger_subscriptions s
                       WHERE s.subscription_id=b->>'subscription_id' AND s.outside_github_watch=1)
                 ON CONFLICT(flow_id,repository,kind,number) DO UPDATE SET
                    agent_id=excluded.agent_id,expires_at_ms=excluded.expires_at_ms,subscription_id=excluded.subscription_id,
                    created_at_ms=excluded.created_at_ms,last_public_check_at_ms=excluded.last_public_check_at_ms,
                    last_public_attempt_at_ms=excluded.last_public_attempt_at_ms,repo_id=excluded.repo_id", (key, body),
            )?;
            if let Some((subscription, _)) = id.split_once('.') {
                conn.execute("UPDATE trigger_subscriptions SET status='active',generation=generation+1
                    WHERE subscription_id=?1 AND status='retired' AND outside_github_watch=1
                    AND EXISTS (SELECT 1 FROM github_outside_watches WHERE subscription_id=?1)
                    AND EXISTS (SELECT 1 FROM fleet_watch_seen WHERE key='s.' || ?1 AND body->>'status'='active')",
                    [subscription])?;
            }
        }
        ("r", false) => {
            conn.execute(
                "INSERT INTO relay_cursor(source,stream_id,committed_seq)
                 SELECT ?1,?2->>'stream_id',?2->>'committed_seq' WHERE ?2->>'kind'='relay' AND ?2->>'source'=?1
                 ON CONFLICT(source) DO UPDATE SET stream_id=excluded.stream_id,committed_seq=excluded.committed_seq
                 WHERE NOT EXISTS (SELECT 1 FROM fleet_watch_cursors WHERE key=?3 AND revision=(
                   SELECT revision FROM fleet_watch_seen WHERE key=?3))", (id, body, key),
            )?;
        }
        _ => return Err(rusqlite::Error::InvalidQuery),
    }
    Ok(())
}

fn retire_if_detached(conn: &Connection, subscription: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE trigger_subscriptions SET status='retired',generation=generation+1
                  WHERE subscription_id=?1 AND outside_github_watch=1 AND status='active'
                  AND NOT EXISTS (SELECT 1 FROM github_outside_watches WHERE subscription_id=?1)",
        [subscription],
    )?;
    Ok(())
}

thread_local! {
    static POLL_REVISION: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn at_poll_revision<T>(expected: Option<u64>, poll: impl FnOnce() -> T) -> T {
    struct Reset(Option<u64>);
    impl Drop for Reset {
        fn drop(&mut self) {
            POLL_REVISION.set(self.0);
        }
    }
    let _reset = Reset(POLL_REVISION.replace(expected));
    poll()
}

pub(super) fn stage_poll_cursor(
    conn: &Connection,
    id: &str,
    cursor: &Value,
    at: i64,
) -> rusqlite::Result<()> {
    if let Some(rev) = POLL_REVISION.get() {
        conn.execute(
            "INSERT OR REPLACE INTO fleet_watch_cursors(key,revision,body)
             SELECT ?1,?2,json_set(CASE WHEN l.definition_missing=1 THEN r.body ELSE coalesce(s.body,r.body) END,
                        '$.cursor_state',json(?3),'$.last_success_at_ms',?4)
             FROM fleet_watch_subscription_records r
             LEFT JOIN fleet_watch_seen s ON s.key=r.key
             LEFT JOIN fleet_watch_local_only l ON l.key=r.key
             WHERE r.key=?1 AND coalesce(s.revision,'0')=?2",
            params![format!("s.{id}"), rev.to_string(), cursor.to_string(), at],
        )?;
    }
    Ok(())
}

pub(super) fn same_poll_revision(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    let Some(expected) = POLL_REVISION.get() else {
        return Ok(true);
    };
    conn.query_row(
        "SELECT coalesce((SELECT revision FROM fleet_watch_seen WHERE key=?1),'0')=?2",
        (format!("s.{id}"), expected.to_string()),
        |r| r.get(0),
    )
}

pub(super) fn begin_relay_leg(
    conn: &Connection,
    source: &str,
    fleet: bool,
) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM fleet_relay_legs WHERE source=?1", [source])?;
    if fleet {
        let key = format!("r.{source}");
        conn.execute("DELETE FROM fleet_watch_cursors WHERE key=?1", [&key])?;
        if local_only(conn, &key)? {
            // After a refused checkpoint, let the relay replay unacknowledged
            // frames from the replicated position, not from local-only progress.
            conn.execute("DELETE FROM relay_cursor WHERE source=?1", [source])?;
        }
        project_seen(conn, &key)?;
        conn.execute("INSERT INTO fleet_relay_legs(source,revision) VALUES(?1,COALESCE((SELECT revision FROM fleet_watch_seen WHERE key=?2),'0'))",
            (source, key))?;
    }
    Ok(())
}

pub(super) fn stage_relay_cursor(conn: &Connection, source: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO fleet_watch_cursors(key,revision,body)
         SELECT r.key,f.revision,r.body FROM fleet_watch_relay_records r
         JOIN fleet_relay_legs f ON r.key='r.' || f.source WHERE f.source=?1",
        [source],
    )?;
    Ok(())
}

/// Stages the position again when the hub doesn't have it. A connection that
/// ends before its first position got there takes the staged one with it, and
/// the hub then has no older one to go back to. The relay sends the frame again,
/// and without a new stage nobody could ever acknowledge it.
pub(super) fn restage_relay_cursor(
    conn: &Connection,
    source: &str,
    committed: u64,
) -> rusqlite::Result<()> {
    let known: Option<i64> = conn
        .query_row(
            "SELECT body->>'committed_seq' FROM fleet_watch_seen WHERE key='r.' || ?1",
            [source],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    if known.and_then(|known| u64::try_from(known).ok()) >= Some(committed) {
        return Ok(());
    }
    stage_relay_cursor(conn, source)
}

#[cfg(test)]
#[path = "fleet_watches_tests.rs"]
mod tests;
