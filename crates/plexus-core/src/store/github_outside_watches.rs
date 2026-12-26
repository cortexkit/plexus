//! Storage for watches created by agent-stamped Basal flows.

use super::*;
use crate::github_watch::{
    audit_record, WatchError, WatchKey, WatchKind, BASAL, CADENCE_S, HOUR_MS, OWNER, PUBLIC_CHECK,
    PUBLIC_CONNECTION,
};
use rusqlite::params;
use std::collections::BTreeMap;

/// SQL for a watch that a flow made and that nobody has to poll, because an
/// ordinary watch of the whole repository works and reads the same with the same
/// key. A change has one notice, and the flow may read it whoever found it. The
/// ordinary poll also finds out who acted, so it should be the one that makes
/// the notice. A connection whose tools couldn't be listed is still polled. The
/// argument is the name of the watch's row in the query.
///
/// A repository that only CortexKit's GitHub app brings has no such watch.
macro_rules! polled_by_ordinary_watch {
    ($watch:literal) => {
        concat!(
            "(",
            $watch,
            ".outside_github_watch=1 AND EXISTS (
               SELECT 1 FROM trigger_subscriptions whole JOIN connections whole_connection
                 ON whole_connection.principal=whole.principal
                AND whole_connection.connection_id=whole.connection_id
               WHERE whole.principal=",
            $watch,
            ".principal AND whole.connection_id=",
            $watch,
            ".connection_id AND whole.action=",
            $watch,
            ".action AND whole.status='active' AND whole.outside_github_watch=0
                 AND whole_connection.status IN ('active','degraded')
                 AND lower(json_extract(whole.fixed_args,'$.owner') || '/' || json_extract(whole.fixed_args,'$.repo'))
                   = lower(json_extract(",
            $watch,
            ".fixed_args,'$.owner') || '/' || json_extract(",
            $watch,
            ".fixed_args,'$.repo'))))"
        )
    };
}
pub(super) use polled_by_ordinary_watch;

/// How long a watch is kept after its end. If the clock was ahead, that end
/// hasn't come yet, and the flow won't ask for its watch again.
const KEEP_ENDED_MS: i64 = 48 * HOUR_MS;

/// How far ahead of this computer's clock the time of a public check may be. The
/// times are shared, and the computer that asks GitHub can have a slightly
/// different clock. A later time was written with a wrong one and says nothing.
const CHECK_AHEAD_MS: i64 = 300_000;
const RECHECK_AFTER_MS: i64 = 50 * 60 * 1000;

/// Why the poll that a flow's watches share is retired while they're kept: the
/// time of each of them is over.
const ENDED: &str = "flow_watch_ended";

pub(crate) struct OutsidePoll {
    pub(crate) repo_id: Option<i64>,
    pub(crate) missing_grant: bool,
    first_created_at_by_number: BTreeMap<i64, i64>,
}

impl OutsidePoll {
    pub(crate) fn admits(
        &self,
        item_kind: Option<&str>,
        payload: &Value,
        activity_at_ms: Option<i64>,
    ) -> bool {
        let number = if item_kind == Some("release") {
            Some(0)
        } else {
            payload["number"].as_i64()
        };
        self.repo_id.is_some()
            && number
                .and_then(|number| self.first_created_at_by_number.get(&number))
                .is_some_and(|created_at| activity_at_ms.is_some_and(|at| at > *created_at))
    }
}

// Any row identifies an outside subscription, even when every watch is expired
// or its proof is stale. Neither case may fall through to ordinary fleet polling.
pub(super) fn outside_watch_poll_on_conn(
    conn: &Connection,
    subscription: &str,
    now: i64,
) -> rusqlite::Result<Option<OutsidePoll>> {
    let mut query = conn.prepare(
        "SELECT number, expires_at_ms, last_public_check_at_ms, repo_id, created_at_ms
        FROM github_outside_watches WHERE subscription_id=?1",
    )?;
    let mut rows = query.query([subscription])?;
    let mut data = None;
    while let Some(row) = rows.next()? {
        let poll = data.get_or_insert_with(|| OutsidePoll {
            repo_id: None,
            missing_grant: false,
            first_created_at_by_number: BTreeMap::new(),
        });
        let expiry: i64 = row.get(1)?;
        let checked: i64 = row.get(2)?;
        let checked_lately =
            now.saturating_sub(HOUR_MS) < checked && checked <= now.saturating_add(CHECK_AHEAD_MS);
        if expiry > now && checked_lately {
            let repo_id = row.get(3)?;
            if poll.repo_id.is_some_and(|prior| prior != repo_id) {
                // Two computers can check opposite sides of a name transfer.
                // Wait for housekeeping to reconcile the proofs before using either.
                return Ok(Some(OutsidePoll {
                    repo_id: None,
                    missing_grant: false,
                    first_created_at_by_number: BTreeMap::new(),
                }));
            }
            poll.repo_id = Some(repo_id);
            let created_at: i64 = row.get(4)?;
            // The shared poll can publish if any watch is owed the event.
            // Each flow's lookup checks the creation time of its own watch.
            poll.first_created_at_by_number
                .entry(row.get(0)?)
                .and_modify(|first| *first = (*first).min(created_at))
                .or_insert(created_at);
        }
    }
    if data.is_none()
        && conn
            .query_row(
                "SELECT outside_github_watch FROM trigger_subscriptions WHERE subscription_id=?1",
                [subscription],
                |r| r.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false)
    {
        data = Some(OutsidePoll {
            repo_id: None,
            missing_grant: false,
            first_created_at_by_number: BTreeMap::new(),
        });
    }
    if let Some(poll) = &mut data {
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT connection_id,action FROM trigger_subscriptions WHERE subscription_id=?1",
                [subscription],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((connection, action)) = row {
            if !poll_grant(conn, BASAL, &connection, &action, now)? {
                poll.repo_id = None;
                poll.missing_grant = true;
            }
        }
    }
    Ok(data)
}

// Positive matches must name the Basal module, never a wildcard grantee or an
// agent grant. The operator may grant several selectors on the one connection.
pub(super) fn poll_grant(
    conn: &Connection,
    grantee: &str,
    connection: &str,
    action: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM call_grants g, json_each(g.action_selectors) a
         WHERE g.principal=?1 AND g.connection_id=?2 AND g.grantee_principal=?3
           AND g.authority_kind='poll' AND g.agent_id IS NULL
           AND (g.expires_at IS NULL OR g.expires_at>?4) AND a.value=?5)",
        params![OWNER, connection, grantee, now, action],
        |r| r.get(0),
    )
}

pub(super) fn retire_after_removing(
    conn: &Connection,
    predicate: &str,
    args: impl rusqlite::Params + Clone,
) -> rusqlite::Result<usize> {
    let mut lookup = conn.prepare(&format!(
        "SELECT DISTINCT subscription_id FROM github_outside_watches WHERE {predicate}"
    ))?;
    let ids = lookup
        .query_map(args.clone(), |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let removed = conn.execute(
        &format!("DELETE FROM github_outside_watches WHERE {predicate}"),
        args,
    )?;
    for id in ids {
        conn.execute(
            "UPDATE trigger_subscriptions SET status='retired',generation=generation+1
            WHERE subscription_id=?1 AND status<>'retired'
              AND NOT EXISTS (SELECT 1 FROM github_outside_watches WHERE subscription_id=?1)",
            [&id],
        )?;
    }
    Ok(removed)
}

impl PlexusStore {
    pub(crate) fn outside_watch_poll(
        &self,
        subscription: &str,
        now: i64,
    ) -> Result<Option<OutsidePoll>, StoreError> {
        self.inner
            .with_read(|conn| outside_watch_poll_on_conn(conn, subscription, now))
    }

    /// Whether a flow began to follow one of the watch's items after `at`.
    pub(crate) fn outside_watch_starts_after(
        &self,
        subscription: &str,
        at: i64,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM github_outside_watches
                 WHERE subscription_id=?1 AND created_at_ms>?2)",
                (subscription, at),
                |row| row.get(0),
            )
        })
    }

    pub(crate) fn outside_watch_check_grants(
        &self,
        key: &WatchKey,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| check_grants(conn, key, now))
    }

    pub(crate) fn outside_watch_existing(
        &self,
        scope: &CallScope,
        key: &WatchKey,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        self.inner.with_read(|conn| existing(conn, scope, key, now))
    }

    pub(crate) fn outside_watch_insert(
        &self,
        scope: &CallScope,
        key: &WatchKey,
        expiry: i64,
        repo_id: i64,
        checked_at: i64,
        prepared: &TriggerSubscription,
    ) -> Result<Result<i64, WatchError>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let now = now_ms();
            let (connection, action) = key.kind.poll();
            if !check_grants(conn, key, now)? {
                return Ok(Err(WatchError::GrantMissing));
            }
            if let Some(expiry) = existing(conn, scope, key, now)? {
                audit_ensure(conn, scope, "outside")?;
                return Ok(Ok(expiry));
            }
            if expiry <= now {
                return Ok(Err(WatchError::InvalidRequest));
            }
            let (total, for_agent): (i64, i64) = conn.query_row(
                "SELECT count(*), count(CASE WHEN agent_id=?1 THEN 1 END)
                 FROM github_outside_watches WHERE expires_at_ms>?2", params![scope.agent_id, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if total >= 25 || for_agent >= 5 {
                return Ok(Err(WatchError::Limit));
            }
            if super::subscriptions_store::recheck_watch_preconditions(conn, OWNER, connection, &[(action, Some(&prepared.schema_hash))])?.is_some() {
                return Ok(Err(WatchError::ReadUnavailable));
            }
            // A vendor name may have been reassigned. A fresh proof must not
            // turn an older watch into consent for a different repository.
            if !poll_grant(conn, OWNER, connection, action, now)? {
                return Ok(Err(WatchError::GrantMissing));
            }
            retire_after_removing(conn, "repository=?1 AND repo_id<>?2", params![key.repository, repo_id])?;
            let shared = conn.query_row("SELECT w.subscription_id FROM github_outside_watches w
                JOIN trigger_subscriptions s ON s.subscription_id=w.subscription_id
                WHERE w.repository=?1 AND w.kind=?2 AND s.status<>'retired' LIMIT 1",
                params![key.repository, key.kind.as_str()], |r| r.get::<_, String>(0)).optional()?;
            let subscription = if let Some(shared) = shared {
                shared
            } else {
                // Older activity cannot be delivered to the first watch. Seed at
                // the same time the watch starts, with the normal overlap so the
                // first `since` includes issues updated in the creation second.
                let cursor_state = if key.kind == WatchKind::Issue && prepared.cursor_kind == "ordered_timestamp" {
                    crate::poller::ordered_timestamp_initial_cursor(now).to_string()
                } else {
                    prepared.cursor_state.to_string()
                };
                let id = format!("watch_{}", crate::jcs::sha256_hex(
                    serde_json::to_string(&(OWNER, connection, &key.repository, key.kind.as_str())).expect("string tuple").as_bytes(),
                ));
                conn.execute("INSERT INTO trigger_subscriptions
                    (subscription_id,principal,connection_id,action,cadence_s,cursor_kind,cursor_state,fixed_args,schema_hash,status,generation,created_at_ms,outside_github_watch)
                    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'active',0,?10,1)
                    ON CONFLICT(subscription_id) DO UPDATE SET status='active',suspended_reason=NULL,
                        project_id=iif(project_source='entorhinal',NULL,project_id),
                        project_source=nullif(project_source,'entorhinal'),
                        cursor_state=excluded.cursor_state,last_polled_at_ms=NULL,last_success_at_ms=NULL,
                        consecutive_vendor_failures=0,generation=trigger_subscriptions.generation+1",
                    params![id, OWNER, connection, action, CADENCE_S, prepared.cursor_kind,
                         cursor_state, prepared.fixed_args.to_string(), prepared.schema_hash, now])?;
                id
            };
            conn.execute("UPDATE github_outside_watches SET last_public_check_at_ms=?2,
                last_public_attempt_at_ms=MAX(last_public_attempt_at_ms,?2) WHERE repository=?1 AND last_public_check_at_ms<?2",
                params![key.repository, checked_at])?;
            conn.execute("INSERT INTO github_outside_watches
                (flow_id,agent_id,repository,kind,number,expires_at_ms,subscription_id,created_at_ms,last_public_check_at_ms,last_public_attempt_at_ms,repo_id)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10)
                ON CONFLICT(flow_id,repository,kind,number) DO UPDATE SET agent_id=excluded.agent_id,
                expires_at_ms=excluded.expires_at_ms,subscription_id=excluded.subscription_id,created_at_ms=excluded.created_at_ms,
                last_public_check_at_ms=excluded.last_public_check_at_ms,last_public_attempt_at_ms=excluded.last_public_attempt_at_ms,repo_id=excluded.repo_id
                WHERE github_outside_watches.expires_at_ms<=?8",
                params![scope.flow_id, scope.agent_id, key.repository, key.kind.as_str(), key.number_key(), expiry, subscription, now, checked_at, repo_id])?;
            audit_ensure(conn, scope, "outside")?;
            Ok(Ok(expiry))
        })
    }

    pub(crate) fn outside_watch_end(
        &self,
        scope: &CallScope,
        key: &WatchKey,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let removed = existing(conn, scope, key, now)?.is_some();
            // One whose time is over goes as well, or it would come back when the
            // clock is set back.
            retire_after_removing(
                conn,
                "flow_id=?1 AND agent_id=?2 AND repository=?3 AND kind=?4 AND number=?5",
                params![
                    scope.flow_id,
                    scope.agent_id,
                    key.repository,
                    key.kind.as_str(),
                    key.number_key()
                ],
            )?;
            let audit = audit_record(
                "end",
                BASAL,
                Some(scope),
                if removed { "ended" } else { "not_found" },
                true,
            );
            append_audit_on_conn(conn, &audit, None, None, Some(scope), None)?;
            Ok(removed)
        })
    }

    pub(crate) fn outside_watch_end_repository(&self, repository: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            retire_after_removing(conn, "repository=?1", [repository])?;
            Ok(())
        })
    }

    /// End the watches whose time is over. One whose repository couldn't be asked
    /// about lately stays: the computer was off, or GitHub didn't answer. It is
    /// neither polled nor read meanwhile, and it goes on where it stopped with the
    /// next answer that says public.
    ///
    /// The end itself only stops the poll. The watch is deleted later, because a
    /// deletion reaches the person's other computers and can't be taken back.
    pub(crate) fn expire_outside_watches(&self, now: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            retire_after_removing(
                conn,
                "expires_at_ms<=?1",
                [now.saturating_sub(KEEP_ENDED_MS)],
            )?;
            // A poll that a person or a removed connection stopped keeps its reason.
            conn.execute(
                "UPDATE trigger_subscriptions AS s SET status='retired',suspended_reason=?2,
                     generation=generation+1
                 WHERE s.outside_github_watch=1
                   AND (s.status='active' OR s.status='suspended' AND s.suspended_reason=?3)
                   AND EXISTS (SELECT 1 FROM github_outside_watches w
                       WHERE w.subscription_id=s.subscription_id)
                   AND NOT EXISTS (SELECT 1 FROM github_outside_watches w
                       WHERE w.subscription_id=s.subscription_id AND w.expires_at_ms>?1)",
                (now, ENDED, CIRCUIT_BREAKER_SUSPENSION_REASON),
            )?;
            // The clock was set back, so the time isn't over after all.
            conn.execute(
                "UPDATE trigger_subscriptions AS s SET status='active',suspended_reason=NULL,
                     generation=generation+1
                 WHERE s.outside_github_watch=1 AND s.status='retired' AND s.suspended_reason=?2
                   AND EXISTS (SELECT 1 FROM github_outside_watches w
                       WHERE w.subscription_id=s.subscription_id AND w.expires_at_ms>?1)",
                (now, ENDED),
            )?;
            // Older programs gave such a watch the repository's project. It
            // reports single items to a flow and stands for no project. The
            // label can also come with a shared record from another computer.
            conn.execute(
                "UPDATE trigger_subscriptions SET project_id=NULL,project_source=NULL
                 WHERE outside_github_watch=1 AND project_source='entorhinal'
                   AND status<>'retired'",
                [],
            )?;
            Ok(())
        })
    }

    pub(crate) fn outside_watch_rechecks_due(&self, now: i64) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT repository FROM github_outside_watches
                WHERE expires_at_ms>?1 GROUP BY repository HAVING MAX(last_public_attempt_at_ms)<=?2
                    -- A time that far ahead was written with a wrong clock.
                    OR MAX(last_public_attempt_at_ms)>?3
                ORDER BY MAX(last_public_attempt_at_ms), repository",
            )?;
            let rows = query.query_map(
                (
                    now,
                    now.saturating_sub(RECHECK_AFTER_MS),
                    now.saturating_add(CHECK_AHEAD_MS),
                ),
                |r| r.get(0),
            )?;
            rows.collect()
        })
    }

    pub(crate) fn reserve_outside_watch_recheck(
        &self,
        repository: &str,
        now: i64,
    ) -> Result<Option<bool>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let (attempt, check): (Option<i64>, Option<i64>) = conn.query_row(
                "SELECT MAX(last_public_attempt_at_ms),MAX(last_public_check_at_ms) FROM github_outside_watches WHERE repository=?1 AND expires_at_ms>?2",
                (repository, now), |r| Ok((r.get(0)?, r.get(1)?)))?;
            let due = |at: &i64| {
                *at <= now.saturating_sub(RECHECK_AFTER_MS) || *at > now.saturating_add(CHECK_AHEAD_MS)
            };
            let Some(attempt) = attempt.filter(due) else {
                return Ok(None);
            };
            conn.execute("UPDATE github_outside_watches SET last_public_attempt_at_ms=?2 WHERE repository=?1", (repository, now))?;
            Ok(Some(check == Some(attempt)))
        })
    }

    pub(crate) fn confirm_outside_watch_recheck(
        &self,
        repository: &str,
        repo_id: i64,
        now: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            retire_after_removing(conn, "repository=?1 AND repo_id<>?2", (repository, repo_id))?;
            conn.execute(
                "UPDATE github_outside_watches SET last_public_check_at_ms=?2
                WHERE repository=?1 AND last_public_attempt_at_ms=?2",
                (repository, now),
            )?;
            Ok(())
        })
    }
}

fn existing(
    conn: &Connection,
    scope: &CallScope,
    key: &WatchKey,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row("SELECT expires_at_ms FROM github_outside_watches
        WHERE flow_id=?1 AND agent_id=?2 AND repository=?3 AND kind=?4 AND number=?5 AND expires_at_ms>?6",
        params![scope.flow_id, scope.agent_id, key.repository, key.kind.as_str(), key.number_key(), now], |r| r.get(0)).optional()
}

fn audit_ensure(conn: &Connection, scope: &CallScope, outcome: &str) -> rusqlite::Result<()> {
    let audit = audit_record("ensure", BASAL, Some(scope), outcome, true);
    append_audit_on_conn(conn, &audit, None, None, Some(scope), None)
}

fn check_grants(conn: &Connection, key: &WatchKey, now: i64) -> rusqlite::Result<bool> {
    let (connection, poll) = key.kind.poll();
    Ok(poll_grant(conn, BASAL, connection, poll, now)?
        && poll_grant(conn, BASAL, connection, key.kind.item_read(), now)?
        && poll_grant(conn, BASAL, PUBLIC_CONNECTION, PUBLIC_CHECK, now)?)
}
