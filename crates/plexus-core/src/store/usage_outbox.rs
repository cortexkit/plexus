//! Durable payload and retry state for Spending Tracker delivery.

use super::{Connection, PlexusStore, StoreError};
use crate::usage::Report;

const MAX_ROWS: i64 = 10_000;

#[derive(Default)]
pub(crate) struct Wake {
    pub(crate) ready: tokio::sync::Notify,
    // Keep the overflow episode in commit order across dispatch and drain threads.
    overflow: std::sync::Mutex<bool>,
}

pub(crate) struct Pending {
    pub(crate) producer_ref: String,
    pub(crate) params_json: String,
    pub(crate) next_attempt_at_ms: i64,
    pub(crate) failures: u32,
}

impl PlexusStore {
    pub(crate) fn write_usage_and_audit(
        &self,
        report: &Report<'_>,
        audit: impl FnOnce(&Connection) -> rusqlite::Result<()>,
    ) -> Result<(), StoreError> {
        let body = serde_json::to_string(report).expect("usage consists of strings and integers");
        let mut overflow = self
            .usage_outbox
            .overflow
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (inserted, dropped) = self.inner.with_conn_fenced(|conn| {
            audit(conn)?;
            let inserted = conn.execute(
                "INSERT INTO usage_outbox (producer_ref, params_json) VALUES (?1, ?2)
                 ON CONFLICT(producer_ref) DO NOTHING",
                (report.producer_ref, body),
            )? != 0;
            let dropped = if inserted {
                conn.execute(
                    "DELETE FROM usage_outbox WHERE sequence <= (
                        SELECT sequence FROM usage_outbox ORDER BY sequence DESC LIMIT 1 OFFSET ?1
                     )",
                    [MAX_ROWS],
                )? != 0
            } else {
                false
            };
            Ok((inserted, dropped))
        })?;
        if dropped && !*overflow {
            tracing::warn!(
                target: "scheduler",
                "Spending Tracker usage outbox is full; dropping its oldest reports"
            );
            *overflow = true;
        }
        if inserted {
            self.usage_outbox.ready.notify_one();
        }
        Ok(())
    }

    pub(crate) fn pending_usage(&self, limit: u32) -> Result<Vec<Pending>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT producer_ref, params_json, next_attempt_at_ms, failures FROM usage_outbox
                 ORDER BY next_attempt_at_ms, sequence LIMIT ?1",
            )?;
            let rows = query.query_map([limit], |row| {
                Ok(Pending {
                    producer_ref: row.get(0)?,
                    params_json: row.get(1)?,
                    next_attempt_at_ms: row.get(2)?,
                    failures: row.get(3)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Send at once what waits for longer than any retry does: its time was set
    /// with a wrong clock.
    pub(crate) fn hasten_misdated_usage(
        &self,
        longest_retry_ms: i64,
        now: i64,
    ) -> Result<(), StoreError> {
        let latest = now.saturating_add(longest_retry_ms);
        let any = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM usage_outbox WHERE next_attempt_at_ms>?1)",
                [latest],
                |row| row.get::<_, bool>(0),
            )
        })?;
        if any {
            self.inner.with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE usage_outbox SET next_attempt_at_ms=?2 WHERE next_attempt_at_ms>?1",
                    (latest, now),
                )
            })?;
        }
        Ok(())
    }

    pub(crate) fn reschedule_usage(
        &self,
        row: &Pending,
        retry_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE usage_outbox SET next_attempt_at_ms=?2, failures=?3 WHERE producer_ref=?1",
                (
                    &row.producer_ref,
                    retry_at_ms,
                    row.failures.saturating_add(1),
                ),
            )?;
            Ok(())
        })
    }

    pub(crate) fn remove_usage(&self, producer_ref: &str) -> Result<(), StoreError> {
        let mut overflow = self
            .usage_outbox
            .overflow
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.inner
            .with_conn_fenced(|conn| {
                let removed = conn.execute(
                    "DELETE FROM usage_outbox WHERE producer_ref=?1",
                    [producer_ref],
                )?;
                Ok(removed != 0)
            })
            .map(|removed| {
                if removed {
                    *overflow = false;
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_drops_oldest_and_clears_the_episode_after_delivery() {
        let path = crate::test_scratch::Scratch::database("usage-overflow");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            path.to_string_lossy(),
        ))
        .unwrap();
        store.sql_for_test(|conn| conn.execute(
            "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<?1)
             INSERT INTO usage_outbox (producer_ref, params_json) SELECT printf('seed-%05d', n), '{}' FROM seq",
            [MAX_ROWS],
        ));
        let overflow = || *store.usage_outbox.overflow.lock().unwrap();
        assert!(!overflow());
        for id in ["new-a", "new-b"] {
            store
                .write_usage_and_audit(&Report::request(id, "app", "action", 1, None), |_| Ok(()))
                .unwrap();
            assert!(overflow());
        }
        let pending = store.pending_usage(MAX_ROWS as u32 + 1).unwrap();
        assert_eq!(pending.len() as i64, MAX_ROWS);
        assert_eq!(pending[0].producer_ref, "seed-00003");
        assert_eq!(pending[pending.len() - 2].producer_ref, "new-a");
        assert_eq!(pending.last().unwrap().producer_ref, "new-b");
        store.remove_usage("seed-00001").unwrap();
        assert!(
            overflow(),
            "acknowledging a row already dropped does not make room"
        );
        store.remove_usage("seed-00003").unwrap();
        assert!(!overflow());
    }

    #[test]
    fn usage_and_dispatch_outcome_commit_or_roll_back_together() {
        let path = crate::test_scratch::Scratch::database("usage-atomic");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            path.to_string_lossy(),
        ))
        .unwrap();
        let append_audit = |conn: &Connection| {
            conn.execute("INSERT INTO audit_journal (ts, principal, actor, acting_principal, decision, reason_code)
                          VALUES (1, 'direct', 'direct', 'direct', 'allow', 'dispatched')", [])?;
            Ok(())
        };
        let count = || {
            store.sql_for_test(|conn| {
                conn.query_row("SELECT count(*) FROM audit_journal", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
        };
        store.sql_for_test(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_report BEFORE INSERT ON usage_outbox
            BEGIN SELECT RAISE(ABORT, 'fixture failure'); END",
            )
        });
        let report = Report::request("ref", "app", "action", 1, None);
        assert!(store.write_usage_and_audit(&report, append_audit).is_err());
        assert_eq!(count(), 0);
        assert!(store.pending_usage(1).unwrap().is_empty());
        store.sql_for_test(|conn| conn.execute_batch("DROP TRIGGER reject_report"));
        store.write_usage_and_audit(&report, append_audit).unwrap();
        assert_eq!(count(), 1);
        assert_eq!(store.pending_usage(1).unwrap()[0].producer_ref, "ref");
    }
}
