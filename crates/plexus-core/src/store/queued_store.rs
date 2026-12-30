//! FIFO admission for Plexus's fenced SQLite writes.

use cortexkit_store::{
    MarkedChain, MarkedOutcome, Migration, MigrationOutcome, StorageDescriptor, StoreError,
};
use rusqlite::{Connection, Transaction};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Condvar, Mutex, PoisonError,
};

pub(super) struct SqliteStore {
    sqlite: cortexkit_store::SqliteStore,
    writers: WriterQueue,
    pub(super) overview_changes: tokio::sync::watch::Sender<super::OverviewChanges>,
    target_rules_changed: Arc<AtomicBool>,
    fleet_work_queued: Arc<AtomicBool>,
    pub(super) fleet_work: tokio::sync::Notify,
    pub(super) history_reports_ready: tokio::sync::Notify,
    pub(super) local_only_watches: AtomicUsize,
    pub(super) mail_limits_known: AtomicBool,
    /// See [`super::granted_scopes`].
    pub(super) granted_scopes: Mutex<BTreeMap<String, super::granted_scopes::Scopes>>,
    pub(super) github_app_sign_in: Mutex<Option<super::github_app::AppSignIn>>,
    /// See [`super::catalog_store::CompleteListing`].
    pub(super) catalog_listings: super::catalog_store::CompleteListings,
}

pub(super) fn open_sqlite(descriptor: &StorageDescriptor) -> Result<SqliteStore, StoreError> {
    cortexkit_store::open_sqlite(descriptor).map(SqliteStore::new)
}

impl SqliteStore {
    pub(super) fn new(sqlite: cortexkit_store::SqliteStore) -> Self {
        Self {
            sqlite,
            writers: WriterQueue::default(),
            overview_changes: tokio::sync::watch::Sender::new(super::OverviewChanges::default()),
            target_rules_changed: Default::default(),
            fleet_work_queued: Default::default(),
            fleet_work: Default::default(),
            history_reports_ready: Default::default(),
            local_only_watches: Default::default(),
            mail_limits_known: Default::default(),
            granted_scopes: Default::default(),
            github_app_sign_in: Default::default(),
            catalog_listings: Default::default(),
        }
    }

    pub(super) fn offline_connection<T>(
        &self,
        work: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.sqlite.with_conn_mut(work)
    }
    /// For the stores of [`crate::test_scratch::open_store`] only.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn never_wait_for_the_disk(&self) -> Result<(), StoreError> {
        self.sqlite
            .with_conn(|conn| conn.pragma_update(None, "synchronous", "OFF"))
    }

    pub(super) fn with_read<T>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        #[cfg(test)]
        super::counted_store::record(false);
        self.sqlite.with_read(work)
    }

    pub(super) fn with_conn_fenced<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.with_conn_fenced_after(work, std::convert::identity)
    }

    pub(super) fn with_conn_fenced_after<T, R>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
        after: impl FnOnce(T) -> R,
    ) -> Result<R, StoreError> {
        #[cfg(test)]
        super::counted_store::record(true);
        // A sweep can otherwise reacquire SQLite's writer mutex ahead of a
        // queued request on every iteration, even with short transactions.
        let _turn = self.writers.enter();
        let result = self.sqlite.with_conn_fenced(work);
        if self.fleet_work_queued.swap(false, Ordering::Relaxed) && result.is_ok() {
            self.fleet_work.notify_one();
        }
        if self.target_rules_changed.swap(false, Ordering::Relaxed) && result.is_ok() {
            self.mark_overview_structure();
        }
        result.map(after)
    }

    /// Connection-local triggers observe changes even inside a larger write,
    /// such as when a card answer adds standing rules. Signal only after commit.
    pub(super) fn watch_committed_changes(&self) -> Result<(), StoreError> {
        let queued = self.fleet_work_queued.clone();
        let target_rules = self.target_rules_changed.clone();
        // The function and TEMP triggers belong only to the writer connection.
        // Registering them doesn't need a fence on the persistent database.
        self.sqlite.with_conn(|conn| {
            conn.create_scalar_function(
                "plexus_note_fleet_work", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| { queued.store(true, Ordering::Relaxed); Ok(0) },
            )?;
            conn.create_scalar_function(
                "plexus_note_target_rules", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| { target_rules.store(true, Ordering::Relaxed); Ok(0) },
            )?;
            conn.execute_batch(
                "CREATE TEMP TRIGGER plexus_watch_edit_queued AFTER INSERT ON main.fleet_watch_edits
                    BEGIN SELECT plexus_note_fleet_work(); END;
                 CREATE TEMP TRIGGER plexus_watch_cursor_queued AFTER INSERT ON main.fleet_watch_cursors
                    BEGIN SELECT plexus_note_fleet_work(); END;
                 CREATE TEMP TRIGGER plexus_watch_events_published AFTER UPDATE OF hub_phase ON main.event_outbox
                    WHEN OLD.hub_phase=0 AND NEW.hub_phase<>0
                      AND EXISTS (SELECT 1 FROM fleet_watch_cursors)
                      AND NOT EXISTS (SELECT 1 FROM event_outbox WHERE hub_phase=0)
                     BEGIN SELECT plexus_note_fleet_work(); END;
                 CREATE TEMP TRIGGER plexus_watch_rule_added AFTER INSERT ON main.target_rules
                     WHEN NEW.owner='direct' AND NEW.revoked_at_ms IS NULL
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_rule_revoked AFTER UPDATE OF revoked_at_ms ON main.target_rules
                     WHEN NEW.owner='direct' AND (OLD.revoked_at_ms IS NULL) <> (NEW.revoked_at_ms IS NULL)
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_rule_deleted AFTER DELETE ON main.target_rules
                     WHEN OLD.owner='direct' AND OLD.revoked_at_ms IS NULL
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_shared_deny_added AFTER INSERT ON main.fleet_denies
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_shared_deny_gone AFTER DELETE ON main.fleet_denies
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_shared_allow_added AFTER INSERT ON main.fleet_allows
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_shared_allow_gone AFTER DELETE ON main.fleet_allows
                     BEGIN SELECT plexus_note_target_rules(); END;
                 -- Paused permissions are on the Permissions page too, and in no table.
                 CREATE TEMP TRIGGER plexus_watch_paused_records AFTER UPDATE ON main.fleet_guard
                     WHEN CASE WHEN json_valid(OLD.state_json)
                               THEN json_extract(OLD.state_json,'$.caught_up') IS NOT OLD.fleet_id END
                       OR CASE WHEN json_valid(NEW.state_json)
                               THEN json_extract(NEW.state_json,'$.caught_up') IS NOT NEW.fleet_id END
                     BEGIN SELECT plexus_note_target_rules(); END;
                 -- So are those that wait for the person's check. A document has format 3 while
                 -- it holds one that was given with a tap.
                 CREATE TEMP TRIGGER plexus_watch_tapped_records AFTER UPDATE ON main.fleet_guard
                     WHEN CASE WHEN json_valid(OLD.state_json)
                               THEN json_extract(OLD.state_json,'$.format')=3 END
                       OR CASE WHEN json_valid(NEW.state_json)
                               THEN json_extract(NEW.state_json,'$.format')=3 END
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_agent_retired AFTER INSERT ON main.fleet_retired_agents
                     BEGIN SELECT plexus_note_target_rules(); END;
                 CREATE TEMP TRIGGER plexus_watch_agent_back AFTER DELETE ON main.fleet_retired_agents
                     BEGIN SELECT plexus_note_target_rules(); END;",
            )?;
            Ok(())
        })?;
        let count = self.with_read(|conn| {
            conn.query_row("SELECT count(*) FROM fleet_watch_local_only", [], |row| {
                row.get::<_, u32>(0)
            })
        })?;
        self.local_only_watches
            .store(count as usize, Ordering::Relaxed);
        Ok(())
    }

    /// Tag only transactions that can change the overview projection. The
    /// generation advances after commit, not on rollback or an empty write.
    pub(super) fn with_overview_write<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.with_overview_write_if(|conn| {
            let before = conn.total_changes();
            let value = work(conn)?;
            Ok((value, conn.total_changes() != before))
        })
    }

    /// Let the write report a projection change when row counts cannot distinguish one.
    pub(super) fn with_overview_write_if<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<(T, bool)>,
    ) -> Result<T, StoreError> {
        let (value, changed) = self.with_conn_fenced(work)?;
        if changed {
            self.mark_overview_structure();
        }
        Ok(value)
    }

    /// Report an overview projection change that a write decided on itself,
    /// for example after it cleared in-memory state the overview reads.
    pub(super) fn mark_overview_structure(&self) {
        self.overview_changes.send_modify(|signal| {
            signal.structure = signal.structure.wrapping_add(1);
        });
    }

    /// Like `with_overview_write`, for a write that changes only search limits.
    pub(super) fn with_search_limit_write<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let (value, changed) = self.with_conn_fenced(|conn| {
            let before = conn.total_changes();
            let value = work(conn)?;
            Ok((value, conn.total_changes() != before))
        })?;
        if changed {
            self.overview_changes.send_modify(|signal| {
                signal.limits = signal.limits.wrapping_add(1);
            });
        }
        Ok(value)
    }

    pub(super) fn wake_overview_counts(&self) {
        self.overview_changes.send_modify(|signal| {
            signal.counts = signal.counts.wrapping_add(1);
        });
    }

    pub(super) fn migrate(
        &self,
        namespace: &str,
        migrations: &[Migration],
    ) -> Result<MigrationOutcome, StoreError> {
        self.sqlite.migrate(namespace, migrations)
    }

    pub(super) fn migrate_marked(
        &self,
        namespace: &str,
        chain: MarkedChain<'_>,
    ) -> Result<MarkedOutcome, StoreError> {
        self.sqlite.migrate_marked(namespace, chain)
    }

    #[cfg(test)]
    pub(super) fn with_conn<T>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        super::counted_store::record(false);
        self.sqlite.with_conn(work)
    }

    #[cfg(test)]
    pub(super) fn wait_for_queued_writer_for_test(&self) -> bool {
        let tickets = self.writers.tickets.lock().unwrap();
        let (tickets, _) = self
            .writers
            .changed
            .wait_timeout_while(tickets, crate::bounded::HANG_GUARD, |tickets| {
                tickets.next.wrapping_sub(tickets.serving) < 2
            })
            .unwrap();
        tickets.next.wrapping_sub(tickets.serving) >= 2
    }
}

#[derive(Default)]
struct WriterQueue {
    tickets: Mutex<Tickets>,
    changed: Condvar,
}

#[derive(Default)]
struct Tickets {
    next: u64,
    serving: u64,
}

impl WriterQueue {
    fn enter(&self) -> WriterTurn<'_> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = tickets.next;
        tickets.next = tickets.next.wrapping_add(1);
        #[cfg(test)]
        self.changed.notify_all();
        drop(
            self.changed
                .wait_while(tickets, |tickets| ticket != tickets.serving)
                .unwrap_or_else(PoisonError::into_inner),
        );
        WriterTurn(self)
    }
}

struct WriterTurn<'a>(&'a WriterQueue);

impl Drop for WriterTurn<'_> {
    fn drop(&mut self) {
        let mut tickets = self
            .0
            .tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        tickets.serving = tickets.serving.wrapping_add(1);
        // Any ticket may be woken first, so wake all and let the next ticket win.
        self.0.changed.notify_all();
    }
}
