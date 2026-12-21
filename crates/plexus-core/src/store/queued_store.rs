//! FIFO admission for Plexus's fenced SQLite writes.

use cortexkit_store::{Migration, MigrationOutcome, StorageDescriptor, StoreError};
use rusqlite::{Connection, Transaction};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Condvar, Mutex, PoisonError,
};

pub(super) struct SqliteStore {
    sqlite: cortexkit_store::SqliteStore,
    writers: WriterQueue,
    pub(super) overview_changes: tokio::sync::watch::Sender<super::OverviewChanges>,
    fleet_work_queued: Arc<AtomicBool>,
    pub(super) fleet_work: tokio::sync::Notify,
    handles_queued: Arc<AtomicBool>,
    pub(super) handles_changed: tokio::sync::Notify,
    pub(super) local_only_watches: AtomicUsize,
}

pub(super) fn open_sqlite(descriptor: &StorageDescriptor) -> Result<SqliteStore, StoreError> {
    Ok(SqliteStore {
        sqlite: cortexkit_store::open_sqlite(descriptor)?,
        writers: WriterQueue::default(),
        overview_changes: tokio::sync::watch::Sender::new(super::OverviewChanges::default()),
        fleet_work_queued: Default::default(),
        fleet_work: Default::default(),
        handles_queued: Default::default(),
        handles_changed: Default::default(),
        local_only_watches: Default::default(),
    })
}

impl SqliteStore {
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
        if self.handles_queued.swap(false, Ordering::Relaxed) && result.is_ok() {
            self.handles_changed.notify_one();
        }
        result.map(after)
    }

    /// Connection-local triggers observe every enqueue, including writes made
    /// by persistent SQLite triggers. Signal only after the writer commits.
    pub(super) fn watch_committed_changes(&self) -> Result<(), StoreError> {
        let queued = self.fleet_work_queued.clone();
        let handles_queued = self.handles_queued.clone();
        // The function and TEMP triggers belong only to the writer connection.
        // Registering them doesn't need a fence on the persistent database.
        self.sqlite.with_conn(|conn| {
            conn.create_scalar_function(
                "plexus_note_fleet_work", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| { queued.store(true, Ordering::Relaxed); Ok(0) },
            )?;
            conn.create_scalar_function(
                "plexus_note_github_handle", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| { handles_queued.store(true, Ordering::Relaxed); Ok(0) },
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
                 CREATE TEMP TRIGGER plexus_github_handle_added AFTER INSERT ON main.github_app_handle
                    BEGIN SELECT plexus_note_github_handle(); END;
                 CREATE TEMP TRIGGER plexus_github_handle_changed AFTER UPDATE OF status,credential_reference ON main.github_app_handle
                    BEGIN SELECT plexus_note_github_handle(); END;
                 CREATE TEMP TRIGGER plexus_github_handle_removed AFTER DELETE ON main.github_app_handle
                    BEGIN SELECT plexus_note_github_handle(); END;",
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
            .wait_timeout_while(tickets, std::time::Duration::from_secs(5), |tickets| {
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
