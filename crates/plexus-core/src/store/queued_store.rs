//! FIFO admission for Plexus's fenced SQLite writes.

use cortexkit_store::{Migration, MigrationOutcome, StorageDescriptor, StoreError};
use rusqlite::{Connection, Transaction};
use std::sync::{Condvar, Mutex, PoisonError};

pub(super) struct SqliteStore {
    sqlite: cortexkit_store::SqliteStore,
    writers: WriterQueue,
    pub(super) overview_changes: tokio::sync::watch::Sender<super::OverviewChanges>,
}

pub(super) fn open_sqlite(descriptor: &StorageDescriptor) -> Result<SqliteStore, StoreError> {
    let sqlite = cortexkit_store::open_sqlite(descriptor)?;
    // Some calls' arguments are cleared once they settle. Zero the space a row
    // gives up, so an overwritten value does not linger in a page's free space.
    sqlite.with_conn(|conn| conn.pragma_update(None, "secure_delete", true))?;
    Ok(SqliteStore {
        sqlite,
        writers: WriterQueue::default(),
        overview_changes: tokio::sync::watch::Sender::new(super::OverviewChanges::default()),
    })
}

impl SqliteStore {
    /// Copy the write-ahead log into the database and empty it, in a writer
    /// turn. Answers false when a reader kept the log from being emptied.
    pub(super) fn truncate_wal(&self) -> Result<bool, StoreError> {
        let _turn = self.writers.enter();
        self.sqlite.with_conn(|conn| {
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|busy| busy == 0)
        })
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
        #[cfg(test)]
        super::counted_store::record(true);
        // A sweep can otherwise reacquire SQLite's writer mutex ahead of a
        // queued request on every iteration, even with short transactions.
        let _turn = self.writers.enter();
        self.sqlite.with_conn_fenced(work)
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
            self.overview_changes.send_modify(|signal| {
                signal.structure = signal.structure.wrapping_add(1);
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
