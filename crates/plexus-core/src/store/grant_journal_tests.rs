//! What opening a store does with the journal of revoked grants beside it.

use super::*;
use crate::grant_journal;
use crate::test_scratch::Scratch;
use cortexkit_store::open_sqlite;
use rusqlite::Connection;
use std::path::{Path, PathBuf};

/// A store with one grant, `g`, and no journal yet.
fn store_with_a_grant() -> Scratch {
    let scratch = Scratch::database("grant-journal");
    let store = open_sqlite(&descriptor(scratch.path())).unwrap();
    store.migrate("plexus", MIGRATIONS).unwrap();
    store
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                 VALUES ('direct','c','app','active',1,2);
                 INSERT INTO grants(principal,grant_id,connection_id,grantee_principal,risk_ceiling,authority_kind,created_at_ms)
                 VALUES ('direct','g','c','consumer','read','poll',1);",
            )
        })
        .unwrap();
    scratch
}

fn descriptor(path: &Path) -> StorageDescriptor {
    plexus_store_descriptor(path.to_str().unwrap())
}

fn journal(store: &Scratch) -> PathBuf {
    store.path().with_file_name(grant_journal::NAME)
}

fn count(store: &Path, table: &str) -> i64 {
    Connection::open(store)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn write_revocation(store: &Scratch, id: &str) {
    std::fs::write(
        journal(store),
        format!("{{\"principal\":\"direct\",\"grant_id\":\"{id}\",\"revoked_at_ms\":123}}\n"),
    )
    .unwrap();
}

#[test]
fn a_revocation_is_in_the_journal_before_the_grant_is_deleted() {
    let scratch = store_with_a_grant();
    let conn = Connection::open(scratch.path()).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_delete BEFORE DELETE ON grants BEGIN SELECT RAISE(ABORT, 'injected failure after journal sync'); END;").unwrap();
    let store = PlexusStore::open(&descriptor(scratch.path())).unwrap();
    assert!(store.revoke_grant("direct", "g").is_err());
    let entries = grant_journal::read(&journal(&scratch)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].grant_id, "g");
    assert_eq!(count(scratch.path(), "grants"), 1);
    assert_eq!(count(scratch.path(), "grant_revocations"), 0);
    conn.execute_batch("DROP TRIGGER fail_delete").unwrap();
    assert!(store.revoke_grant("direct", "g").unwrap());
    assert_eq!(count(scratch.path(), "grants"), 0);
    assert_eq!(count(scratch.path(), "grant_revocations"), 1);
    assert_eq!(grant_journal::read(&journal(&scratch)).unwrap().len(), 2);
}

#[test]
fn a_first_open_creates_an_empty_journal() {
    let scratch = Scratch::database("grant-journal-fresh");
    drop(PlexusStore::open(&descriptor(scratch.path())).unwrap());
    assert_eq!(std::fs::read(journal(&scratch)).unwrap(), b"");
}

#[test]
fn an_open_removes_a_restored_grant_that_was_revoked() {
    let scratch = store_with_a_grant();
    write_revocation(&scratch, "g");
    for _ in 0..2 {
        drop(PlexusStore::open(&descriptor(scratch.path())).unwrap());
        assert_eq!(count(scratch.path(), "grants"), 0);
        assert_eq!(count(scratch.path(), "grant_revocations"), 1);
    }
}

#[test]
fn a_revocation_of_an_unknown_grant_changes_nothing() {
    let scratch = store_with_a_grant();
    write_revocation(&scratch, "missing");
    drop(PlexusStore::open(&descriptor(scratch.path())).unwrap());
    assert_eq!(count(scratch.path(), "grants"), 1);
}

#[test]
fn a_malformed_journal_refuses_the_open_and_leaves_the_database_alone() {
    let scratch = store_with_a_grant();
    std::fs::write(journal(&scratch), b"bad\n").unwrap();
    let before = std::fs::read(scratch.path()).unwrap();
    let error = PlexusStore::open(&descriptor(scratch.path()))
        .err()
        .expect("must refuse malformed journal");
    assert!(error.to_string().contains("line 1"), "{error}");
    assert_eq!(std::fs::read(scratch.path()).unwrap(), before);
}

#[test]
fn an_open_without_revocations_takes_no_write_fence() {
    for empty_file in [false, true] {
        let source = store_with_a_grant();
        // The copy already completed its migration. Only journal replay is
        // allowed to write the fence when it is opened again.
        drop(PlexusStore::open(&descriptor(source.path())).unwrap());
        open_sqlite(&descriptor(source.path()))
            .unwrap()
            .with_conn(|conn| conn.execute_batch("UPDATE cortexkit_fence SET epoch=98 WHERE id=0"))
            .unwrap();
        let copy = Scratch::database("grant-journal-copy");
        Connection::open_with_flags(source.path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
            .unwrap();
        assert!(!journal(&copy).exists());
        if empty_file {
            std::fs::write(journal(&copy), b"").unwrap();
        }
        let epoch = || -> i64 {
            Connection::open(copy.path())
                .unwrap()
                .query_row("SELECT epoch FROM cortexkit_fence WHERE id=0", [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        // A database copy keeps its fence epoch (98). Opening a store with no
        // revocations to replay must write nothing, so that epoch must still
        // read 98 afterwards: any fenced write stamps the writer's own epoch.
        let store = PlexusStore::open(&descriptor(copy.path()))
            .expect("opening without revocations must not take the write fence");
        assert_eq!(epoch(), 98);
        assert_eq!(count(copy.path(), "grants"), 1);
        assert_eq!(std::fs::read(journal(&copy)).unwrap(), b"");
        drop(store);
        // Prove the epoch check above can fail: a real fenced write on the same
        // copy succeeds (the store raises a copied lease past the database's
        // epoch on open) and moves the epoch past 98.
        open_sqlite(&descriptor(copy.path()))
            .unwrap()
            .with_conn_fenced(|_| Ok(()))
            .expect("a fenced write on a copied store succeeds");
        assert!(
            epoch() > 98,
            "a fenced write must move the copied epoch, or the check above proves nothing"
        );
    }
}
