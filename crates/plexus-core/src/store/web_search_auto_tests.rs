use crate::storage::MIGRATIONS;

#[test]
fn migration_59_forward_rollback_and_reforward_preserves_consent() {
    let descriptor = crate::storage::plexus_store_descriptor(crate::test_scratch::store_path());
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 59)
        .unwrap();
    let prior = &MIGRATIONS[..boundary];
    // Through 59 only, so later migrations don't change the counts this
    // test asserts.
    let through = &MIGRATIONS[..=boundary];
    inner.migrate("plexus", prior).unwrap();
    inner.with_conn_fenced(|conn| conn.execute_batch("INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms) VALUES ('direct','before','fixture','active',1,1)")).unwrap();
    assert_eq!(inner.migrate("plexus", through).unwrap().applied, 1);
    inner.with_conn_fenced(|conn| conn.execute_batch("INSERT INTO web_search_auto_connections VALUES ('direct','exa','apikey:exa','incarnation',1,'before',2,3)")).unwrap();
    let rollback = inner.migrate("plexus", prior).unwrap();
    assert!(rollback.store_ahead());
    assert_eq!(rollback.applied, 0);
    inner.with_conn_fenced(|conn| conn.execute_batch("INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms) VALUES ('direct','older-write','fixture','active',1,1)")).unwrap();
    assert_eq!(inner.migrate("plexus", through).unwrap().applied, 0);
    let counts: (i64, String, i64, i64) = inner
        .with_read(|conn| {
            Ok((
                conn.query_row("SELECT COUNT(*) FROM connections", [], |row| row.get(0))?,
                conn.query_row(
                    "SELECT connection_id FROM web_search_auto_connections",
                    [],
                    |row| row.get(0),
                )?,
                conn.query_row(
                    "SELECT appended_at_ms FROM web_search_auto_connections",
                    [],
                    |row| row.get(0),
                )?,
                conn.query_row(
                    "SELECT revoked_at_ms FROM web_search_auto_connections",
                    [],
                    |row| row.get(0),
                )?,
            ))
        })
        .unwrap();
    assert_eq!(counts, (2, "before".into(), 2, 3));
}

#[test]
fn legacy_search_recovery_requires_automatic_provenance_and_a_surviving_connection() {
    use super::{PlexusStore, SearchKey};
    let descriptor = crate::storage::plexus_store_descriptor(crate::test_scratch::store_path());
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 122)
        .unwrap();
    inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    inner.with_conn_fenced(|conn| {
        for id in ["cedar", "birch", "without-audit", "deleted", "removed-since"] {
            if id != "deleted" {
                conn.execute("INSERT INTO connections(principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                    VALUES ('direct',?1,'exa_rest','revoked',1,2)", [id])?;
            }
            conn.execute("INSERT INTO web_search_auto_connections VALUES ('direct','exa','apikey:exa',?1,1,?1,1,2)", [id])?;
            if id != "without-audit" {
                let action = if id == "birch" { "auto_person_revoked" } else { "auto_key_removed" };
                conn.execute("INSERT INTO audit_journal(ts,principal,actor,acting_principal,connection_id,action,decision,reason_code)
                    VALUES (2,'direct','plexus','direct',?1,?2,'ceremony',?2)", (id,action))?;
            }
        }
        Ok(())
    }).unwrap();
    drop(inner);
    let store = PlexusStore::open(&descriptor).unwrap();
    store.revoke_connection("direct", "removed-since").unwrap();
    for (id, expected) in [
        ("cedar", true),
        ("birch", false),
        ("without-audit", false),
        ("deleted", false),
        ("removed-since", false),
    ] {
        assert_eq!(
            store
                .restore_legacy_auto_search_connection("direct", id)
                .unwrap(),
            expected,
            "{id}"
        );
    }
    assert_eq!(
        store.connection("direct", "cedar").unwrap().unwrap().status,
        "active"
    );
    let key = SearchKey {
        provider: "exa".into(),
        credential_id: "apikey:exa".into(),
        incarnation: "cedar".into(),
        record_version: 1,
    };
    store
        .revoke_auto_search_connection("direct", &key, true)
        .unwrap();
    assert!(!store
        .restore_legacy_auto_search_connection("direct", "cedar")
        .unwrap());
}

/// A stored key connects its service without a question. A person who connects the
/// same service themselves starts anew.
#[test]
fn a_search_service_connected_by_itself_keeps_what_was_forbidden_in_a_lost_store() {
    use super::{PlexusStore, SearchKey};
    use crate::manifest::Risk;
    use crate::storage::{plexus_store_descriptor, Ceiling, DeleteConnectionOutcome};
    use crate::test_scratch::Scratch;

    const EXA: &str = "conn-exa";
    let connect = |store: &PlexusStore, by_itself: bool| {
        if by_itself {
            let key = SearchKey {
                provider: "exa".into(),
                credential_id: "apikey:exa".into(),
                incarnation: "one".into(),
                record_version: 1,
            };
            store
                .remember_auto_search_connection("direct", &key, EXA)
                .unwrap();
        }
        let ceiling = Ceiling {
            risk: Risk::Read,
            action_selectors: vec!["search".into()],
        };
        store
            .issue_binding_ticket(
                "direct",
                EXA,
                "exa_rest",
                "credential_reference",
                b"apikey:exa",
                &ceiling,
            )
            .unwrap()
            .unwrap();
    };
    let blocked = |store: &PlexusStore| -> bool {
        store.sql_for_test(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM policies WHERE connection_id=?1 AND effect='block')",
                [EXA],
                |row| row.get(0),
            )
        })
    };
    for by_itself in [true, false] {
        let db = Scratch::database("search-key-new-store");
        let open = || {
            let descriptor = plexus_store_descriptor(db.to_string_lossy());
            crate::test_scratch::open_store(&descriptor).unwrap()
        };
        let store = open();
        connect(&store, by_itself);
        store
            .set_policy("direct", EXA, "search", "block", None)
            .unwrap();
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", db.path().display()));
        }

        let store = open();
        connect(&store, by_itself);
        assert_eq!(blocked(&store), by_itself);

        // One that was removed from this very store takes its blocks along.
        assert!(matches!(
            store.delete_connection("direct", EXA, true).unwrap(),
            DeleteConnectionOutcome::Deleted { .. }
        ));
        connect(&store, by_itself);
        assert!(!blocked(&store), "{by_itself}");
    }
}
