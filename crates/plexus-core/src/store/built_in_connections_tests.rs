use super::*;
use crate::test_scratch::Scratch;

const GREP: &BuiltInConnection = &BUILT_IN_CONNECTIONS[0];

fn install_manifest(store: &PlexusStore) {
    let manifest = crate::ingest_value(crate::manifest::catalog_fixture("grep_app.jsonc")).unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    store.ensure_default_search_grants().unwrap();
}

fn fixture() -> PlexusStore {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    install_manifest(&store);
    store
}

fn connection(store: &PlexusStore, id: &str, status: &str) {
    store
        .insert_connection(OWNER, id, GREP.app_key, status, &serde_json::json!({}))
        .unwrap();
}

fn step(store: &PlexusStore) -> Option<BuiltInStep> {
    store.built_in_connection_step(GREP).unwrap()
}

fn unfinished(store: &PlexusStore, caller: Option<&str>) -> bool {
    store
        .built_in_connection_unfinished(GREP.app_key, caller, now_ms())
        .unwrap()
}

/// Every column of every connection.
fn rows(store: &PlexusStore) -> Vec<Vec<rusqlite::types::Value>> {
    store.sql_for_test(|conn| {
        let mut statement = conn.prepare("SELECT * FROM connections ORDER BY connection_id")?;
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
            .collect();
        rows
    })
}

fn seed_action(store: &PlexusStore, schema: Value) {
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: OWNER.into(),
            connection_id: GREP.connection_id.into(),
            name: GREP.action.into(),
            title: None,
            schema_hash: crate::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
}

#[test]
fn an_existing_connection_in_any_state_is_left_alone_and_settles_the_matter() {
    for id in ["operator-made", GREP.connection_id] {
        for status in ["pending", "active", "degraded", "disabled", "revoked"] {
            let store = fixture();
            connection(&store, id, status);
            let before = rows(&store);
            assert_eq!(step(&store), None, "{id} {status}");
            assert_eq!(rows(&store), before, "{id} {status}");
            assert!(!unfinished(&store, None));
            // Settled for good: its later deletion doesn't make a new one.
            store.sql_for_test(|conn| conn.execute("DELETE FROM connections", []));
            assert_eq!(step(&store), None, "{id} {status} deleted");
        }
    }
}

#[test]
fn an_unfinished_connection_resumes_until_someone_removes_it() {
    let store = fixture();
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
    // Stopped before the row was written: nobody removed anything.
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
    connection(&store, GREP.connection_id, "pending");
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
    let set = |status: &str| {
        store.sql_for_test(|conn| conn.execute("UPDATE connections SET status=?1", [status]))
    };
    for status in ["active", "degraded"] {
        set(status);
        assert_eq!(step(&store), Some(BuiltInStep::Discover), "{status}");
    }

    for removal in ["revoked", "disabled", "deleted", "replaced"] {
        let store = fixture();
        assert_eq!(step(&store), Some(BuiltInStep::Connect));
        connection(&store, GREP.connection_id, "active");
        match removal {
            "deleted" => {
                store
                    .delete_connection(OWNER, GREP.connection_id, true)
                    .unwrap();
            }
            "replaced" => connection(&store, "operator-made", "active"),
            status => {
                store.sql_for_test(|conn| {
                    conn.execute("UPDATE connections SET status=?1", [status])
                });
            }
        }
        let before = rows(&store);
        assert!(!unfinished(&store, None), "{removal}");
        assert_eq!(step(&store), None, "{removal}");
        assert_eq!(rows(&store), before, "{removal}");
    }
}

#[test]
fn only_a_pinned_action_finishes_and_only_label_holders_are_told_to_wait() {
    let store = fixture();
    let prefrontal = Some("reserved:prefrontal");
    assert!(unfinished(&store, prefrontal));
    assert!(!unfinished(&store, Some("reserved:aft")));
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
    assert!(!store.finish_built_in_connection(GREP).unwrap());
    connection(&store, GREP.connection_id, "active");
    assert!(!store.finish_built_in_connection(GREP).unwrap());
    seed_action(&store, catalog_store::placeholder_catalog_schema());
    assert!(
        !store.finish_built_in_connection(GREP).unwrap(),
        "the open schema before discovery is not a pin"
    );
    assert!(unfinished(&store, prefrontal));
    seed_action(&store, serde_json::json!({"type":"object"}));
    assert!(!unfinished(&store, prefrontal));
    assert!(store.finish_built_in_connection(GREP).unwrap());
    assert!(!store.finish_built_in_connection(GREP).unwrap());
    assert_eq!(step(&store), None);
    let audits: Vec<_> = store
        .list_audit(OWNER)
        .unwrap()
        .into_iter()
        .filter(|row| row.action.as_deref() == Some("auto_connected"))
        .collect();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].actor, "plexus");
    assert_eq!(audits[0].connection_id.as_deref(), Some(GREP.connection_id));
}

/// A database backup may be older than the connection, and says nothing about
/// it. The journal beside the database still does.
#[test]
fn a_restored_older_store_does_not_make_a_removed_connection_again() {
    let scratch = Scratch::directory("built-in-connection-restore");
    let path = scratch.join("store.db");
    let backup = scratch.join("before.db");
    let descriptor = plexus_store_descriptor(path.to_str().unwrap());
    let store = PlexusStore::open(&descriptor).unwrap();
    install_manifest(&store);
    store
        .inner
        .with_conn(|conn| conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]))
        .unwrap();
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
    connection(&store, GREP.connection_id, "active");
    seed_action(&store, serde_json::json!({"type":"object"}));
    assert!(store.finish_built_in_connection(GREP).unwrap());
    store.revoke_connection(OWNER, GREP.connection_id).unwrap();
    drop(store);

    let restarted = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(step(&restarted), None);
    drop(restarted);
    for sidecar in ["store.db-wal", "store.db-shm"] {
        let _ = std::fs::remove_file(scratch.join(sidecar));
    }
    std::fs::copy(backup, &path).unwrap();
    let restored = PlexusStore::open(&descriptor).unwrap();
    assert!(restored.list_connections(OWNER).unwrap().is_empty());
    assert_eq!(step(&restored), None);
    assert!(!unfinished(&restored, None));
}

/// A damaged database is replaced by an empty one. The journal beside it says
/// what somebody removed, and nobody removed this connection.
#[test]
fn a_lost_store_gets_its_connection_back_unless_somebody_removed_it() {
    for removed in [false, true] {
        let scratch = Scratch::directory("built-in-connection-lost-store");
        let path = scratch.join("store.db");
        let descriptor = plexus_store_descriptor(path.to_str().unwrap());
        let store = PlexusStore::open(&descriptor).unwrap();
        install_manifest(&store);
        assert_eq!(step(&store), Some(BuiltInStep::Connect));
        connection(&store, GREP.connection_id, "active");
        seed_action(&store, serde_json::json!({"type":"object"}));
        assert!(store.finish_built_in_connection(GREP).unwrap());
        if removed {
            store
                .delete_connection(OWNER, GREP.connection_id, true)
                .unwrap();
        }
        assert_eq!(step(&store), None);
        drop(store);
        for file in ["store.db", "store.db-wal", "store.db-shm"] {
            let _ = std::fs::remove_file(scratch.join(file));
        }

        let empty = PlexusStore::open(&descriptor).unwrap();
        install_manifest(&empty);
        let expected = (!removed).then_some(BuiltInStep::Connect);
        assert_eq!(step(&empty), expected, "removed: {removed}");
    }
}

#[test]
fn a_catalog_without_the_service_leaves_the_matter_open() {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    assert_eq!(step(&store), None);
    assert!(!unfinished(&store, None));
    install_manifest(&store);
    assert_eq!(step(&store), Some(BuiltInStep::Connect));
}
