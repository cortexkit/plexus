use crate::storage::{plexus_store_descriptor, MIGRATIONS};

/// What a store of the version before knows about its group, its permissions and its rules.
const BEFORE: &str = "
INSERT INTO fleet_guard (state_json, fleet_id, machine_id)
    VALUES ('{\"format\":1}', 'fleet-example', '0000000000000000000000000000000a');
INSERT INTO fleet_allows (package, agent_id, action, definition_digest, grant_id, record_digest, row_key)
    VALUES ('@example/plugin-mail', 'agent_cedar', 'tool.unasked:save_note', 'd', 'g', 'r', 'k');
INSERT INTO plugin_grant_sources (grant_id, source_kind, source_id)
    VALUES ('plg_1', 'fleet_record', 'rec');
";

fn rows(store: &cortexkit_store::SqliteStore, table: &str) -> i64 {
    store
        .with_read(|conn| {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
        })
        .unwrap()
}

/// Catches a migration that asks an updated computer about anything by itself, or that changes
/// what it has.
#[test]
fn migration_110_adds_empty_tables_and_is_idempotent() {
    let scratch = crate::test_scratch::Scratch::database("keep-migration");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let index = MIGRATIONS.iter().position(|m| m.version == 110).unwrap();
    let store = cortexkit_store::open_sqlite(&descriptor).unwrap();
    store.migrate("plexus", &MIGRATIONS[..index]).unwrap();
    store
        .with_conn_fenced(|conn| conn.execute_batch(BEFORE))
        .unwrap();
    let applied = store.migrate("plexus", &MIGRATIONS[..=index]).unwrap();
    assert_eq!((applied.applied, applied.recorded), (1, 110));
    for table in [
        "fleet_keep_groups",
        "fleet_keep",
        "fleet_keep_cards",
        "fleet_keep_records",
    ] {
        assert_eq!(rows(&store, table), 0, "{table}");
    }
    for table in ["fleet_guard", "fleet_allows", "plugin_grant_sources"] {
        assert_eq!(rows(&store, table), 1, "{table}");
    }
    store
        .with_conn_fenced(|conn| {
            conn.execute_batch("INSERT INTO fleet_keep_groups (fleet_id) VALUES ('fleet-example')")
        })
        .unwrap();
    let again = store.migrate("plexus", &MIGRATIONS[..=index]).unwrap();
    assert_eq!(again.applied, 0);
    assert_eq!(rows(&store, "fleet_keep_groups"), 1);
    // A state that this version doesn't know must not get in: nothing would ever end it.
    let unknown = store.with_conn_fenced(|conn| {
        conn.execute_batch(
            "INSERT INTO fleet_keep (fleet_id, package, agent_id, action, state)
             VALUES ('fleet-example', 'p', 'a', 'access', 'later')",
        )
    });
    assert!(unknown.is_err());
}
