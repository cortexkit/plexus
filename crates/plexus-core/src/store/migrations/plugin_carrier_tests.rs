use super::*;
use crate::grant_journal::{self, Revocation};
use crate::storage::{plexus_store_descriptor, PlexusStore};
use crate::test_scratch::Scratch;
use rusqlite::Connection;
use serde_json::{json, Value};

fn seed(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
INSERT INTO app_manifests (principal,key,schema_version,content_hash,manifest_json,ingested_at_ms,status,plugin_package)
VALUES ('system','ck__test',1,'hash','{}',1,'active','@cortexkit/plugin-test');
INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
VALUES ('direct','plugin-test','ck__test','active',1,1),
       ('someone-else','plugin-test','ck__test','active',1,1),
       ('direct','not-installed','ck__test','active',1,1);
INSERT INTO catalog_plugin_installs (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id)
VALUES ('@cortexkit/plugin-test','1.0','hash','archive','ck__test','plugin-test','v1');
INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,authority_kind,
                   risk_ceiling,action_selectors,expires_at,generation,created_at_ms)
VALUES ('direct','module','plugin-test','reserved:prefrontal',NULL,'invoke','write','["read","edit"]',NULL,2,1),
       ('direct','agent','plugin-test','reserved:prefrontal','A','invoke','read','["read"]',123,3,2),
       ('direct','other-kind','plugin-test','reserved:prefrontal',NULL,'poll','read','["read"]',NULL,1,1),
       ('direct','other-grantee','plugin-test','reserved:other',NULL,'invoke','read','["read"]',NULL,1,1),
       ('someone-else','other-owner','plugin-test','reserved:prefrontal',NULL,'invoke','read','["read"]',NULL,1,1),
       ('direct','other-connection','not-installed','reserved:prefrontal',NULL,'invoke','read','["read"]',NULL,1,1);
INSERT INTO plugin_grant_sources (grant_id,source_kind,source_id) VALUES ('module','install_review','v1');
"#,
    )
}

fn grants(conn: &Connection) -> Vec<Value> {
    conn.prepare(
        "SELECT json_array(grant_id, grantee_principal, principal, connection_id, agent_id,
                authority_kind, risk_ceiling, action_selectors, expires_at, generation, created_at_ms)
         FROM grants ORDER BY grant_id",
    )
    .unwrap()
    .query_map([], |row| row.get::<_, String>(0))
    .unwrap()
    .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
    .collect()
}

fn migrated_grants(conn: &Connection) -> Vec<Value> {
    let mut expected = grants(conn);
    for row in &mut expected {
        if ["module", "agent", "other-kind"].contains(&row[0].as_str().unwrap()) {
            row[1] = json!("reserved:basal");
        }
    }
    expected
}

fn pre_move_store() -> Scratch {
    let scratch = Scratch::database("plugin-carrier-before-move");
    let descriptor = plexus_store_descriptor(scratch.path().to_str().unwrap());
    let store = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 86).unwrap();
    store.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    store.with_conn_fenced(|conn| seed(conn)).unwrap();
    scratch
}

#[test]
fn moves_only_prefrontal_grants_on_owned_plugin_connections_in_place() {
    let path = pre_move_store();
    let expected = migrated_grants(&Connection::open(path.path()).unwrap());
    let store = PlexusStore::open(&plexus_store_descriptor(path.path().to_str().unwrap())).unwrap();
    store.sql_for_test(|conn| {
        assert_eq!(grants(conn), expected);
        conn.execute_batch(PLUGIN_CARRIER_MOVE)?;
        assert_eq!(grants(conn), expected, "the move must be idempotent");
        let source: String = conn.query_row(
            "SELECT source_id FROM plugin_grant_sources WHERE grant_id='module'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(source, "v1");
        let revocations: i64 =
            conn.query_row("SELECT count(*) FROM grant_revocations", [], |row| {
                row.get(0)
            })?;
        assert_eq!(revocations, 0, "moving a grant must not revoke it");
        Ok(())
    });
}

#[test]
fn revoked_plugin_grants_stay_revoked_when_upgrading_a_restored_backup() {
    let path = pre_move_store();
    let revoked = |id: &str| Revocation {
        principal: "direct".into(),
        grant_id: id.into(),
        revoked_at_ms: 10,
    };
    let conn = Connection::open(path.path()).unwrap();
    // The backup already includes this revocation but predates the module revoke.
    grant_journal::apply(&conn, &revoked("agent")).unwrap();
    drop(conn);
    let journal = path.path().with_file_name(grant_journal::NAME);
    grant_journal::ensure(&journal).unwrap();
    grant_journal::append(&journal, &revoked("agent")).unwrap();
    grant_journal::append(&journal, &revoked("module")).unwrap();
    let descriptor = plexus_store_descriptor(path.path().to_str().unwrap());
    for _ in 0..2 {
        let store = PlexusStore::open(&descriptor).unwrap();
        store.sql_for_test(|conn| {
            assert!(grants(conn)
                .iter()
                .all(|row| row[0] != "module" && row[0] != "agent"));
            let revocations: Vec<(String, String)> = conn
                .prepare(
                    "SELECT grant_id, grantee_principal FROM grant_revocations ORDER BY grant_id",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(
                revocations,
                [
                    ("agent".into(), "reserved:prefrontal".into()),
                    ("module".into(), "reserved:basal".into()),
                ],
            );
            Ok(())
        });
        assert!(store.catalog_plugin_grant_agents().unwrap().contains("A"));
    }
}

#[test]
fn offline_import_moves_grants_from_a_pre_move_backup() {
    let backup = pre_move_store();
    let target = Scratch::directory("plugin-carrier-import");
    let imported = target.join("store.db");
    let source = Connection::open(backup.path()).unwrap();
    let expected = migrated_grants(&source);
    drop(source);
    crate::import_store::import_store(backup.path(), &imported).unwrap();
    assert_eq!(grants(&Connection::open(imported).unwrap()), expected);
}
