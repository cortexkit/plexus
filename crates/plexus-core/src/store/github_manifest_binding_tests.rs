use super::*;
use crate::storage::MIGRATIONS;
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

#[test]
fn migration_60_forward_rollback_and_reforward_preserves_proposals() {
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "manifest-migration".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: crate::test_scratch::store_path(),
        },
    };
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 60).unwrap();
    let older = &MIGRATIONS[..boundary];
    // Stop at 60 so later migrations don't change the forward step count.
    let through_60 = &MIGRATIONS[..=boundary];
    inner.migrate("plexus", older).unwrap();
    let old_write = |id: &str| {
        inner.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id) VALUES (?1,?1,7,'github_app:'||?1,'enabled','direct',?1)",[id])?;
        Ok(())
    }).unwrap()
    };
    old_write("before");
    assert_eq!(inner.migrate("plexus", through_60).unwrap().applied, 1);
    inner.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,manifest_version,manifest_sha256,statement_b64url,expires_at_ms,state,card_id,present,revision) VALUES ('before','org/repo','before','proposal',29,'hash','statement',12345,'pending','card',1,7)",[])?;
        Ok(())
    }).unwrap();
    let expected = inner.with_read(|conn|conn.query_row("SELECT app_handle_id,repository,agent_id,proposal_id,manifest_version,manifest_sha256,statement_b64url,expires_at_ms,state,card_id,present,revision,0,NULL FROM github_manifest_binding",[],row)).unwrap();
    let rollback = inner.migrate("plexus", older).unwrap();
    assert!(rollback.store_ahead());
    assert_eq!(rollback.applied, 0);
    old_write("during-rollback");
    assert_eq!(inner.migrate("plexus", through_60).unwrap().applied, 0);
    let actual = inner.with_read(|conn|conn.query_row("SELECT app_handle_id,repository,agent_id,proposal_id,manifest_version,manifest_sha256,statement_b64url,expires_at_ms,state,card_id,present,revision,0,NULL FROM github_manifest_binding",[],row)).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(
        inner
            .with_read(|conn| conn
                .query_row("SELECT count(*) FROM github_app_handle", [], |r| r
                    .get::<_, i64>(0)))
            .unwrap(),
        2
    );
}

/// Several records share the proposal of one card. A program from before this
/// step names its columns and never relied on the index, so it keeps writing.
#[test]
fn migration_101_lets_records_share_a_proposal_and_keeps_older_writers_working() {
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "manifest-shared-proposal".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: crate::test_scratch::store_path(),
        },
    };
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 101).unwrap();
    inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    let old_write = |repository: &str| {
        inner.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,state,card_id,present) VALUES ('app',?1,'agent','proposal','pending','card',1)", [repository])
        })
    };
    inner.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id) VALUES ('app','agent',7,'github_app:app','enabled','direct','c')", [])
    }).unwrap();
    old_write("org/a").unwrap();
    assert!(old_write("org/b").is_err());

    let migrated = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
    assert_eq!(migrated.applied, 1);
    old_write("org/b").unwrap();
    let records = inner
        .with_read(|conn| {
            conn.prepare("SELECT app_handle_id,repository,agent_id,proposal_id,manifest_version,manifest_sha256,statement_b64url,expires_at_ms,state,card_id,present,revision,card_approved,refusal_code FROM github_manifest_binding ORDER BY repository")?
                .query_map([], row)?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap();
    let saved: Vec<_> = records
        .iter()
        .map(|r| {
            (
                r.repository.as_str(),
                r.proposal_id.as_deref(),
                &r.refusal_code,
            )
        })
        .collect();
    assert_eq!(
        saved,
        [
            ("org/a", Some("proposal"), &None),
            ("org/b", Some("proposal"), &None)
        ]
    );
}
