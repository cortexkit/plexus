use super::*;
use crate::test_scratch::Scratch;

const LEGACY_ROWS: &str = "
    INSERT INTO connections (connection_id,principal,app_key,status,resource_filters,created_at_ms,updated_at_ms)
    VALUES ('mail','owner-a','fixture','active','{}',1,1), ('mail','owner-b','fixture','active','{}',1,1);
    INSERT INTO recipient_allowlist (principal,connection_id,agent_id,recipient) VALUES
        ('owner-a','mail',NULL,'Person <USER@bücher.example>'),
        ('owner-a','mail',NULL,'user@xn--bcher-kva.example'),
        ('owner-a','mail','agent-a','agent@example.com'),
        ('owner-b','mail','agent-b','agent@example.com'),
        ('owner-b','mail',NULL,'other@example.com'),
        ('owner-b','mail',NULL,'not an address');
    INSERT INTO action_requests (principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,elicitation_id) VALUES
        ('owner-a','pending','mail','send','{}','schema','agent-a','pending',9999999999999,1,'card-1'),
        ('owner-a','approved','mail','send','{}','schema','agent-a','approved',9999999999999,1,'card-2'),
        ('owner-b','uncarded','mail','send','{}','schema','agent-b','pending',9999999999999,1,NULL),
        ('owner-b','consumed','mail','send','{}','schema','agent-b','consumed',9999999999999,1,'card-3');
    INSERT INTO federated_card_records (id,peer_fingerprint,pairing_id,peer_class,claim_kind,canonical_claim_identity,owner_principal,subject,action,args_digest,selector,scope,filed_scope_json,state,card_ref,standing_choices_offered)
        VALUES ('paired','fp','pair','computer','agent','{}','owner-a','invoke:mail','send','digest','agent','write','{}','pending','card-4',1);";

fn legacy_store() -> (Scratch, StorageDescriptor) {
    let scratch = Scratch::database("allowlist-upgrade");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let store = open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 73).unwrap();
    store.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    store
        .with_conn_fenced(|conn| conn.execute_batch(LEGACY_ROWS))
        .unwrap();
    (scratch, descriptor)
}

fn strings(conn: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare(sql)?.query_map([], |r| r.get(0))?.collect()
}

#[test]
fn allowlist_upgrade_converts_rules_and_settles_cards_only_once() {
    let (_scratch, descriptor) = legacy_store();
    let store = PlexusStore::open(&descriptor).unwrap();
    let snapshot = |store: &PlexusStore| {
        store.sql_for_test(|conn| {
        assert!(strings(conn, "SELECT name FROM sqlite_master WHERE name='recipient_allowlist'")?.is_empty());
        assert_eq!(strings(conn, "SELECT owner || '/' || connection_id || '/' || holder_kind || '/' || coalesce(holder_id, '-') || '/' || value FROM target_rules WHERE rule_id GLOB 'plxr_?*' AND action='*' AND kind='email' AND scope='exact' AND effect='allow' AND made_by='migration' AND revoked_at_ms IS NULL ORDER BY 1")?, [
            "owner-a/mail/agent/agent-a/agent@example.com", "owner-a/mail/module/-/user@xn--bcher-kva.example",
            "owner-b/mail/agent/agent-b/agent@example.com", "owner-b/mail/module/-/other@example.com",
        ]);
        let audit = strings(conn, "SELECT principal || '/' || connection_id FROM audit_journal WHERE gate='ceremony' AND reason_code='legacy_recipient_unparseable'")?;
        assert_eq!(audit, ["owner-b/mail"]);
        assert_eq!(strings(conn, "SELECT request_id || '/' || status FROM action_requests ORDER BY 1")?, ["approved/expired", "consumed/consumed", "pending/expired", "uncarded/expired"]);
        assert_eq!(strings(conn, "SELECT request_id FROM upgrade_card_withdrawals ORDER BY 1")?, ["approved", "pending"]);
        assert_eq!(strings(conn, "SELECT state FROM federated_card_records")?, ["retired"]);
        Ok((strings(conn, "SELECT rule_id FROM target_rules ORDER BY 1")?, strings(conn, "SELECT CAST(journal_id AS TEXT) FROM audit_journal ORDER BY 1")?))
    })
    };
    let first = snapshot(&store);
    drop(store);
    assert_eq!(first, snapshot(&PlexusStore::open(&descriptor).unwrap()));
}

#[test]
fn allowlist_upgrade_rolls_back_if_interrupted_before_commit() {
    let (_scratch, descriptor) = legacy_store();
    let inner = open_sqlite(&descriptor).unwrap();
    inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER interrupt_upgrade BEFORE UPDATE OF state ON federated_card_records
         BEGIN SELECT RAISE(ABORT,'interrupt conversion before commit'); END;",
            )
        })
        .unwrap();
    drop(inner);
    assert!(
        matches!(PlexusStore::open(&descriptor), Err(err) if err.to_string().contains("interrupt conversion before commit"))
    );
    let inner = open_sqlite(&descriptor).unwrap();
    inner
        .with_conn_fenced(|conn| {
            assert_eq!(
                strings(
                    conn,
                    "SELECT CAST(count(*) AS TEXT) FROM recipient_allowlist"
                )?,
                ["6"]
            );
            for table in ["target_rules", "upgrade_card_withdrawals", "audit_journal"] {
                assert_eq!(
                    strings(conn, &format!("SELECT CAST(count(*) AS TEXT) FROM {table}"))?,
                    ["0"]
                );
            }
            assert_eq!(
                strings(
                    conn,
                    "SELECT status FROM action_requests WHERE request_id='approved'"
                )?,
                ["approved"]
            );
            conn.execute_batch("DROP TRIGGER interrupt_upgrade")
        })
        .unwrap();
    drop(inner);
    let store = PlexusStore::open(&descriptor).unwrap();
    store.sql_for_test(|conn| {
        assert_eq!(
            strings(conn, "SELECT CAST(count(*) AS TEXT) FROM target_rules")?,
            ["4"]
        );
        assert_eq!(
            strings(conn, "SELECT state FROM federated_card_records")?,
            ["retired"]
        );
        assert!(strings(
            conn,
            "SELECT name FROM sqlite_master WHERE name='recipient_allowlist'"
        )?
        .is_empty());
        Ok(())
    });
}
