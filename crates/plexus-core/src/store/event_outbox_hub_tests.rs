use super::{
    open_sqlite, pending_after_query,
    tests::{commit, headers, input, store, subscription},
    PlexusStore, MIGRATIONS,
};
use serde_json::json;

#[test]
fn hub_migration_preserves_published_versions_and_queues_only_pending_records() {
    let scratch = crate::test_scratch::Scratch::database("hub-outbox-upgrade");
    let descriptor =
        crate::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
    let before_hub = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 91)
        .unwrap();
    let inner = open_sqlite(&descriptor).unwrap();
    inner.migrate("plexus", &MIGRATIONS[..before_hub]).unwrap();
    inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO trigger_events (event_id,principal,connection_id,subscription_id,
                vendor_event_id,payload_hash,payload,kind,observed_at_ms,created_at_ms)
             VALUES ('first','direct','conn','sub','first','hash','{}','event',1,1),
                    ('second','direct','conn','sub','second','hash','{}','event',1,1);
             INSERT INTO event_outbox (event_key,event_id,event_name,repo_id,repo,created_at_ms,
                published_at_ms,published_v2_at_ms,body_v1,agent,envelope_v2,digest_v2)
             VALUES (printf('%064x',1),'first','github_issue_changed',1,'owner/repo',1,
                     123,124,'{}','agent','{}','digest'),
                    (printf('%064x',2),'second','github_issue_changed',1,'owner/repo',1,
                     125,NULL,'{}','agent','{}','digest');",
            )
        })
        .unwrap();
    drop(inner);
    let store = PlexusStore::open(&descriptor).unwrap();
    let pending = store.pending_hub_events(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_key, format!("{:064x}", 2));
    assert!(store
        .drain_event_outbox_version_after(10, 2, None)
        .unwrap()
        .is_empty());
    store.consume_hub_event(&pending[0]).unwrap();
    assert!(store
        .drain_event_outbox_version_after(10, 1, None)
        .unwrap()
        .is_empty());
    let notices = store.drain_event_outbox_version_after(10, 2, None).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0.published_at_ms, Some(125));
    assert_eq!(notices[0].0.envelope_v2.as_deref(), Some("{}"));
    assert_eq!(notices[0].0.notice_agent.as_deref(), Some("agent"));
}

#[test]
fn keyset_drain_pages_ties_strictly_and_uses_partial_searches() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    for n in 1..=5 {
        commit(
            &store,
            "a",
            &[input(
                &json!({"number":n}),
                &format!("{n:064x}"),
                &headers("p"),
            )],
        );
    }
    store
        .inner
        .with_conn_fenced(|conn| conn.execute("UPDATE event_outbox SET created_at_ms=7", []))
        .unwrap();
    for event in store.pending_hub_events(5).unwrap() {
        store.consume_hub_event(&event).unwrap();
    }
    for version in [1, 2] {
        let first = store
            .drain_event_outbox_version_after(2, version, None)
            .unwrap();
        let second = store
            .drain_event_outbox_version_after(2, version, Some(&first[1].1))
            .unwrap();
        let third = store
            .drain_event_outbox_version_after(2, version, Some(&second[1].1))
            .unwrap();
        assert_eq!(
            third.len(),
            1,
            "keyset pages must neither skip nor repeat tied timestamps"
        );
        let keys: Vec<_> = first
            .iter()
            .chain(&second)
            .chain(&third)
            .map(|(_, cursor)| cursor.event_key.clone())
            .collect();
        assert_eq!(
            keys,
            (1..=5).map(|n| format!("{n:064x}")).collect::<Vec<_>>()
        );
        assert!(store
            .drain_event_outbox_version_after(2, version, Some(&third[0].1))
            .unwrap()
            .is_empty());
        let plan = store
            .inner
            .with_read(|conn| {
                let mut query = conn.prepare(&format!(
                    "EXPLAIN QUERY PLAN {}",
                    pending_after_query(version)
                ))?;
                let rows = query
                    .query_map(rusqlite::params![2, 7, first[1].1.event_key], |row| {
                        row.get::<_, String>(3)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows.join("; "))
            })
            .unwrap();
        println!("keyset v{version}: {plan}");
        assert!(
            plan.contains(&format!(
                "SEARCH o USING INDEX idx_event_outbox_local_v{version}"
            )),
            "keyset drain must SEARCH the ordered partial index: {plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"));
    }
}
