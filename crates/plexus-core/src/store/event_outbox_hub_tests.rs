use super::{
    open_sqlite, pending_after_query, prunable_event_range_sql,
    tests::{commit, headers, input, store, subscription},
    OutboxVersion, PlexusStore, MIGRATIONS,
};
use crate::poller::{UNACKED_MAX_AGE_MS, UNACKED_MAX_ROWS};
use serde_json::json;

#[test]
fn peer_retention_prunes_aged_and_excess_rows_but_protects_pending_notices() {
    let watcher = store();
    let peer = store();
    let sub = "remote-watch";
    subscription(&watcher, sub, "ordered_timestamp");
    let now = crate::now_ms();
    let day = 86_400_000;
    let key = |number| format!("{number:064x}");
    for (number, age) in [
        (1, UNACKED_MAX_AGE_MS + day),
        (2, 10 * day),
        (3, UNACKED_MAX_AGE_MS + 15 * day),
    ] {
        commit(
            &watcher,
            sub,
            &[input(
                &json!({"number":number}),
                &key(number),
                &headers("p"),
            )],
        );
        let event = watcher
            .pending_hub_events(3)
            .unwrap()
            .into_iter()
            .find(|event| event.event_key == key(number))
            .unwrap();
        peer.consume_hub_event(&event).unwrap();
        let at = now - age;
        peer.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE trigger_events SET created_at_ms=?2 WHERE event_key=?1",
                    (key(number), at),
                )
            })
            .unwrap();
        peer.mark_events_published(&[&key(number)], OutboxVersion::V1, at)
            .unwrap();
        if number == 1 {
            // A terminal v2 notice no longer protects the body. Removing it
            // could mark a coverage gap on the watcher, but not on the peer.
            peer.mark_outbox_unpublishable(&key(number), OutboxVersion::V2, "notice_invalid", at)
                .unwrap();
        } else if number == 2 {
            peer.mark_events_published(&[&key(number)], OutboxVersion::V2, at)
                .unwrap();
        }
    }
    assert!(peer.subscription("direct", sub).unwrap().is_none());
    peer.inner.with_read(|conn| {
        for aged in [true, false] {
            let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {}", prunable_event_range_sql(aged)))?;
            let plan = query.query_map(rusqlite::params!["direct", sub, now - 7 * day, 0, now - UNACKED_MAX_AGE_MS, 10, 0], |row| row.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(plan.iter().any(|line| line.contains("SEARCH e USING INDEX idx_trigger_events_subscription (principal=? AND subscription_id=? AND created_at_ms")), "peer age/count pruning must seek the subscription/time range: {plan:?}");
        }
        Ok(())
    }).unwrap();
    assert_eq!(
        peer.prune_all_events(UNACKED_MAX_AGE_MS, UNACKED_MAX_ROWS, now)
            .unwrap(),
        1
    );
    assert!(!peer.canonical_event_exists(&key(1)).unwrap());
    assert!(peer.canonical_event_exists(&key(2)).unwrap());
    assert!(peer.canonical_event_exists(&key(3)).unwrap());
    assert_eq!(
        peer.prune_all_events(UNACKED_MAX_AGE_MS, 1, now).unwrap(),
        1
    );
    assert!(!peer.canonical_event_exists(&key(2)).unwrap());
    assert!(peer.canonical_event_exists(&key(3)).unwrap());
    let counts = peer
        .inner
        .with_read(|conn| {
            conn.query_row(
                "SELECT count(*), count(*) FILTER (WHERE kind='gap') FROM trigger_events",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
        })
        .unwrap();
    assert_eq!(counts, (1, 0));
}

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

/// After a handover the new watcher can publish an event this computer stored
/// long ago. Refusing it would block every later event behind it.
#[test]
fn an_event_stored_without_its_notice_row_is_accepted_and_not_told_again() {
    for (case, sql) in [
        ("same key", "DELETE FROM event_outbox"),
        (
            "same content, stored before events had keys",
            "DELETE FROM event_outbox; UPDATE trigger_events SET event_key=NULL",
        ),
    ] {
        let store = store();
        subscription(&store, "a", "ordered_timestamp");
        commit(
            &store,
            "a",
            &[input(
                &json!({"number":1}),
                &format!("{:064x}", 1),
                &headers("p"),
            )],
        );
        let event = store.pending_hub_events(1).unwrap().remove(0);
        store
            .inner
            .with_conn_fenced(|conn| conn.execute_batch(sql))
            .unwrap();
        assert_eq!(
            store.consume_hub_event(&event).unwrap(),
            crate::storage::hub_events::HubConsumeOutcome::Committed,
            "{case}"
        );
        for version in [1, 2] {
            assert!(
                store
                    .drain_event_outbox_version_after(10, version, None)
                    .unwrap()
                    .is_empty(),
                "{case}: a known event must not be told again"
            );
        }
    }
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
