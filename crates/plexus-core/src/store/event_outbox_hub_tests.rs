use super::{
    open_sqlite, pending_after_query, prunable_event_range_sql,
    tests::{commit, headers, input, store, subscription},
    CanonicalEvent, OutboxVersion, PlexusStore, MIGRATIONS,
};
use crate::event_key::{
    GITHUB_ISSUE_CHANGED, GITHUB_PR_REVIEW_SUBMITTED, GITHUB_RELEASE_PUBLISHED,
};
use crate::poller::{UNACKED_MAX_AGE_MS, UNACKED_MAX_ROWS};
use serde_json::{json, Value};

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

const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Give `agent` the repository every event here is about, with the GitHub App
/// `<agent>-app` as its bot.
fn bind(store: &PlexusStore, agent: &str, status: &str) {
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO github_app_handle (app_handle_id,agent_id,app_id,
                    credential_reference,status,connection_principal,connection_id)
                 VALUES (?1,?1,1,'github_app:'||?1||'-app',?2,'direct','conn-'||?1)",
                (agent, status),
            )?;
            conn.execute(
                "INSERT INTO github_repo_binding(repository,app_handle_id)
                 VALUES ('oWnEr/rEpO',?1)
                 ON CONFLICT(repository) DO UPDATE SET app_handle_id=excluded.app_handle_id",
                [agent],
            )
        })
        .unwrap();
}

/// A computer that stores `payload` from GitHub itself, bound as `agent`.
fn watcher(agent: Option<&str>, payload: &Value, event_name: &str) -> PlexusStore {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    if let Some(agent) = agent {
        bind(&store, agent, "enabled");
    }
    let headers = headers("p");
    let mut input = input(payload, KEY, &headers);
    input.identity.as_mut().unwrap().event_name = event_name;
    commit(&store, "a", &[input]);
    store
}

fn stored(store: &PlexusStore) -> CanonicalEvent {
    store.canonical_event_by_key(KEY).unwrap().unwrap()
}

fn is_agent_bot(event: &CanonicalEvent) -> Value {
    let body: Value = serde_json::from_str(event.envelope_v2.as_ref().unwrap()).unwrap();
    body["author_is_agent_bot"].clone()
}

/// Everything about an event that doesn't depend on which computer stored it.
fn portable(store: &PlexusStore) -> impl PartialEq + std::fmt::Debug {
    let event = stored(store);
    (
        (event.notice_agent, event.envelope_v2, event.digest_v2),
        (event.body, event.digest, event.hub_omitted_bodies),
    )
}

fn issue_by(login: &str, account_type: &str) -> Value {
    // The title and the number past 2^53 change bytes if the envelope is
    // written with another serializer than the one that built it.
    json!({"number":9_007_199_254_740_993_u64,"title":"Lanterns \u{1F3EE} \"lit\"\n",
        "user":{"login":login,"type":account_type}})
}

#[test]
fn a_consumers_own_binding_addresses_the_notice_and_decides_author_ownership() {
    for watching in [None, Some("other")] {
        for (login, account_type, expected) in [
            ("Reader-App[bot]", "Bot", true),
            ("other-app[bot]", "Bot", false),
            // Only the v1 body tells that this isn't a bot account.
            ("reader-app[bot]", "User", false),
        ] {
            let case = format!("watched as {watching:?}, author {login} ({account_type})");
            let payload = issue_by(login, account_type);
            let watcher = watcher(watching, &payload, GITHUB_ISSUE_CHANGED);
            assert_eq!(stored(&watcher).notice_agent.as_deref(), watching, "{case}");
            let record = watcher.pending_hub_events(1).unwrap().remove(0);

            let peer = store();
            bind(&peer, "reader", "enabled");
            peer.consume_hub_event(&record).unwrap();
            let event = stored(&peer);
            assert_eq!(event.notice_agent.as_deref(), Some("reader"), "{case}");
            assert_eq!(is_agent_bot(&event), expected, "{case}");
            assert_eq!(
                event.digest_v2.unwrap(),
                crate::jcs::sha256_hex(event.envelope_v2.unwrap().as_bytes()),
                "{case}: the digest must cover the stored bytes"
            );
            for version in [1, 2] {
                let notices = peer
                    .drain_event_outbox_version_after(10, version, None)
                    .unwrap();
                assert_eq!(notices.len(), 1, "{case}");
                assert_eq!(notices[0].0.notice_agent.as_deref(), Some("reader"));
            }

            let twin = self::watcher(Some("reader"), &payload, GITHUB_ISSUE_CHANGED);
            assert_eq!(
                portable(&peer),
                portable(&twin),
                "{case}: consuming must store what watching with this binding stores"
            );
        }
    }
}

#[test]
fn a_consumer_without_an_enabled_binding_keeps_the_record_as_it_came() {
    let payload = issue_by("watcher-app[bot]", "Bot");
    for watching in [None, Some("watcher")] {
        let watcher = watcher(watching, &payload, GITHUB_ISSUE_CHANGED);
        let record = watcher.pending_hub_events(1).unwrap().remove(0);
        for status in [None, Some("disabled")] {
            let peer = store();
            if let Some(status) = status {
                bind(&peer, "reader", status);
            }
            peer.consume_hub_event(&record).unwrap();
            assert_eq!(
                portable(&peer),
                portable(&watcher),
                "watched as {watching:?}, local binding {status:?}"
            );
        }
    }
}

#[test]
fn a_kind_without_an_agent_header_ignores_the_consumers_binding() {
    for event_name in [GITHUB_RELEASE_PUBLISHED, GITHUB_PR_REVIEW_SUBMITTED] {
        let payload = issue_by("reader-app[bot]", "Bot");
        let watcher = watcher(None, &payload, event_name);
        let record = watcher.pending_hub_events(1).unwrap().remove(0);
        let peer = store();
        bind(&peer, "reader", "enabled");
        peer.consume_hub_event(&record).unwrap();
        assert_eq!(portable(&peer), portable(&watcher), "{event_name}");
        assert_eq!(stored(&peer).notice_agent, None, "{event_name}");
    }
}

#[test]
fn consuming_an_event_this_computer_stored_changes_only_an_unpublished_notice() {
    let payload = issue_by("reader-app[bot]", "Bot");
    // The hub publisher may or may not have stamped the row before its own
    // consumer receives the record.
    for stamped in [false, true] {
        let store = watcher(Some("reader"), &payload, GITHUB_ISSUE_CHANGED);
        let record = store.pending_hub_events(1).unwrap().remove(0);
        if stamped {
            store.mark_hub_published(&[KEY.into()]).unwrap();
        }
        let before = stored(&store);
        assert_eq!(is_agent_bot(&before), true);
        store.consume_hub_event(&record).unwrap();
        assert_eq!(stored(&store), before, "same binding, stamped {stamped}");

        // The record can be delivered again after this computer accepted it.
        bind(&store, "other", "enabled");
        store.consume_hub_event(&record).unwrap();
        assert_eq!(stored(&store), before, "accepted, stamped {stamped}");
    }

    for published in [None, Some(OutboxVersion::V1), Some(OutboxVersion::V2)] {
        let store = watcher(Some("reader"), &payload, GITHUB_ISSUE_CHANGED);
        let record = store.pending_hub_events(1).unwrap().remove(0);
        if let Some(version) = published {
            store.mark_events_published(&[KEY], version, 1).unwrap();
        }
        let before = stored(&store);
        bind(&store, "other", "enabled");
        store.consume_hub_event(&record).unwrap();
        let after = stored(&store);
        if published.is_some() {
            assert_eq!(
                after, before,
                "a sent notice keeps its bytes: {published:?}"
            );
        } else {
            assert_eq!(after.notice_agent.as_deref(), Some("other"));
            assert_eq!(is_agent_bot(&after), false);
            assert_eq!(
                after.digest_v2.unwrap(),
                crate::jcs::sha256_hex(after.envelope_v2.unwrap().as_bytes())
            );
        }
    }
}

#[test]
fn bodies_too_large_to_travel_leave_the_decision_to_the_login_in_v2() {
    for (login, expected) in [
        (json!("Reader-App[bot]"), true),
        (json!("other-app[bot]"), false),
        (json!("reader-app"), false),
        // GitHub sends no user for a deleted account.
        (json!(null), false),
    ] {
        let payload = json!({"number":7,"user":{"login":login,"type":"Bot"}});
        let watcher = watcher(Some("other"), &payload, GITHUB_ISSUE_CHANGED);
        let mut record = watcher.pending_hub_events(1).unwrap().remove(0);
        record.omit_v1();
        let peer = store();
        bind(&peer, "reader", "enabled");
        peer.consume_hub_event(&record).unwrap();
        let event = stored(&peer);
        assert_eq!(event.notice_agent.as_deref(), Some("reader"));
        assert_eq!(is_agent_bot(&event), expected, "{login}");

        record.omit_v2();
        let peer = store();
        bind(&peer, "reader", "enabled");
        peer.consume_hub_event(&record).unwrap();
        let event = stored(&peer);
        assert_eq!(event.notice_agent.as_deref(), Some("reader"));
        assert_eq!(event.envelope_v2, None);
        assert_eq!(
            event.digest_v2, record.digest_v2,
            "without bytes here, the digest stays the watcher's"
        );
    }
}

#[test]
fn an_event_is_sent_again_ten_minutes_after_the_hub_took_it() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let keys: Vec<String> = (1..=4).map(|number| format!("{number:064x}")).collect();
    for (number, key) in keys.iter().enumerate() {
        commit(
            &store,
            "a",
            &[input(&json!({"number": number}), key, &headers("p"))],
        );
    }
    let sent = store.pending_hub_events(10).unwrap();
    store.mark_hub_published(&keys).unwrap();
    store.consume_hub_event(&sent[1]).unwrap();
    store.note_hub_delivery(crate::now_ms());
    let minutes = |minutes: i64| 1_000_000_000 + minutes * 60_000;
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(&format!(
                "UPDATE event_outbox SET created_at_ms={0}-3600000, hub_sent_at_ms={0};
                 -- An older version doesn't say when it sent an event.
                 UPDATE event_outbox SET created_at_ms={0}, hub_sent_at_ms=NULL
                     WHERE event_key='{1}';
                 -- Without its event, it could never go out and would hold up
                 -- the positions of all watches.
                 DELETE FROM trigger_events WHERE event_key='{2}';",
                minutes(0),
                keys[2],
                keys[3]
            ))
        })
        .unwrap();
    let pending = || -> Vec<String> {
        let events = store.pending_hub_events(10).unwrap();
        events.into_iter().map(|event| event.event_key).collect()
    };
    assert_eq!(store.requeue_unreturned_hub_events(minutes(10)).unwrap(), 0);
    assert!(pending().is_empty());
    assert_eq!(store.requeue_unreturned_hub_events(minutes(11)).unwrap(), 2);
    assert_eq!(pending(), [keys[0].clone(), keys[2].clone()]);

    // The new sending starts the ten minutes anew.
    let now = crate::now_ms();
    store.mark_hub_published(&pending()).unwrap();
    let soon = store.requeue_unreturned_hub_events(now + 5 * 60_000);
    assert_eq!(soon.unwrap(), 0);
}

/// An older version, or a restored store, can have left an event waiting for
/// weeks. Its notice would tell it as something that happens now.
#[test]
fn an_event_that_waited_for_a_week_is_not_told_any_more() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let keys: Vec<String> = (1..=2).map(|number| format!("{number:064x}")).collect();
    for (number, key) in keys.iter().enumerate() {
        commit(
            &store,
            "a",
            &[input(&json!({"number": number}), key, &headers("p"))],
        );
    }
    store.mark_hub_published(&keys).unwrap();
    let now = crate::now_ms();
    let days = |days: i64| now - days * 86_400_000;
    let set = |key: &str, created: i64| {
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE event_outbox SET created_at_ms=?2, hub_sent_at_ms=NULL WHERE event_key=?1",
                    (key, created),
                )
            })
            .unwrap()
    };
    set(&keys[0], days(8));
    set(&keys[1], days(6));
    store.note_hub_delivery(now);
    assert_eq!(store.requeue_unreturned_hub_events(now).unwrap(), 1);
    let pending = store.pending_hub_events(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_key, keys[1]);
    let notices = store.waiting_notices_after(10, 1, None).unwrap();
    assert!(notices.is_empty(), "the old event gets no notice");
    // It doesn't keep its row for ever either: a published one can be pruned.
    let waiting: i64 = store
        .inner
        .with_read(|conn| {
            conn.query_row(
                "SELECT count(*) FROM event_outbox WHERE published_at_ms IS NULL",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(waiting, 1);
}

/// A notice says the same as the stored event, whatever the store has of the
/// event's body.
#[test]
fn a_notice_has_the_digest_that_readers_check_the_body_with() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let keys: Vec<String> = (1..=5).map(|number| format!("{number:064x}")).collect();
    for (number, key) in keys.iter().enumerate() {
        commit(
            &store,
            "a",
            &[input(&json!({"number": number}), key, &headers("p"))],
        );
    }
    for event in store.pending_hub_events(10).unwrap() {
        store.consume_hub_event(&event).unwrap();
    }
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(&format!(
                "UPDATE event_outbox SET agent='reader' WHERE event_key='{}';
                 -- From before digests were stored, with the body in either place.
                 UPDATE event_outbox SET digest_v1=NULL WHERE event_key='{}';
                 UPDATE event_outbox SET digest_v1=NULL, body_v1='{{}}' WHERE event_key='{}';
                 -- The announced bytes are gone.
                 UPDATE event_outbox SET digest_v1='' WHERE event_key='{}';
                 -- Too large to travel: only its digest came.
                 UPDATE event_outbox SET hub_omitted_bodies=1 WHERE event_key='{}';",
                keys[0], keys[1], keys[2], keys[3], keys[4]
            ))
        })
        .unwrap();
    for version in [1, 2] {
        let events = store
            .drain_event_outbox_version_after(10, version, None)
            .unwrap();
        let notices = store.waiting_notices_after(10, version, None).unwrap();
        assert_eq!(notices.len(), keys.len());
        for ((notice, position), (event, expected)) in notices.iter().zip(&events) {
            let digest = if version == 2 {
                event.digest_v2.clone().unwrap()
            } else {
                event.digest.clone()
            };
            assert_eq!(notice.digest, digest, "{} v{version}", event.event_key);
            assert_eq!(position, expected);
            assert_eq!(notice.event_key, event.event_key);
            assert_eq!(notice.event_name, event.event_name);
            assert_eq!(notice.headers, event.headers);
            assert_eq!(notice.agent, event.notice_agent);
        }
        let rest = store
            .waiting_notices_after(10, version, Some(&notices[3].1))
            .unwrap();
        assert_eq!(rest, notices[4..]);
    }
    assert!(store.waiting_notices_after(10, 3, None).is_err());
    let v1 = store.waiting_notices_after(10, 1, None).unwrap();
    assert_eq!(
        v1.iter()
            .filter(|(notice, _)| notice.digest.is_empty())
            .count(),
        1
    );
}

#[test]
fn stamps_of_both_versions_keep_the_first_time_and_end_the_wait() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let keys: Vec<String> = (1..=2).map(|number| format!("{number:064x}")).collect();
    for (number, key) in keys.iter().enumerate() {
        commit(
            &store,
            "a",
            &[input(&json!({"number": number}), key, &headers("p"))],
        );
    }
    assert!(
        !store.notices_waiting().unwrap(),
        "the hub's copy comes first"
    );
    for event in store.pending_hub_events(10).unwrap() {
        store.consume_hub_event(&event).unwrap();
    }
    let stamps = |key: &str| {
        let event = store.canonical_event_by_key(key).unwrap().unwrap();
        (event.published_at_ms, event.published_v2_at_ms)
    };
    store
        .mark_notices_published(&keys[..1], &keys, 100)
        .unwrap();
    assert_eq!(stamps(&keys[0]), (Some(100), Some(100)));
    assert_eq!(stamps(&keys[1]), (None, Some(100)));
    assert!(store.notices_waiting().unwrap());
    store.mark_notices_published(&keys, &keys, 200).unwrap();
    assert_eq!(stamps(&keys[0]), (Some(100), Some(100)));
    assert_eq!(stamps(&keys[1]), (Some(200), Some(100)));
    assert!(!store.notices_waiting().unwrap());
}

/// Any later event that the hub delivers shows that the way from there is open,
/// also one that another computer observed.
#[test]
fn nothing_is_sent_again_while_nothing_comes_back() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let key = format!("{:064x}", 1);
    commit(
        &store,
        "a",
        &[input(&json!({"number": 1}), &key, &headers("p"))],
    );
    store.mark_hub_published(&[key]).unwrap();
    let hour = 60 * 60_000;
    let sent = crate::now_ms() - hour;
    store
        .inner
        .with_conn_fenced(|conn| conn.execute("UPDATE event_outbox SET hub_sent_at_ms=?1", [sent]))
        .unwrap();
    let again = || {
        store
            .requeue_unreturned_hub_events(crate::now_ms())
            .unwrap()
    };
    assert_eq!(again(), 0);
    store.note_hub_delivery(sent - 1);
    assert_eq!(again(), 0, "that one came before");
    store.note_hub_delivery(sent + 1);
    assert_eq!(again(), 1);
}

/// Catches an event whose notice comes a day late, because it was sent while the
/// clock was a day ahead.
#[test]
fn an_event_that_was_sent_in_the_future_is_sent_again() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let key = format!("{:064x}", 1);
    commit(
        &store,
        "a",
        &[input(&json!({"number": 1}), &key, &headers("p"))],
    );
    store.mark_hub_published(&[key]).unwrap();
    let now = crate::now_ms();
    store.note_hub_delivery(now);
    assert_eq!(store.requeue_unreturned_hub_events(now).unwrap(), 0);
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE event_outbox SET hub_sent_at_ms=?1",
                [now + 86_400_000],
            )
        })
        .unwrap();
    assert_eq!(store.requeue_unreturned_hub_events(now).unwrap(), 1);
}

/// Taken as it is, a time that lies ahead would make every event sent before it
/// look lost, also one that is still on its way.
#[test]
fn a_hub_whose_clock_is_fast_proves_nothing_about_later_events() {
    let store = store();
    subscription(&store, "a", "ordered_timestamp");
    let key = format!("{:064x}", 1);
    commit(
        &store,
        "a",
        &[input(&json!({"number": 1}), &key, &headers("p"))],
    );
    let hour = 60 * 60_000;
    store.note_hub_delivery(crate::now_ms() + hour);
    store.mark_hub_published(&[key]).unwrap();
    let later = crate::now_ms() + hour;
    assert_eq!(store.requeue_unreturned_hub_events(later).unwrap(), 0);
}
