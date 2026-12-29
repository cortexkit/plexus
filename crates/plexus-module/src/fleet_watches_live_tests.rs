use super::{BusFixture, Scratch, LIMIT, LIVE};
use crate::{
    fleet_watches::{drain, mirror, put, sync_once, BUCKET},
    github_read_frame_tests::github_watch_tests::{ensure, iso_time, Fixture},
    hub_events::{commit, enter_hub, publish_pending, subscribe},
    role_lease::RoleLease,
};
use async_nats::jetstream::{self, kv, stream};
use cortexkit_bus_naming::federation::{hub_plexus_events_stream, BoxId};
use futures_util::StreamExt;
use plexus_core::{MockResponse, PollCycle, Scheduler};
use serde_json::json;
use std::time::Duration;

const DAY: i64 = 86_400_000;
const OWNER: &str = "direct";

async fn bucket(js: &jetstream::Context) -> kv::Store {
    js.create_key_value(kv::Config {
        bucket: BUCKET.to_string(),
        history: 1,
        max_value_size: 64 * 1024,
        max_bytes: 64 * 1024 * 1024,
        ..Default::default()
    })
    .await
    .unwrap()
}

fn box_id(n: u32) -> BoxId {
    BoxId::parse(&format!("{n:032x}")).unwrap()
}

fn run_polls(computer: &Fixture, watcher: bool, at: i64) -> Vec<plexus_core::PassOutcome> {
    let scheduler = Scheduler::new(computer.runtime.runtime.engine.clone(), DAY)
        .with_github_watch_check(move || watcher)
        .with_fleet_watches();
    crate::blocking_section(|| scheduler.run_pass(&[OWNER.into()], at))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standby_creation_cursor_handover_and_stale_cas_with_real_nats() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-watches-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let js = rig.admin.clone();
    let bucket = bucket(&js).await;
    let hub = event_stream(&js).await;
    let holder = RoleLease::test_admitted();
    let standby = RoleLease::unavailable();
    let a = Fixture::new();
    let b = Fixture::new();
    let expiry = plexus_core::now_ms() + DAY;
    let reply = b
        .watch(ensure("outside/repo", 7, expiry), "flow-b", Some("agent-b"))
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let watch = b
        .store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .pop()
        .unwrap();
    let key = format!("s.{}", watch.subscription_id);
    drain(&bucket, &b.store, &standby, || {}).await.unwrap();
    let old = bucket.entry(&key).await.unwrap().unwrap();
    let _a_mirror = tokio::time::timeout(LIMIT, mirror(&js, &box_id(11), &a.store))
        .await
        .unwrap()
        .unwrap();
    assert!(a
        .store
        .subscription(OWNER, &watch.subscription_id)
        .unwrap()
        .is_some());
    assert!(run_polls(&b, false, plexus_core::now_ms()).is_empty());
    assert!(!b.mock.requests().iter().any(|r| r.action == "list_issues"));

    let issue = json!({"number":7,"created_at":iso_time(watch.created_at_ms - DAY),
        "updated_at":iso_time(watch.created_at_ms + 1000)});
    for computer in [&a, &b] {
        computer.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[issue.clone()]})),
        );
    }
    let out = run_polls(&a, true, plexus_core::now_ms());
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        matches!(out[0].cycle, PollCycle::Completed { inserted: 1, .. }),
        "{out:?}"
    );
    drain(&bucket, &a.store, &holder, || {}).await.unwrap();
    assert_eq!(
        bucket.entry(&key).await.unwrap().unwrap().revision,
        old.revision,
        "the cursor must wait for the hub event"
    );
    assert_eq!(publish_pending(&js, &a.store).await.unwrap(), 1);
    drain(&bucket, &a.store, &holder, || {}).await.unwrap();
    let advanced = bucket.entry(&key).await.unwrap().unwrap();
    assert!(advanced.revision > old.revision);
    assert!(put(
        &bucket,
        &key,
        std::str::from_utf8(&old.value).unwrap(),
        old.revision
    )
    .await
    .unwrap()
    .is_none());

    let _b_mirror = tokio::time::timeout(LIMIT, mirror(&js, &box_id(12), &b.store))
        .await
        .unwrap()
        .unwrap();
    let checkpoint = a
        .store
        .subscription(OWNER, &watch.subscription_id)
        .unwrap()
        .unwrap()
        .cursor_state;
    assert_ne!(checkpoint, watch.cursor_state);
    assert_eq!(
        b.store
            .subscription(OWNER, &watch.subscription_id)
            .unwrap()
            .unwrap()
            .cursor_state,
        checkpoint
    );
    let mut messages = subscribe(&js, &box_id(12), Duration::from_secs(2))
        .await
        .unwrap();
    let event = tokio::time::timeout(LIMIT, messages.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    commit(&b.store, &event).await.unwrap();
    event.ack().await.unwrap();
    let out = run_polls(&b, true, plexus_core::now_ms() + 901_000);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        matches!(out[0].cycle, PollCycle::Completed { inserted: 0, .. }),
        "{out:?}"
    );
    assert!(b.mock.requests().iter().any(|r| r.action == "list_issues"));
    publish_pending(&js, &b.store).await.unwrap();
    assert_eq!(hub.get_info().await.unwrap().state.messages, 1);
    assert_eq!(b.store.drain_event_outbox_version(10, 1).unwrap().len(), 1);
}

async fn event_stream(js: &jetstream::Context) -> stream::Stream {
    let spec = hub_plexus_events_stream().stream;
    js.create_stream(stream::Config {
        name: spec.name,
        subjects: spec.subjects,
        max_message_size: spec.max_message_size.unwrap(),
        max_age: spec.max_age,
        duplicate_window: spec.duplicate_window.unwrap(),
        ..Default::default()
    })
    .await
    .unwrap()
}

/// `ck hub move` copies nothing, and the new hub counts its revisions from one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watching_goes_on_after_the_hub_moved() {
    watching_goes_on_after_the_bucket_was_recreated("bb").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watching_goes_on_after_the_bucket_rewound_on_the_same_hub() {
    watching_goes_on_after_the_bucket_was_recreated("aa").await;
}

async fn watching_goes_on_after_the_bucket_was_recreated(hub_id: &str) {
    const OLD: &str = "aa";
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-moved-hub-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let js = rig.admin.clone();
    let old_bucket = bucket(&js).await;
    event_stream(&js).await;
    let holder = RoleLease::test_admitted();
    let (a, b) = (Fixture::new(), Fixture::new());
    enter_hub(&a.store, OLD).await.unwrap();
    let start = plexus_core::now_ms();
    let reply = a
        .watch(
            ensure("outside/repo", 7, start + 9 * DAY),
            "flow",
            Some("Cedar"),
        )
        .await;
    assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    let watch = || {
        a.store
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .pop()
            .unwrap()
    };
    let key = format!("s.{}", watch().subscription_id);
    drain(&old_bucket, &a.store, &holder, || {}).await.unwrap();
    let changed = |after_ms: i64| {
        let issue = json!({"number":7,"created_at":iso_time(start - DAY),
            "updated_at":iso_time(start + after_ms)});
        a.mock.set_response_for_method(
            "list_issues",
            "",
            MockResponse::Success(json!({"issues":[issue]})),
        );
    };
    // The old hub's revisions run far ahead of what a new one starts with.
    let definition = old_bucket.entry(&key).await.unwrap().unwrap().value;
    for _ in 0..20 {
        old_bucket.put(&key, definition.clone()).await.unwrap();
    }
    drop(mirror(&js, &box_id(53), &a.store).await.unwrap());
    changed(1_000);
    let polled = |at: i64| {
        let out = run_polls(&a, true, at);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(
            matches!(out[0].cycle, PollCycle::Completed { inserted: 1, .. }),
            "{out:?}"
        );
    };
    polled(start);
    assert_eq!(publish_pending(&js, &a.store).await.unwrap(), 1);
    drain(&old_bucket, &a.store, &holder, || {}).await.unwrap();
    let left = old_bucket.entry(&key).await.unwrap().unwrap();
    assert!(left.revision > 20);
    let checkpoint = watch().cursor_state;
    drop(mirror(&js, &box_id(53), &a.store).await.unwrap());
    assert!(a.store.pending_fleet_watch_edits(1).unwrap().is_empty());
    assert_eq!(publish_pending(&js, &a.store).await.unwrap(), 0);
    assert_eq!(watch().cursor_state, checkpoint);
    if hub_id == OLD {
        enter_hub(&b.store, OLD).await.unwrap();
        drop(mirror(&js, &box_id(54), &b.store).await.unwrap());
    }

    js.delete_key_value(BUCKET).await.unwrap();
    js.delete_stream(hub_plexus_events_stream().stream.name)
        .await
        .unwrap();
    let new_bucket = bucket(&js).await;
    event_stream(&js).await;
    enter_hub(&a.store, hub_id).await.unwrap();
    let _mirror = mirror(&js, &box_id(51), &a.store).await.unwrap();
    drain(&new_bucket, &a.store, &holder, || {}).await.unwrap();
    let moved = new_bucket.entry(&key).await.unwrap().unwrap();
    assert!(moved.revision < left.revision);
    assert_eq!(watch().cursor_state, checkpoint);
    if hub_id == OLD {
        drop(mirror(&js, &box_id(54), &b.store).await.unwrap());
        drain(&new_bucket, &b.store, &holder, || {}).await.unwrap();
        assert_eq!(
            new_bucket.entry(&key).await.unwrap().unwrap().revision,
            moved.revision
        );
        assert_eq!(
            b.store
                .subscription(OWNER, &watch().subscription_id)
                .unwrap()
                .unwrap()
                .cursor_state,
            checkpoint
        );
    }

    // The event that no computer had fetched from the old hub.
    assert_eq!(publish_pending(&js, &a.store).await.unwrap(), 1);
    let mut messages = subscribe(&js, &box_id(52), Duration::from_secs(2))
        .await
        .unwrap();
    let event = tokio::time::timeout(LIMIT, messages.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    commit(&b.store, &event).await.unwrap();
    assert_eq!(b.store.drain_event_outbox_version(10, 1).unwrap().len(), 1);

    // The next poll moves on from there, and only when it is due.
    let next = start + i64::from(watch().cadence_s as i32) * 1000 + 1_000;
    assert!(run_polls(&a, true, start + 1_000).is_empty());
    changed(2_000);
    polled(next);
    let position = watch().cursor_state;
    publish_pending(&js, &a.store).await.unwrap();
    drain(&new_bucket, &a.store, &holder, || {}).await.unwrap();
    assert_eq!(watch().cursor_state, position);
    assert!(new_bucket.entry(&key).await.unwrap().unwrap().revision > moved.revision);
    assert!(run_polls(&a, true, plexus_core::now_ms() + 1_000).is_empty());
}

/// NATS confirms a write before it is safe on the disk. When the computer with the hub lost power,
/// the hub gives the lost numbers out again, for other keys. `restarted` says whether this
/// computer connects anew afterwards, or goes on with its connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_goes_on_after_the_hub_lost_its_newest_position() {
    let _serial = LIVE.lock().await;
    for restarted in [true, false] {
        let scratch = Scratch::directory("fleet-lost-write-nats");
        let rig = BusFixture::start(scratch.join("nats")).await;
        let js = rig.admin.clone();
        let old_bucket = bucket(&js).await;
        event_stream(&js).await;
        let holder = RoleLease::test_admitted();
        let (a, b) = (Fixture::new(), Fixture::new());
        let start = plexus_core::now_ms();
        for (computer, repo, flow) in [
            (&a, "outside/repo", "flow"),
            (&b, "outside/other", "flow-b"),
        ] {
            let reply = computer
                .watch(ensure(repo, 7, start + 9 * DAY), flow, Some("Cedar"))
                .await;
            assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        }
        let watch = || {
            a.store
                .list_subscriptions(OWNER, None, None)
                .unwrap()
                .into_iter()
                .find(|watch| watch.fixed_args["repo"] == "repo")
                .unwrap()
        };
        let key = format!("s.{}", watch().subscription_id);
        let poll = |at: i64, changed_after_ms: i64| {
            let issue = json!({"number":7,"created_at":iso_time(start - DAY),
                "updated_at":iso_time(start + changed_after_ms)});
            a.mock.set_response_for_method(
                "list_issues",
                "",
                MockResponse::Success(json!({"issues":[issue]})),
            );
            let polled = run_polls(&a, true, at);
            let completed =
                |out: &plexus_core::PassOutcome| matches!(out.cycle, PollCycle::Completed { .. });
            assert!(
                !polled.is_empty() && polled.iter().all(completed),
                "{polled:?}"
            );
        };
        drain(&old_bucket, &a.store, &holder, || {}).await.unwrap();
        let mut kept = Vec::new();
        let mut keys = old_bucket.keys().await.unwrap();
        while let Some(key) = keys.next().await {
            let key = key.unwrap();
            let value = old_bucket.get(&key).await.unwrap().unwrap();
            kept.push((key, value));
        }
        poll(start, 1_000);
        publish_pending(&js, &a.store).await.unwrap();
        drain(&old_bucket, &a.store, &holder, || {}).await.unwrap();
        let known = a.store.fleet_watch_revisions().unwrap()[&key];

        // The hub as it comes up again: without the last position, and with its number given to
        // a watch of another computer.
        js.delete_key_value(BUCKET).await.unwrap();
        let bucket = bucket(&js).await;
        for (key, value) in kept {
            bucket.put(&key, value).await.unwrap();
        }
        assert!(bucket.entry(&key).await.unwrap().unwrap().revision < known);
        while drain(&bucket, &b.store, &holder, || {}).await.unwrap() {}
        let last = bucket.stream.get_info().await.unwrap().state.last_sequence;
        assert!(last >= known, "{last} {known}");

        let (ready, mut readiness) = tokio::sync::watch::channel(false);
        let id = box_id(21);
        if !restarted {
            // It reads the bucket as if nothing had happened, and hears of the loss from the
            // refusal of its next write.
            let forgotten = a.store.fleet_watch_revisions().unwrap();
            assert_eq!(forgotten[&key], known);
            a.store.sql_for_test(|conn| {
                conn.execute(
                    "UPDATE fleet_watch_seen SET revision='0' WHERE key=?1",
                    [&key],
                )
            });
        }
        let mut warned = false;
        let sync = sync_once(&js, &id, &a.store, &holder, &ready, &mut warned);
        let check = async {
            readiness.wait_for(|ready| *ready).await.unwrap();
            if !restarted {
                a.store.sql_for_test(|conn| {
                    conn.execute(
                        "UPDATE fleet_watch_seen SET revision=?2 WHERE key=?1",
                        (&key, known.to_string()),
                    )
                });
            }
            for step in 1..=3 {
                poll(start + step * 901_000, 2_000);
                publish_pending(&js, &a.store).await.unwrap();
                for _ in 0..20 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let in_hub = bucket.entry(&key).await.unwrap().unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&in_hub.value).unwrap();
                    if in_hub.revision > last && body["cursor_state"] == watch().cursor_state {
                        return;
                    }
                }
            }
            panic!("the hub's position of the watch stays behind, restarted: {restarted}");
        };
        tokio::select! {
            ended = sync => panic!("{ended:?}"),
            () = check => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_outside_attachments_converge_without_overwriting_either() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-attachments-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let bucket = bucket(&rig.admin).await;
    let holder = RoleLease::test_admitted();
    let standby = RoleLease::unavailable();
    let a = Fixture::new();
    let b = Fixture::new();
    let expiry = plexus_core::now_ms() + DAY;
    for (computer, flow) in [(&a, "flow-a"), (&b, "flow-b")] {
        let reply = computer
            .watch(ensure("outside/repo", 7, expiry), flow, Some("same-agent"))
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
    }
    let (a_result, b_result) = tokio::join!(
        drain(&bucket, &a.store, &holder, || {}),
        drain(&bucket, &b.store, &standby, || {})
    );
    a_result.unwrap();
    b_result.unwrap();
    let _a_mirror = tokio::time::timeout(LIMIT, mirror(&rig.admin, &box_id(21), &a.store))
        .await
        .unwrap()
        .unwrap();
    let _b_mirror = tokio::time::timeout(LIMIT, mirror(&rig.admin, &box_id(22), &b.store))
        .await
        .unwrap()
        .unwrap();
    for computer in [&a, &b] {
        let db = rusqlite::Connection::open(computer.scratch.as_ref() as &std::path::Path).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM github_outside_watches", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            db.query_row(
                "SELECT count(DISTINCT subscription_id) FROM github_outside_watches",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_first_holder_seeds_legacy_watches() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-seed-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let bucket = bucket(&rig.admin).await;
    let holder = RoleLease::test_admitted();
    let standby = RoleLease::unavailable();
    let a = Fixture::new();
    let b = Fixture::new();
    let expiry = plexus_core::now_ms() + DAY;
    let mut keys = Vec::new();
    for (computer, repo) in [(&a, "outside/one"), (&b, "outside/two")] {
        let reply = computer
            .watch(ensure(repo, 7, expiry), "flow", Some("agent"))
            .await;
        assert_eq!(reply["result"]["watch"], "outside", "{reply}");
        let row = computer
            .store
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .pop()
            .unwrap();
        keys.push(format!("s.{}", row.subscription_id));
        // The watches were already on disk before the fleet outbox existed.
        let db = rusqlite::Connection::open(computer.scratch.as_ref() as &std::path::Path).unwrap();
        db.execute("DELETE FROM fleet_watch_edits", []).unwrap();
    }
    drain(&bucket, &b.store, &standby, || {}).await.unwrap();
    assert!(bucket.entry(&keys[1]).await.unwrap().is_none());
    a.store.seed_fleet_watches(true).unwrap();
    drain(&bucket, &a.store, &holder, || {}).await.unwrap();
    let seeded = bucket.entry(&keys[0]).await.unwrap().unwrap();
    let _b_mirror = tokio::time::timeout(LIMIT, mirror(&rig.admin, &box_id(32), &b.store))
        .await
        .unwrap()
        .unwrap();
    b.store.seed_fleet_watches(true).unwrap();
    drain(&bucket, &b.store, &holder, || {}).await.unwrap();
    assert_eq!(
        bucket.entry(&keys[0]).await.unwrap().unwrap().revision,
        seeded.revision
    );
    assert!(bucket.entry(&keys[1]).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_checkpoint_must_reach_nats_before_ack() {
    use plexus_core::storage::relay::{Event, Hello, Stub};
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-relay-ack-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let bucket = bucket(&rig.admin).await;
    let holder = RoleLease::test_admitted();
    let standby = RoleLease::unavailable();
    let computer = Fixture::new();
    computer
        .store
        .fleet_relay_hello(
            "github",
            &Hello {
                v: 1,
                source: "github".into(),
                stream_id: "relay-stream".into(),
                next_seq: 1,
                oldest_seq: 1,
                last_acked_seq: 0,
            },
        )
        .unwrap();
    computer
        .store
        .commit_relay_event(
            "github",
            "relay-stream",
            &Event {
                seq: 1,
                delivery_id: "delivery-1".into(),
                event: "issues".into(),
                action: None,
                installation_id: 1,
                received_at: "2026-01-02T03:04:05.000Z".into(),
                stub: Some(Stub::Overflow),
                body: json!({}),
            },
        )
        .unwrap();
    assert!(!computer
        .store
        .fleet_relay_checkpoint("github", "relay-stream", 1)
        .unwrap());
    assert!(
        !crate::relay::await_github_checkpoint_for_test(
            &computer.store,
            "relay-stream",
            1,
            &standby
        )
        .await
    );
    let started = std::time::Instant::now();
    let (ack, drained) = tokio::join!(
        crate::relay::await_github_checkpoint_for_test(&computer.store, "relay-stream", 1, &holder),
        drain(&bucket, &computer.store, &holder, || {}),
    );
    drained.unwrap();
    assert!(ack);
    println!(
        "GitHub relay local commit to confirmed NATS checkpoint: {:?} (active drain)",
        started.elapsed()
    );
    let row = bucket.entry("r.github").await.unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&row.value).unwrap()["committed_seq"],
        1
    );

    let stream = rig.admin.get_stream(format!("KV_{BUCKET}")).await.unwrap();
    let config = stream.cached_info().config.clone();
    rig.admin
        .update_stream(stream::Config {
            max_message_size: 16,
            ..config.clone()
        })
        .await
        .unwrap();
    let second = Event {
        seq: 2,
        delivery_id: "delivery-2".into(),
        event: "issues".into(),
        action: None,
        installation_id: 1,
        received_at: "2026-01-02T03:04:06.000Z".into(),
        stub: Some(Stub::Overflow),
        body: json!({}),
    };
    computer
        .store
        .commit_relay_event("github", "relay-stream", &second)
        .unwrap();
    drain(&bucket, &computer.store, &holder, || {})
        .await
        .unwrap();
    assert_eq!(computer.store.fleet_watch_local_only_count(), 1);
    assert!(!computer
        .store
        .fleet_relay_checkpoint("github", "relay-stream", 2)
        .unwrap());

    rig.admin.update_stream(config).await.unwrap();
    computer
        .store
        .fleet_relay_hello(
            "github",
            &Hello {
                v: 1,
                source: "github".into(),
                stream_id: "relay-stream".into(),
                next_seq: 3,
                oldest_seq: 1,
                last_acked_seq: 1,
            },
        )
        .unwrap();
    computer
        .store
        .commit_relay_event("github", "relay-stream", &second)
        .unwrap();
    drain(&bucket, &computer.store, &holder, || {})
        .await
        .unwrap();
    assert_eq!(computer.store.fleet_watch_local_only_count(), 0);
    assert!(computer
        .store
        .fleet_relay_checkpoint("github", "relay-stream", 2)
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci_poll_uses_watch_github_and_retries_a_durable_subscription_edit() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-ci-outbox-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let disconnected = bucket(&rig.admin).await;
    rig.admin.delete_key_value(BUCKET).await.unwrap();
    let computer = Fixture::new();
    let standby = RoleLease::unavailable();
    let connection = "conn-github-actions";
    computer
        .store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "ci-poll".into(),
            principal: OWNER.into(),
            connection_id: connection.into(),
            grantee_principal: OWNER.into(),
            authority_kind: "poll".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["list_workflow_runs".into()],
            expires_at: None,
        })
        .unwrap();
    let watch = computer
        .store
        .subscribe_with_cursor_state(
            OWNER,
            connection,
            "list_workflow_runs",
            60,
            &json!({}),
            &json!({"owner":"fleet","repo":"repo"}),
        )
        .unwrap()
        .unwrap();
    assert_eq!(watch.cursor_kind, "ci_runs");
    assert!(drain(&disconnected, &computer.store, &standby, || {})
        .await
        .is_err());
    let reader = rusqlite::Connection::open(computer.scratch.as_ref() as &std::path::Path).unwrap();
    let persisted = |key: &str| {
        reader
            .query_row(
                "SELECT count(*) FROM fleet_watch_edits WHERE key=?1",
                [key],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    let key = format!("s.{}", watch.subscription_id);
    assert_eq!(persisted(&key), 1);
    let too_small = rig
        .admin
        .create_key_value(kv::Config {
            bucket: BUCKET.to_string(),
            max_value_size: 16,
            ..Default::default()
        })
        .await
        .unwrap();
    drain(&too_small, &computer.store, &standby, || {})
        .await
        .unwrap();
    assert_eq!(persisted(&key), 0);
    assert_eq!(computer.store.fleet_watch_local_only_count(), 1);
    assert!(too_small.entry(&key).await.unwrap().is_none());
    rig.admin.delete_key_value(BUCKET).await.unwrap();
    let bucket = bucket(&rig.admin).await;
    computer
        .store
        .set_subscription_deliver_to(OWNER, &watch.subscription_id, Some("fleet-agent"))
        .unwrap();
    drain(&bucket, &computer.store, &standby, || {})
        .await
        .unwrap();
    assert_eq!(persisted(&key), 0);
    assert_eq!(computer.store.fleet_watch_local_only_count(), 0);
    assert!(bucket.entry(&key).await.unwrap().is_some());
    computer.mock.set_response_for_method(
        "list_workflow_runs",
        "",
        MockResponse::Success(json!({"total_count":0,"workflow_runs":[]})),
    );
    assert!(run_polls(&computer, false, plexus_core::now_ms()).is_empty());
    let out = run_polls(&computer, true, plexus_core::now_ms());
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        matches!(out[0].cycle, PollCycle::Completed { .. }),
        "{out:?}"
    );
    assert!(
        computer
            .mock
            .requests()
            .iter()
            .any(|r| r.action == "list_workflow_runs"),
        "{out:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_ci_cursor_does_not_block_replication_and_recovers_on_a_fitting_poll() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-oversized-cursor-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let bucket = bucket(&rig.admin).await;
    let a = Fixture::new();
    let b = Fixture::new();
    let holder = RoleLease::test_admitted();
    let now = plexus_core::now_ms();
    a.store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "ci-poll".into(),
            principal: OWNER.into(),
            connection_id: "conn-github-actions".into(),
            grantee_principal: OWNER.into(),
            authority_kind: "poll".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["list_workflow_runs".into()],
            expires_at: None,
        })
        .unwrap();
    let large_cursor = json!({"open":{"42:1":{"created_at":iso_time(now - 90 * DAY),
        "last_checked_ms":now - 90 * DAY,"run":{"run_id":42,"run_attempt":1,
        "head_branch":"x".repeat(1_064_000),"pull_requests":[],"event":"push","repository_id":10}}}});
    let create = |repo, cursor: &serde_json::Value| {
        a.store
            .subscribe_with_cursor_state(
                OWNER,
                "conn-github-actions",
                "list_workflow_runs",
                60,
                cursor,
                &json!({"owner":"fleet","repo":repo}),
            )
            .unwrap()
            .unwrap()
    };
    let before = create("before", &json!({}));
    let large = create("large", &large_cursor);
    let after = create("after", &json!({}));
    let key = format!("s.{}", large.subscription_id);
    let (ready, mut readiness) = tokio::sync::watch::channel(false);
    let id = box_id(21);
    let replicate = async {
        sync_once(&rig.admin, &id, &a.store, &holder, &ready, &mut false)
            .await
            .unwrap();
    };
    let check = async {
        readiness.wait_for(|ready| *ready).await.unwrap();
        for watch in [&before, &after] {
            assert!(bucket
                .entry(format!("s.{}", watch.subscription_id))
                .await
                .unwrap()
                .is_some());
        }
        assert_eq!(a.store.fleet_watch_local_only_count(), 1);
        assert_eq!(
            a.store
                .subscription(OWNER, &large.subscription_id)
                .unwrap()
                .unwrap()
                .cursor_state,
            large_cursor
        );
        let _mirror = mirror(&rig.admin, &box_id(22), &b.store).await.unwrap();
        assert_eq!(
            b.store
                .subscription(OWNER, &large.subscription_id)
                .unwrap()
                .unwrap()
                .cursor_state,
            json!({})
        );

        // The next poll prunes the expired attempt. Enqueuing the smaller
        // cursor wakes replication without waiting for the retry timer.
        a.mock.set_response_for_method(
            "list_workflow_runs",
            "",
            MockResponse::Success(json!({"total_count":0,"workflow_runs":[]})),
        );
        let outcomes = run_polls(&a, true, now);
        assert_eq!(outcomes.len(), 3, "{outcomes:?}");
        assert!(
            outcomes
                .iter()
                .all(|out| matches!(out.cycle, PollCycle::Completed { .. })),
            "{outcomes:?}"
        );
        while a.store.fleet_watch_local_only_count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let replicated = bucket.entry(&key).await.unwrap().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&replicated.value).unwrap();
        assert_eq!(body["cursor_state"]["open"], json!({}));
        assert!(body["last_success_at_ms"].is_number());

        let late = create("late", &json!({}));
        let late_key = format!("s.{}", late.subscription_id);
        while bucket.entry(&late_key).await.unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = tokio::time::timeout(LIMIT, check) => result.expect("notified replication ready and recovered"),
        () = replicate => panic!("fleet replication stopped"),
    }
}

/// The hub sends a change once and unacknowledged, so one can be lost while the
/// link to the hub comes back. Nothing else may ever be written after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_lost_on_its_way_ends_the_mirror() {
    const CHECK: Duration = Duration::from_millis(100);
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("fleet-watches-lost-change");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let bucket = bucket(&rig.admin).await;
    let standby = RoleLease::unavailable();
    let (writer, reader) = (Fixture::new(), Fixture::new());
    writer
        .store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "ci-poll".into(),
            principal: OWNER.into(),
            connection_id: "conn-github-actions".into(),
            grantee_principal: OWNER.into(),
            authority_kind: "poll".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["list_workflow_runs".into()],
            expires_at: None,
        })
        .unwrap();
    let watch = async |repo: &str| {
        writer
            .store
            .subscribe_with_cursor_state(
                OWNER,
                "conn-github-actions",
                "list_workflow_runs",
                60,
                &json!({}),
                &json!({"owner":"fleet","repo":repo}),
            )
            .unwrap()
            .unwrap();
        while drain(&bucket, &writer.store, &standby, || {})
            .await
            .unwrap()
        {}
    };
    let known = || {
        reader
            .store
            .list_subscriptions(OWNER, None, None)
            .unwrap()
            .len()
    };
    let id = box_id(41);
    watch("repo-1").await;
    let mut mirrored = mirror(&rig.admin, &id, &reader.store).await.unwrap();
    assert_eq!(known(), 1);

    // Complete deliveries never end it, however often they are checked.
    let applied = std::cell::Cell::new(0);
    let quiet = async {
        watch("repo-2").await;
        while applied.get() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(CHECK * 5).await;
    };
    tokio::select! {
        end = mirrored.follow(&reader.store, CHECK, || applied.set(applied.get() + 1)) => {
            panic!("the mirror ended: {end}")
        }
        quiet = tokio::time::timeout(LIMIT, quiet) => quiet.expect("the change is applied"),
    }

    // The last change gets lost, so only the hub's count can show it.
    watch("repo-3").await;
    let mut wait = LIMIT;
    while let Ok(message) = tokio::time::timeout(wait, mirrored.messages.next()).await {
        message.unwrap().unwrap();
        wait = CHECK * 5;
    }
    assert_ne!(wait, LIMIT, "the change arrived, and nobody applied it");
    let missing = known();
    let end = tokio::time::timeout(LIMIT, mirrored.follow(&reader.store, CHECK, || {})).await;
    assert_eq!(end, Ok("watch_update_lost"));

    // With a later change the gap in the sequence shows it at once.
    let mut mirrored = mirror(&rig.admin, &id, &reader.store).await.unwrap();
    assert!(known() > missing, "a new mirror brings the lost watch");
    watch("repo-4").await;
    mirrored.messages.next().await.unwrap().unwrap();
    watch("repo-5").await;
    let end = tokio::time::timeout(LIMIT, mirrored.follow(&reader.store, DELIVERY_NEVER, || {}));
    assert_eq!(end.await, Ok("watch_update_lost"));
}

const DELIVERY_NEVER: Duration = Duration::from_secs(3600);
