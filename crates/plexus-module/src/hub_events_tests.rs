use super::*;
use crate::{
    bounded::{recv_within, HANG_GUARD},
    bus::tests::{
        insert_poll_event_at, open_test_store, seed_connection_and_subscription, test_store,
        MockPublisher,
    },
    events_get_tests::{basal_flow_scope, execute_tool_call, seed_agent_binding},
    health::HealthState,
    hub_events::{
        commit, connect_failed, consume, note_round_end, publish_batch, publish_pending, replay,
        requeue_unreturned, send_event, subscribe, subscribe_with_position,
    },
    Principal,
};
use async_nats::jetstream::{self, consumer::push, stream};
use cortexkit_bus_naming::federation::{hub_plexus_events_stream, BoxId};
use futures_util::StreamExt;

const KIND: &str = "github_issue_changed";
const REPO: &str = "owner/repo";

async fn hub_stream(js: &jetstream::Context) -> stream::Stream {
    let spec = hub_plexus_events_stream().stream;
    js.create_stream(stream::Config {
        name: spec.name,
        subjects: spec.subjects,
        max_message_size: spec.max_message_size.unwrap(),
        duplicate_window: spec.duplicate_window.unwrap(),
        max_age: spec.max_age,
        ..Default::default()
    })
    .await
    .unwrap()
}

fn poll(store: &PlexusStore, sub: &str, key: &str, body: Value) {
    insert_poll_event_at(store, sub, key, KIND, REPO, &body, plexus_core::now_ms());
}

async fn next(messages: &mut push::Messages) -> jetstream::Message {
    tokio::time::timeout(LIMIT, messages.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

async fn get(store: &Arc<PlexusStore>, agent: &str, key: &str, version: u8) -> Value {
    execute_tool_call(
        store.clone(),
        Principal::Reserved {
            module_id: "basal".into(),
        },
        Some(basal_flow_scope(Some(agent))),
        crate::manifest::EVENTS_GET_TOOL,
        json!({"event_key":key,"event_name":KIND,"version":version}),
    )
    .await
}

#[tokio::test]
async fn replay_restores_acknowledged_bodies_without_notices_or_blocking_live_deliveries() {
    use std::sync::atomic::Ordering;

    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("hub-event-replay");
    let bus = BusFixture::start(scratch.join("nats")).await;
    hub_stream(&bus.admin).await;
    let id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let wait = Duration::from_secs(30);
    let (_writer_path, writer) = test_store("hub-replay-writer");
    let (reader_path, reader) = test_store("hub-replay-reader");
    seed_agent_binding(&reader_path, "cedar", REPO);
    let sub = seed_connection_and_subscription(&writer, "conn-github");
    let (mut original, floor, last) = subscribe_with_position(&bus.admin, &id, wait)
        .await
        .unwrap();
    assert_eq!(replay::prepare(&reader, floor, last).await.unwrap(), None);

    let key = |number| format!("{number:064x}");
    poll(&writer, &sub, &key(1), json!({"number":1}));
    assert_eq!(publish_pending(&bus.admin, &writer).await, Ok(1));
    let first = next(&mut original).await;
    commit(&reader, &first).await.unwrap();
    first.double_ack().await.unwrap();
    drop(original);
    let (mut original, floor, last) = subscribe_with_position(&bus.admin, &id, wait)
        .await
        .unwrap();
    assert_eq!((floor, last), (1, 1));
    assert_eq!(replay::prepare(&reader, floor, last).await.unwrap(), None);
    let sink = MockPublisher::default();
    let account = AccountNames::derive(ACCOUNT).unwrap();
    assert_eq!(drain_pass(&reader, &account, &sink, 10).await.unwrap(), 2);
    let backup = scratch.join("restored.db");
    rusqlite::Connection::open(reader_path.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();

    // Thirty-three missing events span more than one replay page.
    for number in 2..=34 {
        poll(&writer, &sub, &key(number), json!({"number":number}));
    }
    while publish_pending(&bus.admin, &writer).await.unwrap() != 0 {}
    for _ in 2..=34 {
        let accepted = next(&mut original).await;
        commit(&reader, &accepted).await.unwrap();
        accepted.double_ack().await.unwrap();
    }
    drop(original);

    let restored = open_test_store(&backup);
    let (mut live, floor, last) = subscribe_with_position(&bus.admin, &id, wait)
        .await
        .unwrap();
    assert_eq!((floor, last), (34, 34));
    let replay_range = replay::prepare(&restored, floor, last)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((replay_range.next, replay_range.through), (2, 34));
    let runtime = crate::runtime_for_test(restored.clone());
    runtime
        .hub_event_recovery_pending
        .store(true, Ordering::Release);
    let state = Arc::new(crate::ModuleState {
        runtime,
        health: Arc::new(HealthState::new()),
    });
    let get_as = |agent: &str, number| {
        crate::test_support::send_tool_call(
            &state,
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(basal_flow_scope(Some(agent))),
            None,
            crate::manifest::EVENTS_GET_TOOL,
            json!({"event_key":key(number),"event_name":KIND}),
        )
    };
    assert_eq!(
        get_as("cedar", 2).await["error"],
        json!({
            "code":"event_not_yet_available",
            "message":"could not check whether the hub has this event yet; try again later",
            "retryable":true
        })
    );
    let invisible =
        json!({"code":"event_not_visible","message":"event not visible","retryable":false});
    assert_eq!(get_as("birch", 1).await["error"], invisible);

    poll(&writer, &sub, &key(35), json!({"number":35}));
    assert_eq!(publish_pending(&bus.admin, &writer).await, Ok(1));
    let new = next(&mut live).await;
    assert_eq!(new.info().unwrap().stream_sequence, 35);
    commit(&restored, &new).await.unwrap();
    new.double_ack().await.unwrap();
    assert_eq!(drain_pass(&restored, &account, &sink, 10).await.unwrap(), 2);

    let remaining = replay::replay_page(&bus.admin, &id, &restored, replay_range)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((remaining.next, remaining.through), (34, 34));
    assert_eq!(
        replay::prepare(&restored, 35, 35).await.unwrap(),
        Some(remaining)
    );
    assert_eq!(
        replay::replay_page(&bus.admin, &id, &restored, remaining)
            .await
            .unwrap(),
        None
    );
    state
        .runtime
        .hub_event_recovery_pending
        .store(false, Ordering::Release);
    assert_eq!(drain_pass(&restored, &account, &sink, 10).await.unwrap(), 0);
    assert_eq!(
        get_as("cedar", 34).await["result"]["body"],
        r#"{"number":34}"#
    );
    assert_eq!(get_as("birch", 34).await["error"], invisible);
    assert_eq!(get_as("cedar", 36).await["error"], invisible);
    assert_eq!(replay::prepare(&restored, 35, 35).await.unwrap(), None);
    let (_old_path, old) = test_store("hub-replay-pre-upgrade-reader");
    assert_eq!(replay::prepare(&old, 35, 35).await.unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn a_computer_without_a_hub_stays_healthy_until_a_hub_is_out_of_reach() {
    use cortexkit_bus_client::{Error, HubUnavailableReason};
    use subc_protocol::session::{HealthStatus, ModuleControlResponse};

    let health = HealthState::new();
    let outage_logged = std::sync::atomic::AtomicBool::new(false);
    let refused = |reason| {
        note_round_end(
            &health,
            &outage_logged,
            connect_failed(Error::HubUnavailable(reason)),
        );
        let ModuleControlResponse::HealthCheck { status, .. } = health.report() else {
            panic!("expected a health report");
        };
        status
    };
    health.note_github_hub_consumer(false);
    for _ in 0..3 {
        assert_eq!(refused(HubUnavailableReason::NotSetUp), HealthStatus::Ok);
        tokio::time::advance(Duration::from_secs(61)).await;
    }
    assert_eq!(refused(HubUnavailableReason::Unreachable), HealthStatus::Ok);
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(
        refused(HubUnavailableReason::Unreachable),
        HealthStatus::Degraded
    );
}

fn consumer_metric(health: &HealthState) -> Value {
    let subc_protocol::session::ModuleControlResponse::HealthCheck { metrics, .. } =
        health.report()
    else {
        panic!("expected a health report");
    };
    metrics.unwrap()["githubHubConsumer"].clone()
}

#[tokio::test]
async fn poison_deliveries_are_terminated_and_the_same_consumer_commits_a_newer_record() {
    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("hub-poison-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let hub = hub_stream(&rig.admin).await;
    let box_id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let messages = subscribe(&rig.admin, &box_id, Duration::from_secs(2))
        .await
        .unwrap();
    let (_watch_scratch, watcher) = test_store("hub-poison-watcher");
    let (_peer_scratch, peer) = test_store("hub-poison-peer");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let key = "a".repeat(64);
    poll(&watcher, &sub, &key, json!({"number":7}));
    let mut valid =
        serde_json::to_value(watcher.pending_hub_events(1).unwrap().pop().unwrap()).unwrap();
    valid["future_metadata"] = json!({"added_in_a_newer_build":true});
    let mut invalid_identity = valid.clone();
    invalid_identity["headers"]["repo"] = json!("");

    let subject = "ck.fleet.plexus.events.github.github_issue_changed";
    for (subject, payload) in [
        (subject, b"not JSON".to_vec()),
        (subject, serde_json::to_vec(&invalid_identity).unwrap()),
        (
            "ck.fleet.plexus.events.github.github_pr_changed",
            serde_json::to_vec(&valid).unwrap(),
        ),
        (subject, serde_json::to_vec(&valid).unwrap()),
    ] {
        rig.admin
            .publish(subject, payload.into())
            .await
            .unwrap()
            .await
            .unwrap();
    }

    let health = HealthState::new();
    let mut durable = hub
        .get_consumer::<push::Config>(&format!("plexus-github-{box_id}"))
        .await
        .unwrap();
    tokio::select! {
        code = consume(messages, &peer, &health, Duration::from_secs(30)) => panic!("poison stopped the hub consumer: {code}"),
        result = tokio::time::timeout(LIMIT, async {
            loop {
                let info = durable.info().await.unwrap();
                if info.ack_floor.stream_sequence == 4 && info.num_ack_pending == 0
                    && consumer_metric(&health)["lastDeliveredAtMs"].is_number()
                {
                    assert_eq!(info.num_redelivered, 0);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }) => result.expect("the consumer must settle all four deliveries"),
    }
    let metric = consumer_metric(&health);
    assert_eq!(metric["rejected"], 3);
    assert!(metric["lastDeliveredAtMs"].is_number());
    let original = watcher.canonical_event_by_key(&key).unwrap().unwrap();
    let received = peer.canonical_event_by_key(&key).unwrap().unwrap();
    assert_eq!(received.body, original.body);
    assert_eq!(received.envelope_v2, original.envelope_v2);
}

/// One event the store refuses must hold up neither the healthy events behind it
/// nor the round it shares with the publisher and the watch sync.
#[tokio::test]
async fn a_store_error_retries_only_its_own_event_while_the_consumer_goes_on() {
    use tracing_subscriber::prelude::*;

    let _serial = LIVE.lock().await;
    let scratch = Scratch::directory("hub-store-error-nats");
    let rig = BusFixture::start(scratch.join("nats")).await;
    let hub = hub_stream(&rig.admin).await;
    let box_id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    // Longer than the test may run: only the delayed negative acknowledgement
    // can bring the refused event back in time.
    let ack_wait = LIMIT * 4;
    let messages = subscribe(&rig.admin, &box_id, ack_wait).await.unwrap();
    let (_watch_scratch, watcher) = test_store("hub-store-error-watcher");
    let (peer_scratch, peer) = test_store("hub-store-error-peer");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let refused = "a".repeat(64);
    let healthy = "b".repeat(64);

    let sqlite = rusqlite::Connection::open(peer_scratch.path()).unwrap();
    sqlite
        .execute_batch(&format!(
            "CREATE TRIGGER reject_for_test BEFORE INSERT ON trigger_events
             WHEN NEW.event_key='{refused}'
             BEGIN SELECT RAISE(ABORT, 'test store failure'); END;"
        ))
        .unwrap();
    // Two publishes, so the stream order is certain: the refused event first.
    for (number, key) in [(7, &refused), (8, &healthy)] {
        poll(&watcher, &sub, key, json!({"number":number}));
        assert_eq!(publish_pending(&rig.admin, &watcher).await, Ok(1));
    }

    let mut log_config = cortexkit_log::Config::in_dir("plexus", scratch.join("log"));
    log_config.spec = Some("warn".into());
    let (layer, log) = crate::bus::safe_log_layer(log_config).unwrap();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::Registry::default().with(layer));

    let health = HealthState::new();
    let mut durable = hub
        .get_consumer::<push::Config>(&format!("plexus-github-{box_id}"))
        .await
        .unwrap();
    tokio::select! {
        code = consume(messages, &peer, &health, Duration::from_millis(200)) =>
            panic!("one refused event stopped the hub consumer: {code}"),
        result = tokio::time::timeout(LIMIT, async {
            loop {
                let info = durable.info().await.unwrap();
                // Refused, stored, then refused again and again.
                if info.delivered.consumer_sequence >= 6 {
                    assert_eq!(info.ack_floor.stream_sequence, 0);
                    assert_eq!(info.num_ack_pending, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(peer.canonical_event_exists(&healthy).unwrap());
            assert!(!peer.canonical_event_exists(&refused).unwrap());
            // One line, however often the event is refused and whatever is
            // stored in between.
            let log = std::fs::read_to_string(log.path()).unwrap();
            assert_eq!(log.matches("commit_event").count(), 1, "{log}");
            sqlite.execute_batch("DROP TRIGGER reject_for_test;").unwrap();
            loop {
                let info = durable.info().await.unwrap();
                if info.ack_floor.stream_sequence == 2 && info.num_ack_pending == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }) => result.expect("the refused event must be delivered again and settled"),
    }
    assert!(peer.canonical_event_exists(&refused).unwrap());
    assert_eq!(consumer_metric(&health)["rejected"], 0);
}

fn event_keys(letters: &str) -> Vec<String> {
    letters
        .chars()
        .map(|letter| letter.to_string().repeat(64))
        .collect()
}

fn pending_keys(store: &PlexusStore) -> Vec<String> {
    let events = store.pending_hub_events(100).unwrap();
    events.into_iter().map(|event| event.event_key).collect()
}

#[tokio::test]
async fn four_events_wait_for_the_hub_at_once_and_a_failure_stops_the_sending() {
    let (_scratch, watcher) = test_store("hub-ack-window");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let keys = event_keys("abcdef");
    for key in &keys {
        poll(&watcher, &sub, key, json!({"number":7,"key":key}));
    }
    type Answer = tokio::sync::oneshot::Sender<Result<bool, &'static str>>;
    let (sent, mut arrivals) = tokio::sync::mpsc::unbounded_channel::<(String, Answer)>();
    let batch = publish_batch(&watcher, |event| {
        let (answer, ack) = tokio::sync::oneshot::channel();
        sent.send((event.event_key, answer)).unwrap();
        std::future::ready(Ok(async move { ack.await.unwrap() }))
    });
    let hub = async {
        let mut answers = std::collections::HashMap::new();
        for key in &keys[..4] {
            let (arrived, answer) = recv_within(arrivals.recv(), HANG_GUARD, "an event").await;
            assert_eq!(&arrived, key, "the order of the outbox");
            answers.insert(arrived, answer);
        }
        let mut answer = |key: &String, value| answers.remove(key).unwrap().send(value).unwrap();
        tokio::task::yield_now().await;
        assert!(arrivals.try_recv().is_err(), "the window is full");

        answer(&keys[2], Ok(false));
        let (fifth, last) = recv_within(arrivals.recv(), HANG_GUARD, "the fifth event").await;
        assert_eq!(fifth, keys[4]);
        answer(&keys[1], Err("publish_event_ack"));
        tokio::task::yield_now().await;
        answer(&keys[0], Ok(false));
        answer(&keys[3], Ok(true));
        tokio::task::yield_now().await;
        last.send(Ok(false)).unwrap();
    };
    let (result, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(batch, hub) })
        .await
        .unwrap();
    assert_eq!(result, Err("publish_event_ack"));
    assert!(arrivals.try_recv().is_err(), "nothing new after a failure");
    assert_eq!(pending_keys(&watcher), [keys[1].clone(), keys[5].clone()]);
}

#[tokio::test]
async fn a_stop_before_the_stamp_repeats_the_events_without_a_second_copy() {
    let _serial = LIVE.lock().await;
    let data = Scratch::directory("hub-repeat-nats");
    let bus = BusFixture::start(data.join("nats")).await;
    let mut hub = hub_stream(&bus.admin).await;
    let (path, watcher) = test_store("hub-repeat-watcher");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let keys = event_keys("abcdef");
    for key in &keys {
        poll(&watcher, &sub, key, json!({"number":7,"key":key}));
    }
    for event in watcher.pending_hub_events(4).unwrap() {
        let ack = send_event(&bus.admin, event).await.unwrap();
        assert_eq!(ack.await, Ok(false));
    }
    drop(watcher);

    let watcher = open_test_store(&path);
    assert_eq!(pending_keys(&watcher), keys);
    assert_eq!(publish_pending(&bus.admin, &watcher).await, Ok(6));
    assert!(pending_keys(&watcher).is_empty());
    assert_eq!(hub.info().await.unwrap().state.messages, 6);
    for (sequence, key) in (1..).zip(&keys) {
        let message = hub.get_raw_message(sequence).await.unwrap();
        assert_eq!(
            message.headers.get("Nats-Msg-Id").unwrap().as_str(),
            format!("github:{key}")
        );
    }
}

#[tokio::test]
async fn poll_does_not_publish_local_notices_before_hub_commit() {
    let (_scratch, watcher) = test_store("hub-poll-gate");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let key = "a".repeat(64);
    poll(&watcher, &sub, &key, json!({"number":7}));
    let sink = MockPublisher::default();
    let account = AccountNames::derive(ACCOUNT).unwrap();
    assert_eq!(drain_pass(&watcher, &account, &sink, 10).await.unwrap(), 0);
    assert!(sink.published.lock().unwrap().is_empty());
    assert_eq!(watcher.pending_hub_events(10).unwrap()[0].event_key, key);
    // A publish acknowledgement alone must not make the local notice eligible.
    watcher.mark_hub_published(&[key]).unwrap();
    assert_eq!(drain_pass(&watcher, &account, &sink, 10).await.unwrap(), 0);
}

#[tokio::test]
async fn two_boxes_receive_same_bytes_and_redelivery_after_commit_does_not_repeat_notices() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let mut hub = hub_stream(&rig.admin).await;
    let watcher_id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let peer_id = BoxId::parse("fedcba9876543210fedcba9876543210").unwrap();
    let wait = Duration::from_secs(2);
    let mut watch_messages = subscribe(&rig.admin, &watcher_id, wait).await.unwrap();
    let mut peer_messages = subscribe(&rig.admin, &peer_id, wait).await.unwrap();
    let (watch_path, watcher) = test_store("hub-watcher");
    let (peer_path, peer) = test_store("hub-peer");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    seed_agent_binding(&watch_path, "watcher", REPO);
    seed_agent_binding(&peer_path, "reader", REPO);
    let key = "b".repeat(64);
    poll(
        &watcher,
        &sub,
        &key,
        json!({"number":7,"user":{"login":"watcher[bot]","type":"Bot"}}),
    );
    let frozen = watcher.canonical_event_by_key(&key).unwrap().unwrap();
    let envelope: Value = serde_json::from_str(frozen.envelope_v2.as_ref().unwrap()).unwrap();
    assert_eq!(envelope["author_is_agent_bot"], true);
    assert_eq!(
        get(&peer, "reader", &key, 1).await["error"]["code"],
        "event_not_visible"
    );

    let session = rig.session().await;
    let mut local = rig
        .admin
        .get_stream(session.account.streams().event.clone())
        .await
        .unwrap();
    assert_eq!(local.info().await.unwrap().state.messages, 0);
    let retry = watcher.pending_hub_events(10).unwrap().pop().unwrap();
    assert_eq!(publish_pending(&rig.admin, &watcher).await, Ok(1));
    let again = send_event(&rig.admin, retry).await.unwrap();
    assert_eq!(again.await, Ok(true));
    assert_eq!(hub.info().await.unwrap().state.messages, 1);

    let delivered = next(&mut peer_messages).await;
    let source = next(&mut watch_messages).await;
    assert_eq!(source.payload, delivered.payload);
    assert_eq!(
        delivered
            .headers
            .as_ref()
            .unwrap()
            .get("Nats-Msg-Id")
            .unwrap()
            .as_str(),
        format!("github:{key}")
    );
    commit(&watcher, &source).await.unwrap();
    source.double_ack().await.unwrap();
    let watch_sink = MockPublisher::default();
    assert_eq!(
        drain_pass(&watcher, &session.account, &watch_sink, 10)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        drain_pass(&watcher, &session.account, &watch_sink, 10)
            .await
            .unwrap(),
        0
    );
    assert_eq!(watch_sink.published.lock().unwrap()[0].id, key);

    assert_eq!(
        drain_pass(&peer, &session.account, &*session.publisher, 10)
            .await
            .unwrap(),
        0
    );
    commit(&peer, &delivered).await.unwrap();
    assert_eq!(
        drain_pass(&peer, &session.account, &*session.publisher, 10)
            .await
            .unwrap(),
        2
    );
    let notice = local.get_raw_message(1).await.unwrap();
    assert_eq!(
        notice.subject.as_str(),
        session.account.event_subject("plexus", KIND, 1).unwrap()
    );
    // The peer's own binding decides who its notices are for, and the author is
    // the watcher's bot, not the peer's.
    assert_eq!(notice.headers.get("agent").unwrap().as_str(), "reader");
    assert_eq!(notice.headers.get("repo").unwrap().as_str(), REPO);
    assert_eq!(notice.headers.get("Nats-Msg-Id").unwrap().as_str(), key);
    assert_eq!(
        get(&peer, "reader", &key, 1).await["result"]["body"],
        frozen.body
    );
    assert_eq!(
        get(&peer, "reader", &key, 2).await["result"]["body"],
        frozen.envelope_v2.unwrap().replace(
            r#""author_is_agent_bot":true"#,
            r#""author_is_agent_bot":false"#
        )
    );
    assert_eq!(
        get(&peer, "watcher", &key, 1).await["error"]["code"],
        "event_not_visible"
    );

    // Crash after the record and local notice were committed but before the
    // server received the hub acknowledgement. Resume the same durable.
    drop(peer_messages);
    drop(delivered);
    drop(peer);
    let peer = open_test_store(&peer_path);
    let mut peer_messages = subscribe(&rig.admin, &peer_id, wait).await.unwrap();
    let replay = next(&mut peer_messages).await;
    assert!(replay.info().unwrap().delivered > 1);
    commit(&peer, &replay).await.unwrap();
    replay.double_ack().await.unwrap();
    assert_eq!(
        drain_pass(&peer, &session.account, &*session.publisher, 10)
            .await
            .unwrap(),
        0
    );
    assert_eq!(local.info().await.unwrap().state.messages, 2);
}

/// A backup was made after the hub took an event and before its copy came back.
/// The original store took the copy later, so the hub doesn't deliver it to the
/// restored one. The event is sent again, and its notice goes out.
#[tokio::test]
async fn a_restored_store_sends_an_event_again_that_the_hub_already_gave_back() {
    let _serial = LIVE.lock().await;
    let data = Scratch::directory("hub-restore-nats");
    let bus = BusFixture::start(data.join("nats")).await;
    let mut hub = hub_stream(&bus.admin).await;
    let box_id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let wait = Duration::from_secs(30);
    let account = AccountNames::derive(ACCOUNT).unwrap();
    let sink = MockPublisher::default();
    let (path, watcher) = test_store("hub-restore");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    let key = "a".repeat(64);
    poll(&watcher, &sub, &key, json!({"number":7}));
    let frozen = watcher.canonical_event_by_key(&key).unwrap().unwrap();

    assert_eq!(publish_pending(&bus.admin, &watcher).await, Ok(1));
    assert_eq!(drain_pass(&watcher, &account, &sink, 10).await.unwrap(), 0);
    let backup = data.join("restored.db");
    rusqlite::Connection::open(path.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();

    let mut messages = subscribe(&bus.admin, &box_id, wait).await.unwrap();
    let copy = next(&mut messages).await;
    commit(&watcher, &copy).await.unwrap();
    copy.double_ack().await.unwrap();
    drop(messages);
    drop(watcher);

    // Another computer watches GitHub now. An event that it observes and that
    // arrives here shows that the hub has nothing left from before.
    let restored = open_test_store(&backup);
    let (_other_scratch, other) = test_store("hub-restore-other");
    let sub = seed_connection_and_subscription(&other, "conn-github");
    poll(&other, &sub, &"b".repeat(64), json!({"number":8}));
    assert_eq!(publish_pending(&bus.admin, &other).await, Ok(1));
    let mut messages = subscribe(&bus.admin, &box_id, wait).await.unwrap();
    let copy = next(&mut messages).await;
    commit(&restored, &copy).await.unwrap();
    copy.double_ack().await.unwrap();
    drop(messages);
    assert_eq!(drain_pass(&restored, &account, &sink, 10).await.unwrap(), 2);
    let now = plexus_core::now_ms();
    requeue_unreturned(&restored, now + 9 * 60_000)
        .await
        .unwrap();
    assert_eq!(publish_pending(&bus.admin, &restored).await, Ok(0));
    requeue_unreturned(&restored, now + 11 * 60_000)
        .await
        .unwrap();
    assert_eq!(publish_pending(&bus.admin, &restored).await, Ok(1));
    assert_eq!(hub.info().await.unwrap().state.messages, 2);
    assert_eq!(
        drain_pass(&restored, &account, &sink, 10).await.unwrap(),
        2,
        "the duplicate acknowledgement releases the local notice without a new delivery"
    );

    assert_eq!(drain_pass(&restored, &account, &sink, 10).await.unwrap(), 0);
    assert_eq!(restored.event_outbox_health().unwrap().depth, 0);
    let told = restored.canonical_event_by_key(&key).unwrap().unwrap();
    assert_eq!(told.body, frozen.body);
    assert_eq!(told.envelope_v2, frozen.envelope_v2);
}

#[tokio::test]
async fn oversized_hub_events_keep_fitting_v2_and_refuse_missing_bodies_without_a_false_hint() {
    let _serial = LIVE.lock().await;
    let data = Scratch::directory("hub-oversize-nats");
    let bus = BusFixture::start(data.join("nats")).await;
    let (watch_path, watcher) = test_store("hub-oversize-watcher");
    let (peer_path, peer) = test_store("hub-oversize-peer");
    let sub = seed_connection_and_subscription(&watcher, "conn-github");
    seed_agent_binding(&watch_path, "reader", REPO);
    seed_agent_binding(&peer_path, "reader", REPO);
    let partial = "c".repeat(64);
    let headers_only = "d".repeat(64);
    let large = "x".repeat(1024 * 1024);
    poll(&watcher, &sub, &partial, json!({"number":7,"body":large}));
    poll(
        &watcher,
        &sub,
        &headers_only,
        json!({"number":8,"html_url":large}),
    );

    assert!(
        publish_pending(&bus.admin, &watcher).await.is_err(),
        "stream is absent"
    );
    drop(watcher);
    let watcher = open_test_store(&watch_path);
    assert_eq!(watcher.pending_hub_events(10).unwrap().len(), 2);
    let hub = hub_stream(&bus.admin).await;
    let box_id = BoxId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let mut messages = subscribe(&bus.admin, &box_id, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(publish_pending(&bus.admin, &watcher).await, Ok(2));
    for _ in 0..2 {
        let message = next(&mut messages).await;
        commit(&peer, &message).await.unwrap();
        message.double_ack().await.unwrap();
    }
    let partial_row = peer.canonical_event_by_key(&partial).unwrap().unwrap();
    assert!(partial_row.body_omitted(1));
    assert!(!partial_row.body_omitted(2));
    let (v1, v2) = (
        get(&peer, "reader", &partial, 1).await,
        get(&peer, "reader", &partial, 2).await,
    );
    assert_eq!(v1, get(&watcher, "reader", &partial, 1).await);
    assert_eq!(v1["error"]["code"], "response_too_large");
    assert!(v1["error"]["message"]
        .as_str()
        .unwrap()
        .contains("read it with version 2"));
    assert_eq!(v2["result"]["body"], partial_row.envelope_v2.unwrap());

    let omitted = peer.canonical_event_by_key(&headers_only).unwrap().unwrap();
    assert!(omitted.body_omitted(1) && omitted.body_omitted(2));
    assert!(omitted.body.is_empty() && omitted.envelope_v2.is_none());
    let plain = get(&watcher, "reader", &headers_only, 2).await;
    assert_eq!(plain["error"]["code"], "response_too_large");
    assert_eq!(get(&peer, "reader", &headers_only, 1).await, plain);
    assert_eq!(get(&peer, "reader", &headers_only, 2).await, plain);

    let sink = MockPublisher::default();
    assert_eq!(
        drain_pass(&peer, &AccountNames::derive(ACCOUNT).unwrap(), &sink, 10)
            .await
            .unwrap(),
        4
    );
    let notice = sink
        .published
        .lock()
        .unwrap()
        .iter()
        .find(|notice| notice.id == format!("{headers_only}.v2"))
        .unwrap()
        .clone();
    assert_eq!(notice.digest.to_string(), omitted.digest_v2.unwrap());
    assert!(hub.get_raw_message(1).await.unwrap().payload.len() < 1024 * 1024);
}
