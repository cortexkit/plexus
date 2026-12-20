use super::*;
use crate::{
    bus::tests::{
        insert_poll_event_at, open_test_store, seed_connection_and_subscription, test_store,
        MockPublisher,
    },
    events_get_tests::{basal_flow_scope, execute_tool_call, seed_agent_binding},
    hub_events::{commit, publish_event, publish_pending, subscribe},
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
    assert_eq!(publish_event(&rig.admin, retry).await, Ok(true));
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
    assert_eq!(notice.headers.get("agent").unwrap().as_str(), "watcher");
    assert_eq!(notice.headers.get("repo").unwrap().as_str(), REPO);
    assert_eq!(notice.headers.get("Nats-Msg-Id").unwrap().as_str(), key);
    assert_eq!(
        get(&peer, "reader", &key, 1).await["result"]["body"],
        frozen.body
    );
    assert_eq!(
        get(&peer, "reader", &key, 2).await["result"]["body"],
        frozen.envelope_v2.unwrap()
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
