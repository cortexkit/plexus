//! GitHub events enter the local notice outbox through the hub consumer.

use std::{
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use async_nats::{jetstream, HeaderMap};
use cortexkit_bus_client::{
    BusClientOptions, Error as BusClientError, HubClient, HubUnavailableReason,
};
use cortexkit_bus_naming::federation::{
    hub_plexus_events_consumer_name, hub_plexus_events_stream, module_deliver_prefix, BoxId,
    HUB_PLEXUS_EVENTS_STREAM, HUB_PLEXUS_EVENTS_SUBJECT,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use plexus_core::{
    storage::hub_events::{HubConsumeOutcome, HubEvent},
    PlexusStore,
};
use serde::Deserialize;
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use tokio::sync::mpsc;

use crate::{bus::reconnect_backoff, health::HealthState, ModuleState};

#[path = "hub_event_replay.rs"]
pub(super) mod replay;

const HEARTBEAT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);
const PUBLISH_BATCH: u32 = 16;
/// How many events may wait for the hub's acknowledgement at once. The watches'
/// positions wait until no event is unacknowledged, so with one at a time a
/// distant hub would hold them back for the sum of all round trips.
const ACK_WINDOW: usize = 4;
/// How long an event the store refused waits before the server sends it again.
///
/// A waiting event keeps one of the consumer's `max_ack_pending` slots. The
/// server fills the other slots with new events, and a waiting event costs one
/// attempt per delay, so up to 31 failing events leave a slot that the healthy
/// ones pass through. With 32 failing at once nothing new arrives, but by then
/// the store is refusing practically everything; those events come back, and
/// free their slots, within one delay of the store working again.
const COMMIT_RETRY: Duration = Duration::from_secs(30);
const MODULE: &str = "plexus";
/// A refused event comes back every [`COMMIT_RETRY`], and a store that is down
/// refuses all of them. One line per period names one of them.
const REFUSED_LOG_PERIOD: Duration = Duration::from_secs(600);
/// The store refused one event. Every other code from `commit` ends the round.
const COMMIT_EVENT: &str = "commit_event";
/// This computer has no hub, for example because it hasn't joined others yet.
const NO_HUB: &str = "no_hub";

/// Name the failed step and log the bus client's own reason. The reason
/// strings carry subjects and server replies, never credentials.
fn because<E: std::fmt::Display>(code: &'static str) -> impl FnOnce(E) -> &'static str {
    move |error| {
        tracing::info!(target: "bus", code, %error, "GitHub hub events step failed");
        code
    }
}

pub(super) fn connect_failed(error: BusClientError) -> &'static str {
    match error {
        BusClientError::HubUnavailable(HubUnavailableReason::NotSetUp) => NO_HUB,
        error => because("open_hub")(error),
    }
}

fn github_subject(kind: &str) -> String {
    let prefix = HUB_PLEXUS_EVENTS_SUBJECT.trim_end_matches('>');
    format!("{prefix}github.{kind}")
}

fn encode(mut event: HubEvent) -> Result<(String, HeaderMap, Vec<u8>), &'static str> {
    let id = format!("github:{}", event.event_key);
    let subject = github_subject(&event.event_name);
    // JetStream's limit includes the NATS header block, not just the payload.
    let overhead = b"NATS/1.0\r\nNats-Msg-Id: \r\n\r\n".len() + id.len();
    let limit = hub_plexus_events_stream()
        .stream
        .max_message_size
        .expect("hub event message limit") as usize;
    let serialize = |event: &HubEvent| serde_json::to_vec(event).map_err(|_| "encode_event");
    let mut body = serialize(&event)?;
    if body.len() + overhead > limit {
        event.omit_v1();
        body = serialize(&event)?;
    }
    if body.len() + overhead > limit {
        event.omit_v2();
        body = serialize(&event)?;
    }
    if body.len() + overhead > limit {
        return Err("event_routing_metadata_too_large");
    }
    let mut headers = HeaderMap::new();
    headers.insert("Nats-Msg-Id", id);
    Ok((subject, headers, body))
}

/// Hand one event to the connection, which keeps the order of the calls. The
/// answer is a second future: the server has the event only once that says so,
/// with whether it had the same event before.
pub(super) async fn send_event(
    js: &jetstream::Context,
    event: HubEvent,
) -> Result<impl Future<Output = Result<bool, &'static str>>, &'static str> {
    let (subject, headers, body) = encode(event)?;
    let ack = js
        .publish_with_headers(subject, headers, body.into())
        .await
        .map_err(because("publish_event"))?;
    Ok(async move {
        let ack = ack.await.map_err(because("publish_event_ack"))?;
        if ack.stream != HUB_PLEXUS_EVENTS_STREAM {
            return Err("publish_wrong_stream");
        }
        Ok(ack.duplicate)
    })
}

pub(super) async fn publish_pending(
    js: &jetstream::Context,
    db: &Arc<PlexusStore>,
) -> Result<usize, &'static str> {
    publish_batch(db, |event| send_event(js, event)).await
}

/// Send the oldest waiting events and stamp the ones the hub acknowledged.
///
/// After a failure nothing new is sent, and the answers still on their way are
/// awaited. An event without one stays in the outbox and is sent again, so it
/// can arrive after a younger one. That does no harm: every event stands for
/// itself, and its message id keeps a repeat from being stored twice.
pub(super) async fn publish_batch<S, A>(
    db: &Arc<PlexusStore>,
    mut send: impl FnMut(HubEvent) -> S,
) -> Result<usize, &'static str>
where
    S: Future<Output = Result<A, &'static str>>,
    A: Future<Output = Result<bool, &'static str>>,
{
    let store = db.clone();
    let mut events = tokio::task::spawn_blocking(move || store.pending_hub_events(PUBLISH_BATCH))
        .await
        .map_err(|_| "read_outbox_join")?
        .map_err(|_| "read_outbox")?
        .into_iter();
    let mut acknowledged = Vec::new();
    let mut duplicates = Vec::new();
    let mut result = Ok(());
    let mut waiting = FuturesUnordered::new();
    loop {
        while result.is_ok() && waiting.len() < ACK_WINDOW {
            let Some(event) = events.next() else {
                break;
            };
            let key = event.event_key.clone();
            match send(event).await {
                Ok(ack) => waiting.push(async move { ack.await.map(|duplicate| (key, duplicate)) }),
                Err(code) => result = Err(code),
            }
        }
        match waiting.next().await {
            Some(Ok((key, true))) => duplicates.push(key),
            Some(Ok((key, false))) => acknowledged.push(key),
            Some(Err(code)) => result = result.and(Err(code)),
            None => break,
        }
    }
    let count = acknowledged.len() + duplicates.len();
    if count > 0 {
        let store = db.clone();
        tokio::task::spawn_blocking(move || {
            store.mark_hub_publish_acks(&acknowledged, &duplicates)
        })
        .await
        .map_err(|_| "stamp_outbox_join")?
        .map_err(|_| "stamp_outbox")?;
    }
    result.map(|()| count)
}

/// Send what the hub took ten minutes ago or earlier once more if it hasn't come
/// back. A returned copy or a duplicate acknowledgement makes the notice due.
pub(super) async fn requeue_unreturned(
    db: &Arc<PlexusStore>,
    now_ms: i64,
) -> Result<(), &'static str> {
    let store = db.clone();
    let count = tokio::task::spawn_blocking(move || store.requeue_unreturned_hub_events(now_ms))
        .await
        .map_err(|_| "requeue_outbox_join")?
        .map_err(|_| "requeue_outbox")?;
    if count > 0 {
        tracing::info!(
            target: "bus",
            event_count = count,
            "GitHub events didn't come back from the hub; sending them again"
        );
    }
    Ok(())
}

fn consumer_config(box_id: &BoxId, ack_wait: Duration) -> jetstream::consumer::push::Config {
    let name = hub_plexus_events_consumer_name(box_id);
    let prefix = module_deliver_prefix(box_id, MODULE).expect("fixed module id is valid");
    jetstream::consumer::push::Config {
        durable_name: Some(name),
        deliver_subject: format!("{prefix}.github-events"),
        filter_subject: github_subject(">"),
        deliver_policy: jetstream::consumer::DeliverPolicy::All,
        ack_policy: jetstream::consumer::AckPolicy::Explicit,
        ack_wait,
        max_ack_pending: 32,
        idle_heartbeat: HEARTBEAT,
        ..Default::default()
    }
}

#[cfg(test)]
pub(super) async fn subscribe(
    js: &jetstream::Context,
    box_id: &BoxId,
    ack_wait: Duration,
) -> Result<jetstream::consumer::push::Messages, &'static str> {
    subscribe_with_position(js, box_id, ack_wait)
        .await
        .map(|(messages, _, _)| messages)
}

pub(super) async fn subscribe_with_position(
    js: &jetstream::Context,
    box_id: &BoxId,
    ack_wait: Duration,
) -> Result<(jetstream::consumer::push::Messages, u64, u64), &'static str> {
    let stream = js
        .get_stream(HUB_PLEXUS_EVENTS_STREAM)
        .await
        .map_err(because("open_event_stream"))?;
    let config = consumer_config(box_id, ack_wait);
    let name = config.durable_name.clone().expect("consumer is durable");
    let mut consumer = stream
        .get_or_create_consumer(&name, config)
        .await
        .map_err(because("open_event_consumer"))?;
    let messages = consumer
        .messages()
        .await
        .map_err(because("subscribe_event_consumer"))?;
    // A Core NATS subscribe queues a command, so its return does not prove
    // that the server accepted the delivery subject and sees interest in it.
    let ack_floor = tokio::time::timeout(HEARTBEAT, async {
        loop {
            let info = consumer
                .info()
                .await
                .map_err(because("event_consumer_info"))?;
            if info.push_bound {
                return Ok::<u64, &'static str>(info.ack_floor.stream_sequence);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "event_consumer_not_bound")??;
    let last = stream
        .get_info()
        .await
        .map_err(because("event_stream_info"))?
        .state
        .last_sequence;
    Ok((messages, ack_floor, last))
}

#[derive(Debug)]
pub(super) enum CommitOutcome {
    Committed,
    Rejected {
        key: Option<String>,
        code: &'static str,
    },
}

pub(super) async fn commit(
    db: &Arc<PlexusStore>,
    message: &jetstream::Message,
) -> Result<CommitOutcome, &'static str> {
    commit_delivery(db, message, false).await
}

async fn commit_delivery(
    db: &Arc<PlexusStore>,
    message: &jetstream::Message,
    restoring: bool,
) -> Result<CommitOutcome, &'static str> {
    let event: HubEvent = match serde_json::from_slice(&message.payload) {
        Ok(event) => event,
        Err(_) => {
            #[derive(Deserialize)]
            struct EventKey {
                event_key: String,
            }
            return Ok(CommitOutcome::Rejected {
                key: serde_json::from_slice::<EventKey>(&message.payload)
                    .ok()
                    .map(|record| record.event_key),
                code: "decode_event",
            });
        }
    };
    if message.subject.as_str() != github_subject(&event.event_name) {
        return Ok(CommitOutcome::Rejected {
            key: Some(event.event_key),
            code: "event_subject_mismatch",
        });
    }
    let info = message.info().map_err(|_| "event_delivery_metadata")?;
    let sequence = info.stream_sequence;
    let published_at_ms = i64::try_from(info.published.unix_timestamp_nanos() / 1_000_000)
        .map_err(|_| "event_delivery_metadata")?;
    let store = db.clone();
    tokio::task::spawn_blocking(move || {
        match if restoring {
            store.restore_hub_event(&event, published_at_ms)
        } else {
            store.consume_hub_event_at(&event, sequence)
        } {
            Ok(HubConsumeOutcome::Committed) => {
                if !restoring {
                    store.note_hub_delivery(published_at_ms);
                }
                Ok(CommitOutcome::Committed)
            }
            Ok(HubConsumeOutcome::InvalidIdentity) => Ok(CommitOutcome::Rejected {
                key: Some(event.event_key),
                code: "invalid_event_identity",
            }),
            Err(_) => Err(COMMIT_EVENT),
        }
    })
    .await
    .map_err(|_| "commit_event_join")?
}

fn rejection_id(message: &jetstream::Message, key: Option<String>) -> String {
    // Only log canonical keys, never untrusted message text as an identifier.
    if let Some(key) = key.filter(|key| {
        key.len() == 64
            && key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        format!("event_key={key}")
    } else if let Ok(info) = message.info() {
        format!("stream_sequence={}", info.stream_sequence)
    } else {
        "stream_sequence=unknown".into()
    }
}

pub(super) async fn consume(
    mut messages: jetstream::consumer::push::Messages,
    db: &Arc<PlexusStore>,
    health: &HealthState,
    commit_retry: Duration,
) -> &'static str {
    let mut refused_logged: Option<tokio::time::Instant> = None;
    while let Some(message) = messages.next().await {
        let Ok(message) = message else {
            return "receive_event";
        };
        match commit(db, &message).await {
            Ok(CommitOutcome::Committed) => {}
            Ok(CommitOutcome::Rejected { key, code }) => {
                if message
                    .double_ack_with(jetstream::AckKind::Term)
                    .await
                    .is_err()
                {
                    return "term_event";
                }
                tracing::warn!(
                    target: "bus",
                    code,
                    event_key = %rejection_id(&message, key),
                    "GitHub hub event rejected"
                );
                health.note_github_hub_rejection();
                continue;
            }
            // The store refused this one event. Ending the round would also stop
            // the publisher and the watch sync, and without the watch sync this
            // computer can't keep or get the watching role. So only this event
            // waits, uncommitted and unacknowledged, for another delivery.
            Err(code @ COMMIT_EVENT) => {
                if message
                    .ack_with(jetstream::AckKind::Nak(Some(commit_retry)))
                    .await
                    .is_err()
                {
                    return "nak_event";
                }
                if refused_logged.is_none_or(|logged| logged.elapsed() >= REFUSED_LOG_PERIOD) {
                    refused_logged = Some(tokio::time::Instant::now());
                    tracing::warn!(
                        target: "bus",
                        code,
                        event_key = %rejection_id(&message, None),
                        "GitHub hub event not stored; it will be delivered again"
                    );
                }
                continue;
            }
            Err(code) => return code,
        }
        // The notice drain may already have woken up, but neither a notice
        // nor this acknowledgement can precede the record's SQLite commit.
        if message.ack().await.is_err() {
            return "ack_event";
        }
        health.note_github_hub_delivery();
    }
    "event_subscription_closed"
}

async fn publish_loop(js: &jetstream::Context, db: &Arc<PlexusStore>, outage_logged: &AtomicBool) {
    let mut failures = 0u32;
    loop {
        let published = match requeue_unreturned(db, plexus_core::now_ms()).await {
            Ok(()) => publish_pending(js, db).await,
            Err(code) => Err(code),
        };
        match published {
            Ok(count) => {
                if count > 0 {
                    outage_logged.store(false, Ordering::Relaxed);
                }
                failures = 0;
                if count < PUBLISH_BATCH as usize {
                    tokio::select! {
                        _ = db.hub_events_committed() => {},
                        _ = tokio::time::sleep(IDLE) => {},
                    }
                }
            }
            Err(code) => {
                warn_outage(outage_logged, code);
                failures = failures.saturating_add(1);
                tokio::time::sleep(reconnect_backoff(failures)).await;
            }
        }
    }
}

fn warn_outage(outage_logged: &AtomicBool, code: &str) {
    // Publishing can observe the same outage as the consumer (for example if
    // the stream vanishes while a batch is in flight). Log that outage once.
    if !outage_logged.swap(true, Ordering::Relaxed) {
        tracing::warn!(target: "bus", code, "GitHub hub events unavailable; the outbox will retry");
    }
}

pub(super) fn spawn(
    state: Arc<ModuleState>,
    connection_file: PathBuf,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    struct Liveness(Arc<HealthState>);
    impl Drop for Liveness {
        fn drop(&mut self) {
            self.0.note_github_hub_consumer(false);
        }
    }
    let liveness = Liveness(state.health.clone());
    liveness.0.note_github_hub_consumer(false);
    tokio::spawn(async move {
        let _liveness = liveness;
        tokio::select! {
            _ = stop.recv() => {},
            _ = run(&connection_file, &state) => {},
        }
    })
}

async fn run(path: &std::path::Path, state: &ModuleState) {
    let health = &state.health;
    let mut failures = 0u32;
    let outage_logged = AtomicBool::new(false);
    loop {
        let connection = async {
            let subc = SubcConsumer::connect(path, ConsumerOptions::default())
                .await
                .map_err(because("open_credential_route"))?;
            let mut opts = BusClientOptions::new(MODULE).map_err(|_| "hub_options")?;
            opts.startup_grace = Duration::ZERO;
            HubClient::connect(Arc::new(subc), opts)
                .await
                .map_err(connect_failed)
        }
        .await;
        let code = match connection {
            Ok(hub) => run_connection(&hub, state, &mut failures, &outage_logged).await,
            Err(code) => code,
        };
        if code == NO_HUB {
            state
                .runtime
                .hub_event_recovery_pending
                .store(false, Ordering::Release);
        }
        note_round_end(health, &outage_logged, code);
        failures = failures.saturating_add(1);
        tokio::time::sleep(reconnect_backoff(failures)).await;
    }
}

pub(super) fn note_round_end(health: &HealthState, outage_logged: &AtomicBool, code: &str) {
    if code == NO_HUB {
        health.note_github_hub_not_set_up();
        return;
    }
    if code != "hub_connection_replaced" {
        warn_outage(outage_logged, code);
    }
    health.note_github_hub_consumer(false);
}

/// Before anything is read from or sent to a hub: what this computer keeps about
/// the shared watches and events belongs to one hub.
pub(super) async fn enter_hub(db: &Arc<PlexusStore>, hub: &str) -> Result<(), &'static str> {
    let store = db.clone();
    let id = hub.to_owned();
    let changed = tokio::task::spawn_blocking(move || store.enter_hub(&id, plexus_core::now_ms()))
        .await
        .map_err(|_| "enter_hub_join")?
        .map_err(|_| "enter_hub")?;
    if changed {
        tracing::info!(
            target: "bus",
            hub_id = %hub,
            "another hub; giving it this computer's GitHub watches and recent events"
        );
    }
    Ok(())
}

async fn run_connection(
    hub: &HubClient,
    state: &ModuleState,
    failures: &mut u32,
    outage_logged: &AtomicBool,
) -> &'static str {
    let store = state.store();
    let health = &state.health;
    let mut changes = hub.connection_changes();
    // The receiver is a clone of the client's own and may hold a replacement
    // made before this round. Only one made after it ends the round.
    changes.borrow_and_update();
    let Some(box_id) = hub.box_id() else {
        return "missing_box_id";
    };
    let Ok(js) = hub.jetstream() else {
        return "hub_connection_unavailable";
    };
    if let Some(current) = hub.hub() {
        if let Err(code) = enter_hub(store, current.id()).await {
            return code;
        }
    }
    let (messages, floor, last) =
        match subscribe_with_position(&js, &box_id, Duration::from_secs(30)).await {
            Ok(subscription) => subscription,
            Err(code) => return code,
        };
    let initial_replay = match replay::prepare(store, floor, last).await {
        Ok(replay) => replay,
        Err(code) => return code,
    };
    let recovery_pending = &state.runtime.hub_event_recovery_pending;
    recovery_pending.store(initial_replay.is_some(), Ordering::Release);
    let mut transport = hub.connection_state();
    health.note_github_hub_consumer(true);
    *failures = 0;
    outage_logged.store(false, Ordering::Relaxed);
    tokio::select! {
        code = consume(messages, store, health, COMMIT_RETRY) => code,
        _ = replay::run(&js, &box_id, store, recovery_pending, initial_replay) => "hub_event_recovery_stopped",
        _ = publish_loop(&js, store, outage_logged) => "hub_publisher_stopped",
        _ = crate::fleet_watches::run(&js, &box_id, state) => "hub_watch_sync_stopped",
        _ = changes.changed() => "hub_connection_replaced",
        _ = transport.wait_for(|state| !matches!(state, cortexkit_bus_client::ConnectionState::Connected)) => "hub_connection_lost",
    }
}
