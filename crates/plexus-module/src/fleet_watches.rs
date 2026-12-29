//! Replicate GitHub watch definitions and compare-and-set their checkpoints.

use std::{collections::BTreeMap, error::Error, sync::Arc, time::Duration};

use async_nats::jetstream::{self, consumer, context::PublishError, context::PublishErrorKind, kv};
use cortexkit_bus_naming::federation::{module_deliver_prefix, BoxId};
use futures_util::StreamExt;
use plexus_core::{storage::fleet_watches::WatchEdit, PlexusStore};
use serde_json::Value;

use crate::{role_lease::RoleLease, ModuleState};

pub(super) const BUCKET: &str = "plexus-watches";
const STREAM: &str = "KV_plexus-watches";
const BATCH: u32 = 16;
const MAX_VALUE: usize = 64 * 1024;
const RETRY: Duration = Duration::from_secs(30);
const DELIVERY_CHECK: Duration = Duration::from_secs(60);
/// The least time between two readings of the whole bucket after refused writes.
const READ_AGAIN_AFTER: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

fn definition(edit: &WatchEdit) -> Result<(String, Option<usize>), &'static str> {
    let mut next: Value = serde_json::from_str(&edit.body).map_err(|_| "encode_watch")?;
    let local_cursor = next["cursor_state"].clone();
    let mut has_previous_cursor = false;
    if next["kind"] == "subscription" && next["outside"] == true && next["status"] == "retired" {
        // Adding and ending attachments are independent writes. An empty
        // attachment set already stops this poll; ending one watch cannot
        // disable a concurrent attachment from another computer.
        next["status"] = Value::String("active".into());
    }
    if next["kind"] == "subscription" {
        if let Some(previous) = &edit.previous {
            let previous: Value = serde_json::from_str(previous).map_err(|_| "decode_watch")?;
            if previous["kind"] == "subscription" && previous["cursor_kind"] == next["cursor_kind"]
            {
                next["cursor_state"] = previous["cursor_state"].clone();
                next["last_success_at_ms"] = previous["last_success_at_ms"].clone();
                has_previous_cursor = true;
            }
        }
    }
    let payload = next.to_string();
    if next["kind"] == "subscription" && payload.len() > MAX_VALUE && !has_previous_cursor {
        next["cursor_state"] = serde_json::json!({});
        next["last_success_at_ms"] = Value::Null;
        return Ok((next.to_string(), Some(payload.len())));
    }
    let keeps_local = next["kind"] == "subscription"
        && next["cursor_state"] != local_cursor
        && (edit.local_only || edit.body.len() > MAX_VALUE);
    Ok((payload, keeps_local.then_some(edit.body.len())))
}

#[derive(Debug)]
pub(super) enum WriteError {
    Permanent(&'static str),
    Transient(&'static str),
}

fn classify(error: &kv::UpdateError) -> WriteError {
    match error.kind() {
        kv::UpdateErrorKind::InvalidKey => return WriteError::Permanent("invalid_key"),
        kv::UpdateErrorKind::TimedOut => return WriteError::Transient("watch_write_timeout"),
        _ => {}
    }
    let publish = error
        .source()
        .and_then(|source| source.downcast_ref::<PublishError>());
    match publish.map(PublishError::kind) {
        Some(PublishErrorKind::MaxPayloadExceeded) => WriteError::Permanent("payload_limit"),
        Some(PublishErrorKind::Other)
            if publish
                .and_then(Error::source)
                .is_some_and(|source| source.is::<jetstream::Error>()) =>
        {
            WriteError::Permanent("broker_refused")
        }
        _ => WriteError::Transient("write_watch"),
    }
}

pub(super) async fn put(
    bucket: &kv::Store,
    key: &str,
    body: &str,
    revision: u64,
) -> Result<Option<u64>, WriteError> {
    if body.len() > MAX_VALUE {
        return Err(WriteError::Permanent("value_limit"));
    }
    match bucket.update(key, body.to_owned().into(), revision).await {
        Ok(revision) => Ok(Some(revision)),
        Err(error) if error.kind() == kv::UpdateErrorKind::WrongLastRevision => Ok(None),
        Err(error) => Err(classify(&error)),
    }
}

/// Sends the queued changes. Returns whether more are waiting. The hub refuses a
/// change to a watch that isn't at the revision known here, and `refused` hears so.
pub(super) async fn drain(
    bucket: &kv::Store,
    store: &Arc<PlexusStore>,
    watcher: &RoleLease,
    refused: impl Fn(),
) -> Result<bool, &'static str> {
    let db = store.clone();
    let edits = tokio::task::spawn_blocking(move || db.pending_fleet_watch_edits(BATCH))
        .await
        .map_err(|_| "read_edits_join")?
        .map_err(|_| "read_edits")?;
    let full = edits.len() == BATCH as usize;
    let mut progress = false;
    for edit in edits {
        let (body, local_cursor_size) = definition(&edit)?;
        let (revision, quarantine) = if edit.seed && edit.revision != 0 {
            (None, None)
        } else {
            match put(bucket, &edit.key, &body, edit.revision).await {
                Ok(Some(rev)) => (
                    Some(rev),
                    local_cursor_size.map(|size| (size, "cursor_only")),
                ),
                // The mirror wakes the drain when it observes the winning revision.
                Ok(None) => {
                    refused();
                    continue;
                }
                Err(WriteError::Transient(code)) => return Err(code),
                Err(WriteError::Permanent(code)) => {
                    (None, Some((local_cursor_size.unwrap_or(body.len()), code)))
                }
            }
        };
        let db = store.clone();
        tokio::task::spawn_blocking(move || {
            let ack = revision.map(|rev| (rev, body.as_str()));
            if let Some((size, code)) = quarantine {
                if db
                    .quarantine_fleet_watch_edit(&edit, ack)
                    .map_err(|_| "quarantine_edit")?
                {
                    warn_local_only(&edit.key, size, code);
                }
                Ok(())
            } else {
                db.finish_fleet_watch_edit(&edit, ack)
                    .map_err(|_| "finish_edit")
            }
        })
        .await
        .map_err(|_| "finish_edit_join")??;
        progress = true;
    }
    let more_edits = full && progress;
    if !watcher.held() {
        return Ok(more_edits);
    }
    let db = store.clone();
    let cursors = tokio::task::spawn_blocking(move || db.pending_fleet_watch_cursors(BATCH))
        .await
        .map_err(|_| "read_cursors_join")?
        .map_err(|_| "read_cursors")?;
    let full = cursors.len() == BATCH as usize;
    let mut progress = false;
    for edit in cursors {
        let Ok(admitted) = watcher.begin_act() else {
            break;
        };
        let result = match admitted {
            Some((_permit, time)) => {
                tokio::time::timeout(time, put(bucket, &edit.key, &edit.body, edit.revision))
                    .await
                    .map_err(|_| "watch_cursor_timeout")?
            }
            None => put(bucket, &edit.key, &edit.body, edit.revision).await,
        };
        if matches!(result, Ok(None)) {
            refused();
        }
        let db = store.clone();
        tokio::task::spawn_blocking(move || match result {
            Ok(revision) => db
                .finish_fleet_watch_cursor(&edit, revision)
                .map_err(|_| "finish_cursor"),
            Err(WriteError::Transient(code)) => Err(code),
            Err(WriteError::Permanent(code)) => {
                if db
                    .quarantine_fleet_watch_cursor(&edit)
                    .map_err(|_| "quarantine_cursor")?
                {
                    warn_local_only(&edit.key, edit.body.len(), code);
                }
                Ok(())
            }
        })
        .await
        .map_err(|_| "finish_cursor_join")??;
        progress = true;
    }
    Ok(more_edits || full && progress)
}

fn warn_local_only(key: &str, size: usize, code: &str) {
    tracing::warn!(
        target: "bus",
        watch = %key,
        size_bytes = size,
        code,
        "GitHub fleet watch stays local-only; a later change can retry replication"
    );
}

/// This computer's copy of the shared watches, kept current by a push consumer.
///
/// The hub sends every change once and unacknowledged. One sent while this
/// computer's link to the hub is just coming back can be lost, although the
/// consumer lives on. A lost change to a watch that rarely changes would leave
/// the copy wrong for days, so [`Mirror::follow`] looks for one in two ways and
/// ends when it finds it. The next mirror starts from a fresh snapshot.
pub(super) struct Mirror {
    /// The bucket held no watches when the mirror started.
    pub(super) was_empty: bool,
    consumer: consumer::PushConsumer,
    pub(super) messages: consumer::push::Messages,
    /// Consumer sequence of the newest change that arrived.
    arrived: u64,
}

const CHANGE_LOST: &str = "watch_update_lost";

impl Mirror {
    async fn apply_next(&mut self, store: &Arc<PlexusStore>) -> Result<Change, &'static str> {
        let message = self.messages.next().await;
        apply(store, message, &mut self.arrived).await
    }

    /// Applies changes until the subscription ends or a change was lost.
    pub(super) async fn follow(
        &mut self,
        store: &Arc<PlexusStore>,
        check_every: Duration,
        mut applied: impl FnMut(),
    ) -> &'static str {
        // The count may include a change that is still on its way, so it is
        // compared only at the next check.
        let mut sent_before = 0;
        let mut check = tokio::time::interval(check_every);
        loop {
            // Dropping a `next()` that isn't ready loses nothing.
            let message = tokio::select! {
                biased;
                message = self.messages.next() => message,
                _ = check.tick() => {
                    if self.arrived < sent_before {
                        return CHANGE_LOST;
                    }
                    match self.consumer.info().await {
                        Ok(info) => sent_before = info.delivered.consumer_sequence,
                        Err(_) => return "watch_consumer_info",
                    }
                    continue;
                }
            };
            if let Err(code) = apply(store, message, &mut self.arrived).await {
                return code;
            }
            applied();
        }
    }
}

pub(super) async fn mirror(
    js: &jetstream::Context,
    box_id: &BoxId,
    store: &Arc<PlexusStore>,
) -> Result<Mirror, &'static str> {
    let stream = js
        .get_stream(STREAM)
        .await
        .map_err(|_| "open_watch_stream")?;
    let mut suspected = false;
    loop {
        let db = store.clone();
        let known = tokio::task::spawn_blocking(move || db.fleet_watch_revisions())
            .await
            .map_err(|_| "watch_revisions_join")?
            .map_err(|_| "watch_revisions")?;
        let (mirror, revisions) = watch_snapshot(&stream, box_id, store).await?;
        // The bucket keeps the newest record of each key and never removes one.
        // So it is newer than what was known before, or the hub lost writes that
        // it had confirmed: it was restored, or its computer lost power. Its
        // newest number says nothing, because it gives the lost ones out again.
        let set_back = known
            .iter()
            .any(|(key, known)| revisions.get(key).is_none_or(|now| now < known));
        if set_back && !suspected {
            // A key that changes during the reading can be missing from it.
            suspected = true;
            continue;
        }
        if set_back {
            tracing::warn!(
                target: "bus",
                "the hub lost changes to the shared GitHub watches; sending this computer's again"
            );
            let db = store.clone();
            tokio::task::spawn_blocking(move || {
                db.start_over_with_set_back_hub(plexus_core::now_ms())
            })
            .await
            .map_err(|_| "watch_start_over_join")?
            .map_err(|_| "watch_start_over")?;
            // The first pass ignored the older revisions. Read them again
            // before publishing any seeds, so the bucket wins.
            continue;
        }
        if !mirror.was_empty {
            let db = store.clone();
            tokio::task::spawn_blocking(move || db.discard_unshared_legacy_watches())
                .await
                .map_err(|_| "watch_snapshot_finish_join")?
                .map_err(|_| "watch_snapshot_finish")?;
        }
        return Ok(mirror);
    }
}

/// Reads the newest record of every key, with the revision that each one has.
async fn watch_snapshot(
    stream: &jetstream::stream::Stream,
    box_id: &BoxId,
    store: &Arc<PlexusStore>,
) -> Result<(Mirror, BTreeMap<String, u64>), &'static str> {
    let prefix = module_deliver_prefix(box_id, "plexus").map_err(|_| "watch_delivery_subject")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "watch_delivery_clock")?
        .as_nanos();
    let mut consumer = stream
        .create_consumer(consumer::push::Config {
            deliver_subject: format!("{prefix}.github-watches.{nonce}"),
            filter_subject: format!("$KV.{BUCKET}.>"),
            deliver_policy: consumer::DeliverPolicy::LastPerSubject,
            ack_policy: consumer::AckPolicy::None,
            idle_heartbeat: Duration::from_secs(5),
            inactive_threshold: Duration::from_secs(30),
            ..Default::default()
        })
        .await
        .map_err(|_| "open_watch_consumer")?;
    let was_empty = consumer
        .info()
        .await
        .map_err(|_| "watch_consumer_info")?
        .num_pending
        == 0;
    let messages = consumer
        .messages()
        .await
        .map_err(|_| "subscribe_watch_consumer")?;
    let mut mirror = Mirror {
        was_empty,
        consumer,
        messages,
        arrived: 0,
    };
    loop {
        if mirror
            .consumer
            .info()
            .await
            .map_err(|_| "watch_consumer_info")?
            .push_bound
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut revisions = BTreeMap::new();
    if !was_empty {
        loop {
            let change = mirror.apply_next(store).await?;
            revisions.insert(change.key, change.revision);
            if change.pending == 0 {
                break;
            }
        }
    }
    Ok((mirror, revisions))
}

struct Change {
    key: String,
    revision: u64,
    /// How many more are waiting behind it.
    pending: u64,
}

async fn apply(
    store: &Arc<PlexusStore>,
    message: Option<Result<jetstream::Message, consumer::push::MessagesError>>,
    arrived: &mut u64,
) -> Result<Change, &'static str> {
    let message = message
        .ok_or("watch_subscription_closed")?
        .map_err(|_| "receive_watch_update")?;
    let key = message
        .subject
        .trim_start_matches("$KV.plexus-watches.")
        .to_owned();
    let info = message.info().map_err(|_| "watch_update_metadata")?;
    let revision = info.stream_sequence;
    let pending = info.pending;
    if info.consumer_sequence != *arrived + 1 {
        return Err(CHANGE_LOST);
    }
    *arrived = info.consumer_sequence;
    let body = String::from_utf8(message.payload.to_vec()).map_err(|_| "decode_watch_update")?;
    let db = store.clone();
    let name = key.clone();
    tokio::task::spawn_blocking(move || db.observe_fleet_watch(&name, revision, &body))
        .await
        .map_err(|_| "watch_mirror_join")?
        .map_err(|_| "watch_mirror")?;
    Ok(Change {
        key,
        revision,
        pending,
    })
}

pub(super) async fn run(js: &jetstream::Context, box_id: &BoxId, state: &ModuleState) {
    let Some(ready) = &state.runtime.fleet_watch_ready else {
        return std::future::pending().await;
    };
    let mut warned = false;
    loop {
        let result = sync_once(
            js,
            box_id,
            state.store(),
            &state.runtime.watch_github,
            ready,
            &mut warned,
        )
        .await;
        if !warned {
            tracing::warn!(
                target: "bus",
                code = %result.unwrap_err(),
                "GitHub fleet watches unavailable; queued changes will retry"
            );
            warned = true;
        }
        tokio::time::sleep(RETRY).await;
    }
}

struct Readiness<'a>(&'a tokio::sync::watch::Sender<bool>);

impl Drop for Readiness<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

pub(super) async fn sync_once(
    js: &jetstream::Context,
    box_id: &BoxId,
    store: &Arc<PlexusStore>,
    watcher: &RoleLease,
    ready: &tokio::sync::watch::Sender<bool>,
    warned: &mut bool,
) -> Result<(), &'static str> {
    let _ready = Readiness(ready);
    let bucket = js
        .get_key_value(BUCKET)
        .await
        .map_err(|_| "open_watch_bucket")?;
    let snapshot = || async {
        tokio::time::timeout(Duration::from_secs(30), mirror(js, box_id, store))
            .await
            .map_err(|_| "watch_snapshot_timeout")?
    };
    let mut mirror = snapshot().await?;
    let empty = std::sync::atomic::AtomicBool::new(mirror.was_empty);
    let refused = tokio::sync::Notify::new();
    let consume = async {
        loop {
            let read_at = tokio::time::Instant::now();
            let ended = tokio::select! {
                ended = mirror.follow(store, DELIVERY_CHECK, || {
                    empty.store(false, std::sync::atomic::Ordering::Relaxed)
                }) => Some(ended),
                // Normally another computer changed the same watch, and that
                // change arrives by itself. None does if the hub lost what this
                // computer knows, and only a new snapshot can tell.
                () = async {
                    refused.notified().await;
                    tokio::time::sleep_until(read_at + READ_AGAIN_AFTER).await;
                } => None,
            };
            match ended {
                // The link works, so this computer stays ready to watch GitHub
                // while it reads the watches again.
                Some(CHANGE_LOST) => tracing::warn!(
                    target: "bus",
                    "a change to the shared GitHub watches was lost on its way; reading them all again"
                ),
                Some(ended) => return Err(ended),
                None => {}
            }
            mirror = snapshot().await?;
        }
    };
    let publish = async {
        let mut seeded = false;
        let mut decisions = watcher.decisions();
        loop {
            if !seeded && watcher.held() {
                let db = store.clone();
                let empty = empty.load(std::sync::atomic::Ordering::Relaxed);
                tokio::task::spawn_blocking(move || db.seed_fleet_watches(empty))
                    .await
                    .map_err(|_| "watch_seed_join")?
                    .map_err(|_| "watch_seed")?;
                seeded = true;
            }
            match drain(&bucket, store, watcher, || refused.notify_one()).await {
                Ok(more) => {
                    *warned = false;
                    ready.send_if_modified(|value| {
                        let changed = !*value;
                        *value = true;
                        changed
                    });
                    if more {
                        continue;
                    }
                }
                Err(code) if !*warned => {
                    *warned = true;
                    tracing::warn!(
                        target: "bus",
                        %code,
                        "GitHub fleet watches unavailable; queued changes will retry"
                    );
                }
                Err(_) => {}
            }
            tokio::select! {
                _ = store.fleet_watch_work_queued() => {},
                _ = decisions.changed() => {},
                _ = tokio::time::sleep(RETRY) => {},
            }
        }
    };
    tokio::select! {
        result = consume => result,
        result = publish => result,
    }
}
