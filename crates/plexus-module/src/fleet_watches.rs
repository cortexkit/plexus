//! Replicate GitHub watch definitions and compare-and-set their checkpoints.

use std::{sync::Arc, time::Duration};

use async_nats::jetstream::{self, consumer, kv};
use cortexkit_bus_naming::federation::{module_deliver_prefix, BoxId};
use futures_util::StreamExt;
use plexus_core::{storage::fleet_watches::WatchEdit, PlexusStore};
use serde_json::Value;

use crate::{connector_home::ConnectorHome, ModuleState};

pub(super) const BUCKET: &str = "plexus-watches";
const STREAM: &str = "KV_plexus-watches";
const BATCH: u32 = 16;
const RETRY: Duration = Duration::from_secs(1);

fn definition(edit: &WatchEdit) -> Result<String, &'static str> {
    let mut next: Value = serde_json::from_str(&edit.body).map_err(|_| "encode_watch")?;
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
            }
        }
    }
    Ok(next.to_string())
}

pub(super) async fn put(
    bucket: &kv::Store,
    key: &str,
    body: &str,
    revision: u64,
) -> Result<Option<u64>, &'static str> {
    match bucket.update(key, body.to_owned().into(), revision).await {
        Ok(revision) => Ok(Some(revision)),
        Err(error) if error.kind() == kv::UpdateErrorKind::WrongLastRevision => Ok(None),
        Err(_) => Err("write_watch"),
    }
}

pub(super) async fn drain(
    bucket: &kv::Store,
    store: &Arc<PlexusStore>,
    watcher: &ConnectorHome,
) -> Result<(), &'static str> {
    let db = store.clone();
    let edits = tokio::task::spawn_blocking(move || db.pending_fleet_watch_edits(BATCH))
        .await
        .map_err(|_| "read_edits_join")?
        .map_err(|_| "read_edits")?;
    for edit in edits {
        let body = definition(&edit)?;
        let revision = if edit.seed && edit.revision != 0 {
            None
        } else {
            match put(bucket, &edit.key, &body, edit.revision).await? {
                Some(rev) => Some(rev),
                // The push mirror will supply the winning revision. Only a
                // definition edit may retry against that newer revision.
                None => continue,
            }
        };
        let db = store.clone();
        tokio::task::spawn_blocking(move || {
            db.finish_fleet_watch_edit(&edit, revision.map(|rev| (rev, body.as_str())))
        })
        .await
        .map_err(|_| "finish_edit_join")?
        .map_err(|_| "finish_edit")?;
    }
    let db = store.clone();
    let cursors = tokio::task::spawn_blocking(move || db.pending_fleet_watch_cursors(BATCH))
        .await
        .map_err(|_| "read_cursors_join")?
        .map_err(|_| "read_cursors")?;
    for edit in cursors {
        let Ok(admitted) = watcher.begin_act() else {
            break;
        };
        let result = match admitted {
            Some((_permit, time)) => {
                tokio::time::timeout(time, put(bucket, &edit.key, &edit.body, edit.revision))
                    .await
                    .map_err(|_| "watch_cursor_timeout")??
            }
            None => put(bucket, &edit.key, &edit.body, edit.revision).await?,
        };
        let db = store.clone();
        tokio::task::spawn_blocking(move || db.finish_fleet_watch_cursor(&edit, result))
            .await
            .map_err(|_| "finish_cursor_join")?
            .map_err(|_| "finish_cursor")?;
    }
    Ok(())
}

pub(super) async fn mirror(
    js: &jetstream::Context,
    box_id: &BoxId,
    store: &Arc<PlexusStore>,
) -> Result<(bool, consumer::push::Messages), &'static str> {
    let stream = js
        .get_stream(STREAM)
        .await
        .map_err(|_| "open_watch_stream")?;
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
    let empty = consumer
        .info()
        .await
        .map_err(|_| "watch_consumer_info")?
        .num_pending
        == 0;
    let mut messages = consumer
        .messages()
        .await
        .map_err(|_| "subscribe_watch_consumer")?;
    loop {
        if consumer
            .info()
            .await
            .map_err(|_| "watch_consumer_info")?
            .push_bound
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !empty {
        loop {
            if apply(store, messages.next().await).await? == 0 {
                break;
            }
        }
        let db = store.clone();
        tokio::task::spawn_blocking(move || db.discard_unshared_legacy_watches())
            .await
            .map_err(|_| "watch_snapshot_finish_join")?
            .map_err(|_| "watch_snapshot_finish")?;
    }
    Ok((empty, messages))
}

async fn apply(
    store: &Arc<PlexusStore>,
    message: Option<Result<jetstream::Message, consumer::push::MessagesError>>,
) -> Result<u64, &'static str> {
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
    let body = String::from_utf8(message.payload.to_vec()).map_err(|_| "decode_watch_update")?;
    let db = store.clone();
    tokio::task::spawn_blocking(move || db.observe_fleet_watch(&key, revision, &body))
        .await
        .map_err(|_| "watch_mirror_join")?
        .map_err(|_| "watch_mirror")?;
    Ok(pending)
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
            plexus_core::diag!(warn bus: "GitHub fleet watches unavailable ({}); queued changes will retry", result.unwrap_err());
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

async fn sync_once(
    js: &jetstream::Context,
    box_id: &BoxId,
    store: &Arc<PlexusStore>,
    watcher: &ConnectorHome,
    ready: &tokio::sync::watch::Sender<bool>,
    warned: &mut bool,
) -> Result<(), &'static str> {
    let _ready = Readiness(ready);
    let bucket = js
        .get_key_value(BUCKET)
        .await
        .map_err(|_| "open_watch_bucket")?;
    let (was_empty, mut messages) =
        tokio::time::timeout(Duration::from_secs(30), mirror(js, box_id, store))
            .await
            .map_err(|_| "watch_snapshot_timeout")??;
    let empty = std::sync::atomic::AtomicBool::new(was_empty);
    let consume = async {
        loop {
            apply(store, messages.next().await).await?;
            empty.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    };
    let publish = async {
        let mut seeded = false;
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
            match drain(&bucket, store, watcher).await {
                Ok(()) => {
                    *warned = false;
                    ready.send_if_modified(|value| {
                        let changed = !*value;
                        *value = true;
                        changed
                    });
                }
                Err(code) if !*warned => {
                    *warned = true;
                    plexus_core::diag!(warn bus: "GitHub fleet watches unavailable ({code}); queued changes will retry");
                }
                Err(_) => {}
            }
            tokio::time::sleep(RETRY).await;
        }
    };
    tokio::select! {
        result = consume => result,
        result = publish => result,
    }
}
