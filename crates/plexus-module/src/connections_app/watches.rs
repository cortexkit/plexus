use super::*;
use plexus_core::storage::OverviewChanges;
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{broadcast, oneshot, watch},
    time::Instant,
};

const COUNT_INTERVAL: Duration = Duration::from_secs(60);
type Key = (u16, u32, u64);

#[derive(Default)]
struct CountNotices {
    not_before: Option<Instant>,
    pending: bool,
}

impl CountNotices {
    fn deadline(&self) -> Option<Instant> {
        self.pending.then_some(self.not_before).flatten()
    }

    fn due(&mut self, changed: bool, now: Instant) -> bool {
        self.pending |= changed;
        if self.pending && self.not_before.is_none_or(|deadline| now >= deadline) {
            self.pending = false;
            self.not_before = Some(now + COUNT_INTERVAL);
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
struct Reading {
    sequence: u64,
    /// The store's changes that this reading surely includes.
    changes: OverviewChanges,
    result: Result<String, ErrorBody>,
}

/// The digest that all open watches of one daemon connection share. The last
/// watch to end drops it, and with it the timer that reads the adapter's list
/// again: while nobody looks, nothing is read.
struct Feed {
    current: watch::Receiver<Option<Reading>>,
    history: broadcast::Sender<Reading>,
    upstream: tokio::task::JoinHandle<()>,
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.upstream.abort();
    }
}

#[derive(Default)]
pub(crate) struct Watches {
    feed: Mutex<Weak<Feed>>,
    open: Mutex<HashMap<Key, Option<oneshot::Sender<()>>>>,
}

impl Watches {
    pub(crate) fn cancel(&self, frame: &Frame) {
        let key = coordinates(frame);
        if let Some(signal) = self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&key)
            .and_then(Option::take)
        {
            // Leave the slot occupied until the stream's terminal frame is queued.
            let _ = signal.send(());
        }
    }

    pub(crate) fn close(&self, channel: Option<u16>, epoch: Option<u32>) {
        for (&(bound_channel, bound_epoch, _), signal) in self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
        {
            if channel.is_some_and(|channel| channel != bound_channel)
                || epoch.is_some_and(|epoch| epoch != bound_epoch)
            {
                continue;
            }
            if let Some(signal) = signal.take() {
                let _ = signal.send(());
            }
        }
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        state: &Arc<ModuleState>,
        writer: &mpsc::Sender<Frame>,
        frame: Frame,
        value: Value,
        permits: (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
    ) -> Result<(), ModuleError> {
        let params =
            decode::<Envelope>(value).and_then(|envelope| decode::<WatchParams>(envelope.params));
        let params = match params {
            Ok(params) => params,
            Err(error) => return reply(writer, &frame, Err(error)).await,
        };
        let key = coordinates(&frame);
        let (cancel, cancelled) = oneshot::channel();
        {
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            let Entry::Vacant(slot) = open.entry(key) else {
                // One correlation already owns the stream and its terminal frame.
                return Ok(());
            };
            slot.insert(Some(cancel));
        }
        let changes = *state.store().subscribe_connections_overview().borrow();
        let feed = {
            let mut shared = self.feed.lock().unwrap_or_else(|e| e.into_inner());
            shared.upgrade().unwrap_or_else(|| {
                let (publish, current) = watch::channel(None);
                let (history, _) = broadcast::channel(64);
                let upstream = tokio::spawn(observe(state.clone(), publish, history.clone()));
                let feed = Arc::new(Feed {
                    current,
                    history,
                    upstream,
                });
                *shared = Arc::downgrade(&feed);
                feed
            })
        };
        let history = feed.history.subscribe();
        let current = feed.current.clone();
        let writer = writer.clone();
        let watches = self.clone();
        tokio::spawn(async move {
            let _permits = permits;
            let result = tokio::select! {
                biased;
                _ = cancelled => Ok(()),
                _ = writer.closed() => Ok(()),
                result = stream(&writer, &frame, &params.digest, changes, current, history) => result,
            };
            drop(feed);
            let terminal = match result {
                Ok(()) => {
                    write_frame_bytes(&writer, &frame, FrameType::StreamEnd, Vec::new()).await
                }
                Err(error) => reply(&writer, &frame, Err(error)).await,
            };
            watches
                .open
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            if let Err(error) = terminal {
                tracing::debug!(
                    target: "wire",
                    %error,
                    "connections watch terminal could not be sent"
                );
            }
        });
        Ok(())
    }

    pub(crate) async fn start_mail(
        self: &Arc<Self>,
        mail: &crate::mail::Service,
        writer: &mpsc::Sender<Frame>,
        frame: Frame,
        permits: (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
    ) -> Result<(), ModuleError> {
        let key = coordinates(&frame);
        let (cancel, cancelled) = oneshot::channel();
        {
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            let Entry::Vacant(slot) = open.entry(key) else {
                return Ok(());
            };
            slot.insert(Some(cancel));
        }
        let mut changes = mail.changes();
        let writer = writer.clone();
        let watches = self.clone();
        tokio::spawn(async move {
            let _permits = permits;
            let stream = async {
                loop {
                    let digest = changes.borrow_and_update().to_string();
                    if write_frame_body(
                        &writer,
                        &frame,
                        FrameType::StreamData,
                        &json!({"result":{"digest":digest}}),
                    )
                    .await
                    .is_err()
                        || changes.changed().await.is_err()
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = cancelled => {},
                _ = writer.closed() => {},
                _ = stream => {},
            }
            let _ = write_frame_bytes(&writer, &frame, FrameType::StreamEnd, Vec::new()).await;
            watches
                .open
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        });
        Ok(())
    }
}

fn coordinates(frame: &Frame) -> Key {
    (frame.header.channel, frame.header.epoch, frame.header.corr)
}

async fn stream(
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    requested_digest: &str,
    changes: OverviewChanges,
    mut current: watch::Receiver<Option<Reading>>,
    mut history: broadcast::Receiver<Reading>,
) -> Result<(), ErrorBody> {
    // A write may have committed just before the watch opened, while the
    // shared read was still queued. Don't compare against its previous digest.
    let first = current
        .wait_for(|current| {
            current.as_ref().is_some_and(|reading| {
                reading.changes.structure >= changes.structure
                    && reading.changes.limits >= changes.limits
            })
        })
        .await
        .map_err(|error| operation_failure(&error))?
        .clone()
        .unwrap();
    let mut sequence = first.sequence;
    let digest = first.result?;
    if digest != requested_digest {
        write_frame_body(
            writer,
            frame,
            FrameType::StreamData,
            &json!({"digest":digest}),
        )
        .await
        .map_err(|error| operation_failure(&error))?;
    }
    loop {
        let next = match history.recv().await {
            Ok(next) => next,
            // A slow reader needs the current digest, not a replay of a stale
            // backlog. Good readers still receive each observed transition.
            Err(broadcast::error::RecvError::Lagged(_)) => current.borrow().clone().unwrap(),
            Err(broadcast::error::RecvError::Closed) => return Ok(()),
        };
        if next.sequence > sequence {
            let digest = next.result?;
            write_frame_body(
                writer,
                frame,
                FrameType::StreamData,
                &json!({"digest":digest}),
            )
            .await
            .map_err(|error| operation_failure(&error))?;
            sequence = next.sequence;
        }
    }
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// One updater per daemon connection, while it has an open watch. Watches share
/// its digest; a count-only wake is just a notice to re-read the overview and
/// does not query SQLite.
///
/// The adapter sends no notice when its settings change. So the overview is also
/// read whenever the list of the adapter's servers gets too old to be reused; a
/// list that the page has just read serves the first reading, too.
async fn observe(
    state: Arc<ModuleState>,
    publish: watch::Sender<Option<Reading>>,
    history: broadcast::Sender<Reading>,
) {
    let mut store_changes = state.store().subscribe_connections_overview();
    let mut previous = *store_changes.borrow_and_update();
    let mut recompute = true;
    let mut count_changed = false;
    let mut counts = CountNotices::default();
    let mut next_structural_timer = None;
    let mut latest = None;
    let mut sequence = 0;
    loop {
        let mut structural_notice = false;
        if recompute {
            let state = state.clone();
            let read = tokio::task::spawn_blocking(move || {
                let search = &state.runtime.web_search;
                let facts = state
                    .store()
                    .connections_overview(search.now_ms(), false)
                    .map_err(|error| store_failure(&error))?;
                let until_next_month = facts.month_starts_again_ms.saturating_sub(search.now_ms());
                let mut reply =
                    serde_json::to_value(&facts).map_err(|error| operation_failure(&error))?;
                add_adapter_rows(&state, &facts.added_local_servers, &mut reply);
                let list_expires = state.runtime.adapter_servers.expires_in();
                let left_out = subtract_left_out_tools(&state, &mut reply);
                Ok::<_, ErrorBody>((
                    digest(
                        &reply,
                        facts.server_tools_fingerprint.as_deref(),
                        facts.stopped_rules_fingerprint.as_deref(),
                        facts.shared_access_fingerprint.as_deref(),
                        left_out,
                    )?,
                    Duration::from_millis(until_next_month.max(1) as u64).min(list_expires),
                ))
            })
            .await
            .map_err(|error| operation_failure(&error))
            .and_then(|read| read);
            let (result, until_timer) = match read {
                Ok((digest, until_timer)) => (Ok(digest), until_timer),
                Err(error) => (Err(error), COUNT_INTERVAL),
            };
            next_structural_timer = Some(Instant::now() + until_timer);
            structural_notice = latest.as_ref() != Some(&result);
            latest = Some(result);
        }
        let count_notice = counts.due(count_changed, Instant::now());
        if let Some(result) = latest.as_ref() {
            let notify = structural_notice || (count_notice && result.is_ok());
            if notify {
                sequence += 1;
            }
            if recompute || notify {
                let reading = Reading {
                    sequence,
                    changes: previous,
                    result: result.clone(),
                };
                publish.send_replace(Some(reading.clone()));
                if notify {
                    let _ = history.send(reading);
                }
            }
        }
        recompute = false;
        count_changed = false;
        tokio::select! {
            result = store_changes.changed() => {
                if result.is_err() { break; }
                let changes = *store_changes.borrow_and_update();
                recompute = changes.structure != previous.structure
                    || changes.limits != previous.limits;
                count_changed = changes.counts != previous.counts;
                previous = changes;
            }
            _ = deadline(next_structural_timer) => {
                recompute = true;
            }
            _ = deadline(counts.deadline()) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, task::Poll};

    #[test]
    fn count_only_wakes_coalesce_and_flush_without_another_search() {
        let mut notices = CountNotices::default();
        let now = Instant::now();
        assert!(notices.due(true, now));
        assert!(!notices.due(true, now + Duration::from_secs(30)));
        assert!(!notices.due(true, now + Duration::from_secs(59)));
        assert_eq!(notices.deadline(), Some(now + COUNT_INTERVAL));
        assert!(notices.due(false, now + COUNT_INTERVAL));
        assert_eq!(notices.deadline(), None);
        assert!(!notices.due(false, now + 2 * COUNT_INTERVAL));
    }

    #[tokio::test]
    async fn a_matching_digest_waits_until_the_shared_read_catches_up() {
        let changes = |structure| OverviewChanges {
            structure,
            ..Default::default()
        };
        let reading = |sequence, structure, value: &str| Reading {
            sequence,
            changes: changes(structure),
            result: Ok(value.into()),
        };
        let (publish, current) = watch::channel(Some(reading(1, 0, "stale")));
        let (send, history) = broadcast::channel(4);
        let (writer, mut frames) = mpsc::channel(4);
        let frame =
            Frame::build(FrameType::Request, wire::control_flags(), 17, 3, 5, vec![]).unwrap();
        let mut serving = std::pin::pin!(stream(
            &writer,
            &frame,
            "current",
            changes(1),
            current,
            history
        ));
        std::future::poll_fn(|cx| {
            assert!(serving.as_mut().poll(cx).is_pending());
            assert!(frames.try_recv().is_err());
            publish.send_replace(Some(reading(2, 1, "current")));
            assert!(serving.as_mut().poll(cx).is_pending());
            assert!(frames.try_recv().is_err());
            assert!(send.send(reading(3, 2, "new")).is_ok());
            assert!(serving.as_mut().poll(cx).is_pending());
            let frame = frames.try_recv().unwrap();
            assert_eq!(frame.header.ty, FrameType::StreamData);
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({"digest":"new"})
            );
            Poll::Ready(())
        })
        .await;
    }
}
