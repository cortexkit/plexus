//! Re-read the acknowledged portion of the stream missing from a restored store.

use super::*;
use async_nats::jetstream::consumer::{self, DeliverPolicy};
use plexus_core::storage::hub_events::HubEventReplay;

const PAGE: usize = 32;
const DELIVERY_BOUND: Duration = Duration::from_secs(30);
/// How long the hub keeps a page's consumer that nobody listens to any more.
/// It ends by itself, because deleting one takes a right that a reader of the
/// hub needn't have. Each page makes its own, so the time is short.
const UNUSED_CONSUMER_ENDS_AFTER: Duration = Duration::from_secs(5);

pub(crate) async fn prepare(
    db: &Arc<PlexusStore>,
    floor: u64,
    last: u64,
) -> Result<Option<HubEventReplay>, &'static str> {
    let db = db.clone();
    tokio::task::spawn_blocking(move || db.prepare_hub_event_replay(floor, last))
        .await
        .map_err(|_| "event_recovery_comparison_join")?
        .map_err(because("event_recovery_comparison"))
}

async fn checkpoint(
    db: &Arc<PlexusStore>,
    range: HubEventReplay,
    through: u64,
) -> Result<Option<HubEventReplay>, &'static str> {
    let db = db.clone();
    tokio::task::spawn_blocking(move || db.advance_hub_event_replay(range, through))
        .await
        .map_err(|_| "event_recovery_checkpoint_join")?
        .map_err(because("event_recovery_checkpoint"))
}

pub(super) async fn run(
    js: &jetstream::Context,
    box_id: &BoxId,
    db: &Arc<PlexusStore>,
    pending: &AtomicBool,
    mut range: Option<HubEventReplay>,
) {
    while let Some(page) = range {
        match replay_page(js, box_id, db, page).await {
            Ok(next) => range = next,
            Err(_) => tokio::time::sleep(COMMIT_RETRY).await,
        }
    }
    pending.store(false, Ordering::Release);
    std::future::pending::<()>().await;
}

pub(crate) async fn replay_page(
    js: &jetstream::Context,
    box_id: &BoxId,
    db: &Arc<PlexusStore>,
    range: HubEventReplay,
) -> Result<Option<HubEventReplay>, &'static str> {
    let stream = js
        .get_stream(HUB_PLEXUS_EVENTS_STREAM)
        .await
        .map_err(because("open_event_recovery_stream"))?;
    // The stream only retains 30 days. Don't walk expired sequence numbers.
    let first = stream.cached_info().state.first_sequence;
    let start_sequence = range.next.max(first);
    if start_sequence > range.through {
        return checkpoint(db, range, range.through).await;
    }
    let prefix = module_deliver_prefix(box_id, MODULE).map_err(|_| "event_recovery_subject")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "event_recovery_clock")?
        .as_nanos();
    // An ephemeral push consumer uses the same hub permissions as the live
    // push consumer. Without acknowledgements it sends at most one page.
    let consumer = stream
        .create_consumer(consumer::push::Config {
            deliver_subject: format!("{prefix}.github-events-recovery.{nonce}"),
            filter_subject: github_subject(">"),
            deliver_policy: DeliverPolicy::ByStartSequence { start_sequence },
            ack_policy: consumer::AckPolicy::Explicit,
            ack_wait: DELIVERY_BOUND * 2,
            max_ack_pending: PAGE as i64,
            max_deliver: 1,
            inactive_threshold: UNUSED_CONSUMER_ENDS_AFTER,
            ..Default::default()
        })
        .await
        .map_err(because("open_event_recovery_consumer"))?;
    let result = async {
        if consumer.cached_info().num_pending == 0 {
            return Ok(range.through);
        }
        let mut messages = consumer
            .messages()
            .await
            .map_err(because("subscribe_event_recovery"))?;
        let mut through = range.next.saturating_sub(1);
        for expected in 1..=PAGE as u64 {
            let message = tokio::time::timeout(DELIVERY_BOUND, messages.next())
                .await
                .map_err(|_| "event_recovery_delivery_timeout")?
                .ok_or("event_recovery_subscription_closed")?
                .map_err(because("receive_event_recovery"))?;
            let info = message.info().map_err(|_| "event_recovery_metadata")?;
            if info.consumer_sequence != expected {
                return Err("event_recovery_delivery_lost");
            }
            let sequence = info.stream_sequence;
            if sequence > range.through {
                return Ok(range.through);
            }
            // A malformed delivery is already terminal on the live consumer.
            // The replay likewise skips it and never creates a notice for it.
            commit_delivery(db, &message, true).await?;
            if sequence == range.through || info.pending == 0 {
                return Ok(range.through);
            }
            through = sequence;
        }
        Ok(through)
    }
    .await;
    checkpoint(db, range, result?).await
}
