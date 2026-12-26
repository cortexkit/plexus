use super::*;
use crate::test_scratch::Scratch;
use crate::usage::Report;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Default)]
struct StandIn {
    running: AtomicBool,
    silent: AtomicBool,
    seen: Mutex<BTreeMap<String, Value>>,
    calls: Mutex<Vec<String>>,
}

impl Peer for StandIn {
    fn owner(&self) -> Result<String, MissingOwner> {
        self.running
            .load(Ordering::Relaxed)
            .then(|| "astrocyte".into())
            .ok_or(MissingOwner::NotInstalled)
    }

    fn ingest(&self, owner: &str, params: Value) -> Result<Value, ModuleCallError> {
        assert_eq!(owner, "astrocyte");
        let id = params["producer_ref"].as_str().unwrap().to_owned();
        self.calls.lock().unwrap().push(id.clone());
        if self.silent.load(Ordering::Relaxed) {
            return Err(ModuleCallError::NoAnswer);
        }
        match id.as_str() {
            "refused" => Err(ModuleCallError::Refused {
                code: "fixture".into(),
                message: "fixture".into(),
                detail: None,
            }),
            "conflict" => Ok(json!({"result":{"disposition":"quarantined_redelivery"}})),
            _ => match self.seen.lock().unwrap().insert(id.clone(), params.clone()) {
                Some(prior) => {
                    assert_eq!(prior, params);
                    Ok(json!({"result":{"disposition":"exact_redelivery"}}))
                }
                None if id == "lost-reply" => Err(ModuleCallError::NoAnswer),
                None => Ok(json!({"result":{"disposition":"recorded"}})),
            },
        }
    }
}

fn enqueue(store: &PlexusStore, id: &str) {
    store
        .write_usage_and_audit(
            &Report::request(id, "example-provider", "action", 123, None),
            |_| Ok(()),
        )
        .unwrap();
}

#[test]
fn restart_and_owner_recovery_preserve_exact_payload_for_redelivery() {
    let path = Scratch::database("usage-restart");
    let descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    let open = || Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let peer = Arc::new(StandIn::default());
    {
        let store = open();
        enqueue(&store, "lost-reply");
        let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
        assert_eq!(drain.pass(&|| 123).unwrap(), Some(Duration::from_secs(1)));
        assert_eq!(drain.pass(&|| 1_123).unwrap(), Some(Duration::from_secs(2)));
        assert!(!drain.outage_warned, "an absent Tracker is not an outage");
        assert_eq!(store.pending_usage(1).unwrap()[0].failures, 0);
        assert!(peer.calls.lock().unwrap().is_empty());
    }
    {
        let store = open();
        peer.running.store(true, Ordering::Relaxed);
        let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
        assert_eq!(drain.pass(&|| 3_123).unwrap(), Some(Duration::from_secs(1)));
        assert!(drain.outage_warned, "an installed Tracker failed to answer");
        assert_eq!(store.pending_usage(1).unwrap()[0].failures, 1);
    }
    let store = open();
    let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
    assert_eq!(
        drain.pass(&|| 4_122).unwrap(),
        Some(Duration::from_millis(1))
    );
    assert_eq!(*peer.calls.lock().unwrap(), ["lost-reply"]);
    assert_eq!(drain.pass(&|| 4_123).unwrap(), None);
    assert!(store.pending_usage(1).unwrap().is_empty());
    assert_eq!(*peer.calls.lock().unwrap(), ["lost-reply", "lost-reply"]);
    assert_eq!(peer.seen.lock().unwrap().len(), 1);
}

#[test]
fn a_silent_tracker_is_asked_once_per_pass_and_no_report_blocks_the_others() {
    let path = Scratch::database("usage-silent");
    let descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let peer = Arc::new(StandIn::default());
    peer.running.store(true, Ordering::Relaxed);
    peer.silent.store(true, Ordering::Relaxed);
    for id in ["a", "b", "c"] {
        enqueue(&store, id);
    }
    let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
    assert_eq!(drain.pass(&|| 123).unwrap(), Some(Duration::from_secs(1)));
    assert_eq!(*peer.calls.lock().unwrap(), ["a"]);
    // The next pass begins with a report that hasn't been tried yet.
    assert_eq!(drain.pass(&|| 1_123).unwrap(), Some(Duration::from_secs(2)));
    assert_eq!(*peer.calls.lock().unwrap(), ["a", "b"]);

    assert_eq!(drain.pass(&|| 3_123).unwrap(), Some(Duration::from_secs(4)));
    assert_ne!(drain.unreachable_failures, 0, "a new report must wait too");

    peer.silent.store(false, Ordering::Relaxed);
    assert_eq!(drain.pass(&|| 9_123).unwrap(), None);
    assert!(store.pending_usage(5).unwrap().is_empty());
    assert_eq!(drain.unreachable_failures, 0);
    assert!(!drain.outage_warned);
}

/// Catches a report that is held back for a day after the clock was a day ahead.
#[test]
fn a_retry_that_was_planned_in_the_future_is_made_at_once() {
    const DAY: i64 = 86_400_000;
    let path = Scratch::database("usage-clock");
    let descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let peer = Arc::new(StandIn::default());
    peer.running.store(true, Ordering::Relaxed);
    peer.silent.store(true, Ordering::Relaxed);
    enqueue(&store, "a");
    let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
    drain.pass(&|| DAY).unwrap();
    peer.silent.store(false, Ordering::Relaxed);
    assert_eq!(drain.pass(&|| 123).unwrap(), None);
    assert!(store.pending_usage(1).unwrap().is_empty());
}

#[test]
fn refused_row_retries_independently_and_quarantine_is_terminal() {
    let path = Scratch::database("usage-refusals");
    let descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let peer = Arc::new(StandIn::default());
    peer.running.store(true, Ordering::Relaxed);
    for id in ["refused", "conflict", "accepted"] {
        enqueue(&store, id);
    }
    let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
    assert_eq!(drain.pass(&|| 123).unwrap(), Some(Duration::from_secs(1)));
    assert_eq!(
        *peer.calls.lock().unwrap(),
        ["refused", "conflict", "accepted"]
    );
    assert_eq!(
        store
            .pending_usage(5)
            .unwrap()
            .into_iter()
            .map(|row| row.producer_ref)
            .collect::<Vec<_>>(),
        ["refused"]
    );
    assert_eq!(drain.pass(&|| 1_123).unwrap(), Some(Duration::from_secs(2)));
    assert_eq!(
        *peer.calls.lock().unwrap(),
        ["refused", "conflict", "accepted", "refused"]
    );
}

#[test]
fn idle_scheduler_ticks_do_not_read_the_store_and_insert_wakes_it() {
    let path = Scratch::database("usage-idle");
    let descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    let store = Arc::new(crate::test_scratch::open_store(&descriptor).unwrap());
    let peer = Arc::new(StandIn::default());
    let mut drain = UsageDrain::with_peer(store.clone(), peer.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(
        store.count_store_calls_for_test(|| runtime.block_on(async {
            drain.ready().await;
            drain.drain(|| 123);
        })),
        1,
        "one startup scan"
    );

    assert_eq!(
        store.count_store_calls_for_test(|| runtime.block_on(async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            for _ in 0..6 {
                tokio::select! {
                    biased;
                    _ = drain.ready() => drain.drain(|| 123),
                    _ = tick.tick() => {},
                }
            }
        })),
        0,
        "an empty outbox never reads on ticks"
    );

    peer.running.store(true, Ordering::Relaxed);
    enqueue(&store, "wake");
    runtime.block_on(async {
        tokio::time::timeout(crate::bounded::HANG_GUARD, drain.ready())
            .await
            .unwrap();
        drain.drain(|| 123);
    });
    assert_eq!(*peer.calls.lock().unwrap(), ["wake"]);
    assert!(store.pending_usage(1).unwrap().is_empty());
}
