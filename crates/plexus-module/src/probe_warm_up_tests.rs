use std::cell::Cell;
use std::sync::Arc;

use plexus_core::PlexusStore;
use serde_json::{json, Value};
use subc_protocol::Principal;

use super::{prepare_for_probes, spawn_with};
use crate::bounded::{recv_within, HANG_GUARD};
use crate::test_support::{open_memory_store, send_tool_call, test_mcp_manifest};
use crate::ModuleState;

const OWNER: &str = "direct";
const CONNECTION: &str = "conn-probe";

/// A store in which the operator may register a probe on one connection.
fn pollable_store() -> Arc<PlexusStore> {
    let store = open_memory_store("probe-warm-up");
    let schema = json!({"type": "object", "properties": {"team": {"type": "string"}}});
    let manifest = test_mcp_manifest("probevendor", "https://vendor.invalid/mcp", &schema);
    store.upsert_manifest("system", &manifest).unwrap();
    store
        .insert_connection(
            OWNER,
            CONNECTION,
            "probevendor",
            "active",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    store
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: CONNECTION.into(),
            principal: OWNER.into(),
            name: "read_state".into(),
            title: None,
            schema,
            schema_hash: "sha256:probe-warm-up".into(),
            risk: "read".into(),
            severity: "S1".into(),
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
            ask_first: false,
        })
        .unwrap();
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "grant-probe".into(),
            principal: OWNER.into(),
            connection_id: CONNECTION.into(),
            grantee_principal: OWNER.into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["read_state".into()],
            authority_kind: "poll".into(),
            expires_at: Some(i64::MAX / 2),
        })
        .unwrap();
    Arc::new(store)
}

fn state(store: &Arc<PlexusStore>) -> Arc<ModuleState> {
    Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(Arc::clone(store)),
    })
}

async fn events(state: &Arc<ModuleState>, arguments: Value) -> Value {
    send_tool_call(state, Principal::Direct, None, None, "events", arguments).await
}

/// Register a probe the way a caller does, and return its subscription id.
async fn register(state: &Arc<ModuleState>) -> String {
    let reply = events(
        state,
        json!({
            "op": "register_probe", "connection": CONNECTION, "name": "watch",
            "cadence_s": 30, "actions": ["read_state"], "script_source": "() => true",
            "return_schema": {"kind": "bool"}, "rearm": "always"
        }),
    )
    .await;
    find_subscription_id(&reply).unwrap_or_else(|| panic!("the probe is registered: {reply}"))
}

/// The tool reply may carry its result as JSON or as JSON text.
fn find_subscription_id(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => match map.get("subscription_id") {
            Some(Value::String(id)) => Some(id.clone()),
            _ => map.values().find_map(find_subscription_id),
        },
        Value::Array(items) => items.iter().find_map(find_subscription_id),
        Value::String(text) => serde_json::from_str::<Value>(text)
            .ok()
            .filter(|inner| inner.is_object())
            .and_then(|inner| find_subscription_id(&inner)),
        _ => None,
    }
}

/// The compiled guest is expensive to keep, so a computer whose probes are
/// absent or stopped must not have it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sandbox_is_prepared_only_for_an_active_probe() {
    let store = pollable_store();
    let state = state(&store);
    let prepared = Cell::new(0);
    let warm_up = || {
        prepared.set(prepared.get() + 1);
        Ok(())
    };

    assert!(!prepare_for_probes(&store, warm_up));
    assert_eq!(prepared.get(), 0, "no probe exists");

    let probe = register(&state).await;
    assert!(prepare_for_probes(&store, warm_up));
    assert_eq!(prepared.get(), 1, "the registered probe needs the sandbox");

    assert!(store.suspend(OWNER, &probe, "probe_timeout").unwrap());
    assert!(!prepare_for_probes(&store, warm_up));
    assert_eq!(prepared.get(), 1, "a suspended probe is not polled");
}

/// Without these wakes a new probe's first poll would compile the guest inside
/// a scheduler pass and hold up every other watch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registering_and_resuming_a_probe_wake_the_preparation() {
    let store = pollable_store();
    let state = state(&store);
    let woken = |after: &'static str| {
        let state = Arc::clone(&state);
        async move {
            tokio::time::timeout(HANG_GUARD, state.runtime.probe_activated.notified())
                .await
                .unwrap_or_else(|_| panic!("{after} must wake the preparation"));
        }
    };

    let probe = register(&state).await;
    woken("registering a probe").await;

    let reply = events(&state, json!({"op": "resume", "subscription_id": probe})).await;
    assert_eq!(find_subscription_id(&reply), Some(probe), "{reply}");
    woken("resuming a probe").await;
}

/// A probe stored by an earlier run is prepared for at start, and a failed
/// preparation is tried again when the next probe becomes active.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_probe_is_prepared_for_at_start_and_again_after_a_failure() {
    let store = pollable_store();
    register(&state(&store)).await;
    // A new state over the same store stands for the next start.
    let state = state(&store);
    let (attempted, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    let results = Arc::new(std::sync::Mutex::new(vec![
        Ok(()),
        Err("no memory".to_string()),
    ]));
    let (_running, stop) = tokio::sync::mpsc::channel(1);
    let task = spawn_with(Arc::clone(&state), stop, move || {
        let result = results.lock().unwrap().pop().expect("two attempts");
        attempted.send(result.is_ok()).unwrap();
        result
    });

    assert!(!recv_within(attempts.recv(), HANG_GUARD, "the attempt at start").await);
    state.runtime.probe_activated.notify_one();
    assert!(recv_within(attempts.recv(), HANG_GUARD, "the attempt after a wake").await);
    tokio::time::timeout(HANG_GUARD, task)
        .await
        .expect("nothing is left to prepare")
        .unwrap();
}
