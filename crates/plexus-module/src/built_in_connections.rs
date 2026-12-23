//! Make the connections Plexus sets up by itself, so that a new installation
//! needs no operator command.

use std::sync::Arc;
use std::time::Duration;

use plexus_core::storage::built_in_connections::{
    BuiltInConnection, BuiltInStep, BUILT_IN_CONNECTIONS, OWNER,
};
use serde_json::json;
use tokio::sync::mpsc;

use crate::web_search_auto::retry_delay_ms;
use crate::{blocking_section, composite_admin, ModuleState};

/// Runs beside the dispatch loop: discovery needs the network and must neither
/// delay nor fail a start.
pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_with_retry_delay(state, stop, retry_delay_ms)
}

fn spawn_with_retry_delay(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    next_delay_ms: fn(Option<i64>) -> i64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !state.runtime.connect_built_ins {
            return;
        }
        let mut open: Vec<_> = BUILT_IN_CONNECTIONS.iter().collect();
        let mut previous = None;
        loop {
            let delay = next_delay_ms(previous);
            blocking_section(|| open.retain(|built_in| !settle(&state, built_in, delay)));
            if open.is_empty() {
                return;
            }
            previous = Some(delay);
            tokio::select! {
                _ = stop.recv() => return,
                _ = tokio::time::sleep(Duration::from_millis(delay.unsigned_abs())) => {}
            }
        }
    })
}

/// One try. `true` when nothing is left to do for this service.
fn settle(state: &Arc<ModuleState>, built_in: &BuiltInConnection, retry_after_ms: i64) -> bool {
    match try_connect(state, built_in) {
        Ok(None) => true,
        Ok(Some(true)) => {
            tracing::info!(
                target: "catalog",
                connection_id = built_in.connection_id,
                "connected a built-in service without an operator command"
            );
            true
        }
        Ok(Some(false)) => {
            tracing::warn!(
                target: "catalog",
                connection_id = built_in.connection_id,
                retry_after_ms,
                "a built-in service could not be connected yet; retrying after a delay"
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                target: "catalog",
                connection_id = built_in.connection_id,
                retry_after_ms,
                %error,
                "a built-in connection could not be read or recorded in the store; retrying after a delay"
            );
            false
        }
    }
}

/// `None` when there is nothing to do, otherwise whether the connection is
/// finished. It takes the same ticket, connect and discovery steps as an
/// operator's command. Built-in search permissions apply when it connects, so
/// no permission is granted here.
fn try_connect(
    state: &Arc<ModuleState>,
    built_in: &BuiltInConnection,
) -> Result<Option<bool>, cortexkit_store::StoreError> {
    let store = state.store();
    let discovery = match store.built_in_connection_step(built_in)? {
        None => return Ok(None),
        Some(BuiltInStep::Connect) => composite_admin::issue_and_connect(
            state,
            OWNER,
            &json!({
                "app_key": built_in.app_key,
                "connection_id": built_in.connection_id,
                "risk_ceiling": "read",
                "action_selectors": [built_in.action],
            }),
            None,
        )
        .ok(),
        Some(BuiltInStep::Discover) => Some(composite_admin::rediscover(
            state,
            OWNER,
            built_in.connection_id,
            built_in.app_key,
        )),
    };
    if discovery.is_none_or(|discovery| discovery.outcome != "complete") {
        return Ok(Some(false));
    }
    store.finish_built_in_connection(built_in).map(Some)
}

#[cfg(test)]
#[path = "built_in_connections_tests.rs"]
mod tests;
