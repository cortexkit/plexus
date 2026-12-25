//! Prepares the probe sandbox, but only on a computer that has a probe.
//!
//! Compiling the sandbox's guest costs about a second of processor time, and
//! the engine and its compiled guest then stay in memory for as long as the
//! process runs. Most computers have no probe, so nothing is compiled until an
//! active one exists.

use std::sync::Arc;

use plexus_core::PlexusStore;
use tokio::sync::mpsc;

use crate::ModuleState;

/// Prepare the sandbox as soon as an active probe exists, whether it was
/// stored before this start or is registered or resumed while running.
///
/// Compiling here means that the probe's first poll does not pay for it inside
/// a scheduler pass. A probe that is polled before this has finished waits for
/// the same one-time preparation.
pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_with(state, stop, || {
        plexus_probe::ProbeSandbox::warm_up().map_err(|error| error.to_string())
    })
}

/// [`spawn`] with the preparation passed in, so that a test can watch it
/// instead of compiling the guest.
fn spawn_with(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    warm_up: impl Fn() -> Result<(), String> + Clone + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let store = Arc::clone(state.store());
            let warm_up = warm_up.clone();
            // On the blocking pool: compiling can take seconds on a slow
            // machine, and the supervisor's first health check gives the
            // module only five seconds to answer.
            let prepared =
                tokio::task::spawn_blocking(move || prepare_for_probes(&store, &warm_up));
            tokio::select! {
                biased;
                _ = stop.recv() => return,
                prepared = prepared => if prepared.unwrap_or(false) { return },
            }
            tokio::select! {
                biased;
                _ = stop.recv() => return,
                () = state.runtime.probe_activated.notified() => {}
            }
        }
    })
}

/// Prepare the sandbox if the store has an active probe. Returns whether it is
/// ready, after which there is nothing left to wait for.
fn prepare_for_probes(store: &PlexusStore, warm_up: impl Fn() -> Result<(), String>) -> bool {
    match store.has_active_probe() {
        Ok(true) => {}
        Ok(false) => return false,
        Err(error) => {
            tracing::warn!(
                target: "scheduler",
                %error,
                "active probes could not be read; the probe sandbox is prepared on first use"
            );
            return false;
        }
    }
    match warm_up() {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                target: "scheduler",
                %error,
                "probe sandbox warm-up failed; initialization will retry on use"
            );
            false
        }
    }
}

#[cfg(test)]
#[path = "probe_warm_up_tests.rs"]
mod tests;
