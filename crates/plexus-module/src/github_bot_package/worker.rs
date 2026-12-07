use super::{Counts, Pass, Peer, Progress, HOUR};
use crate::{blocking_section, ModuleState};
use futures_util::FutureExt;
use plexus_core::diag;
use serde_json::{json, Value};
use std::{
    future::pending,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, Notify},
    time::{sleep_until, Instant},
};

const RETRY: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(crate) struct Runtime {
    pub(crate) agents_changed: Notify,
    counts: Mutex<Counts>,
}

impl Runtime {
    pub(crate) fn health(&self) -> Value {
        json!(*self.counts.lock().unwrap())
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(peer) = state.runtime.flow_audiences.service_peer() else {
            return;
        };
        run(&state, stop, peer).await;
    })
}

pub(super) async fn run(state: &ModuleState, mut stop: mpsc::Receiver<()>, peer: &dyn Peer) {
    let home = &state.runtime.connector_home;
    let runtime = &state.runtime.github_bot_package;
    let mut ownership = home.decisions();
    let mut progress = Progress::default();
    let mut was_home = false;
    let mut due = false;
    let mut next_hour = None;
    let mut next_retry = None;

    loop {
        if !home.held() {
            was_home = false;
            next_hour = None;
            next_retry = None;
        } else {
            if !was_home {
                was_home = true;
                due = true;
                next_hour = Some(Instant::now() + HOUR);
            }
            if due {
                due = false;
                // Coalesce wakes that preceded the snapshot. Changes during
                // the pass leave a permit for the next snapshot.
                let _ = std::pin::pin!(state.store().github_bot_binding_changed()).now_or_never();
                let _ = std::pin::pin!(runtime.agents_changed.notified()).now_or_never();
                let result = blocking_section(|| {
                    Pass {
                        store: state.store(),
                        registry: state.runtime.agent_registry.as_ref(),
                        home,
                        peer,
                        progress: &mut progress,
                        registration_refusal: None,
                        retry: false,
                    }
                    .run()
                });
                let retry = match result {
                    Ok((counts, retry)) => {
                        *runtime.counts.lock().unwrap() = counts;
                        retry
                    }
                    Err(error) => {
                        diag!(warn governance: "GitHub bot package store pass failed: {error}");
                        true
                    }
                };
                next_retry = retry.then(|| Instant::now() + RETRY);
            }
        }
        tokio::select! {
            biased;
            _ = stop.recv() => return,
            changed = ownership.changed() => {
                if changed.is_err() { return; }
                was_home = false;
            },
            _ = state.store().github_bot_binding_changed() => due = true,
            _ = runtime.agents_changed.notified() => due = true,
            _ = wait_until(next_hour) => {
                due = true;
                next_hour = Some(Instant::now() + HOUR);
            },
            _ = wait_until(next_retry) => {
                due = true;
                next_retry = None;
            },
        }
    }
}

async fn wait_until(next: Option<Instant>) {
    match next {
        Some(next) => sleep_until(next).await,
        None => pending().await,
    }
}
