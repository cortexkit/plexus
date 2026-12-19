//! Ask Prefrontal to recompose when a server-listed plugin's offer changes.

use super::*;
use crate::{blocking_section, plugin_access, ModuleState};
use plexus_core::storage::catalog_plugins::{PluginAccessState, PluginPairChange};
use std::{future::Future, time::Duration};
use tokio::sync::mpsc;

#[derive(Default)]
pub(crate) struct OfferWatch {
    observed: BTreeMap<String, String>,
    /// Pairs still to notify, with the plugin title and summary read when the
    /// pair was queued, so a retried notice publishes the same body.
    pending: BTreeMap<(String, String), (Option<String>, Option<String>)>,
}

impl OfferWatch {
    fn observe(&mut self, state: &ModuleState) -> Result<(), &'static str> {
        let snapshot = state
            .runtime
            .plugin_tools
            .current_for_offer_watch(state.store());
        if snapshot.unavailable {
            return Err("plugin_tool_snapshot_unavailable");
        }
        let offers = &snapshot.server_offers;
        if self.observed == *offers && self.pending.is_empty() {
            return Ok(());
        }
        // The store's commit signal can arrive before an install clears its
        // grant recovery fence. Do not lose that install's pending notices.
        let recovering = || {
            snapshot
                .connections
                .iter()
                .any(|id| state.store().catalog_plugin_awaiting_recovery(id))
        };
        if recovering() {
            return Err("plugin_access_recovery_pending");
        }
        let live = state
            .store()
            .granted_catalog_plugin_pairs()
            .map_err(|_| "plugin_access_store_unavailable")?;
        if recovering() {
            return Err("plugin_access_recovery_pending");
        }
        self.pending.retain(|pair, _| live.contains(pair));
        let changed: Vec<_> = live
            .into_iter()
            .filter(|(package, _)| self.observed.get(package) != offers.get(package))
            .filter(|pair| !self.pending.contains_key(pair))
            .collect();
        if !changed.is_empty() {
            let labels: BTreeMap<_, _> = state
                .store()
                .catalog_plugin_installs()
                .map_err(|_| "plugin_access_store_unavailable")?
                .into_iter()
                .map(|install| {
                    (
                        install.package,
                        (install.capability_title, install.capability_summary),
                    )
                })
                .collect();
            for pair in changed {
                let label = labels.get(&pair.0).cloned().unwrap_or_default();
                self.pending.insert(pair, label);
            }
        }
        self.observed.clone_from(offers);
        Ok(())
    }

    pub(crate) async fn refresh<F>(
        &mut self,
        state: &ModuleState,
        mut publish: impl FnMut(PluginPairChange) -> F,
    ) -> Result<(), &'static str>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        blocking_section(|| self.observe(state))?;
        let mut failure = None;
        for ((package, agent_id), (title, summary)) in self.pending.clone() {
            let change = PluginPairChange {
                package: package.clone(),
                agent_id: agent_id.clone(),
                state: PluginAccessState::Granted,
                title,
                summary,
            };
            match publish(change).await {
                Ok(()) => {
                    self.pending.remove(&(package, agent_id));
                }
                Err(code) => failure = Some(code),
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let bus = Arc::clone(&state.runtime.route_facts);
    spawn_with_publisher(state, stop, move |change| {
        let bus = Arc::clone(&bus);
        async move {
            let body = plugin_access::event_body(&change).to_string().into_bytes();
            bus.publish_plugin_access(&change.agent_id, &change.package, body)
                .await
        }
    })
}

fn spawn_with_publisher<F, Fut>(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    mut publish: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(PluginPairChange) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), &'static str>> + Send + 'static,
{
    let mut store_changes = state.store().subscribe_connections_overview();
    tokio::spawn(async move {
        let mut watch = OfferWatch::default();
        let mut last_error = None;
        loop {
            let structure = store_changes.borrow_and_update().structure;
            let refresh = watch.refresh(&state, &mut publish);
            let result = tokio::select! {
                _ = stop.recv() => return,
                result = refresh => result,
            };
            let error = result.err();
            let waiting_for_session = error == Some("route_fact_session_absent");
            if error != last_error {
                if let Some(code) = error {
                    if !waiting_for_session {
                        plexus_core::diag!(warn bus: "plugin offer notice not published: {code}");
                    }
                }
                last_error = error;
            }
            // Startup may observe live grants before the bus session is ready.
            // Keep those notices pending without warning or polling: the session
            // open hook wakes this task. Other failures retain the retry fallback.
            let changed = async {
                while store_changes.changed().await.is_ok() {
                    if store_changes.borrow_and_update().structure != structure {
                        return true;
                    }
                }
                false
            };
            tokio::select! {
                _ = stop.recv() => return,
                still_open = changed => if !still_open { return; },
                () = state.runtime.plugin_tools.status_changed.notified() => {},
                () = tokio::time::sleep(Duration::from_secs(5)), if error.is_some() && !waiting_for_session => {},
            }
        }
    })
}

#[cfg(test)]
pub(crate) fn spawn_for_test<F, Fut>(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
    publish: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(PluginPairChange) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), &'static str>> + Send + 'static,
{
    spawn_with_publisher(state, stop, publish)
}
