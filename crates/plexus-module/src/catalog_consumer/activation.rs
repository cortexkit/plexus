//! Reconcile Entorhinal's computer install target before acknowledging it.

mod vault;

use super::{
    blobs::{CatalogPeer, Entorhinal},
    review_package, Package, Refusal,
};
use crate::{blocking_section, ModuleState};
use plexus_core::diag;
use plexus_core::storage::catalog_plugins::ReviewedPlugin;
use plexus_core::PlexusStore;
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::sync::{mpsc, Notify};

const INSTALL_GENERATION: &str = "catalog.install_generation";
const ACK_ACTIVATION: &str = "catalog.ack_activation";
const BACKSTOP: Duration = Duration::from_secs(3_600);

#[derive(Default)]
pub(crate) struct Wakes {
    pub(crate) install: Notify,
    pub(crate) vault: Notify,
    pub(crate) install_marker: crate::bus_wakes::InstallMarkerWake,
}

#[derive(Deserialize)]
struct TargetView {
    active: Option<Generation>,
    ready: Vec<Generation>,
}

#[derive(Deserialize)]
struct Generation {
    generation_id: String,
    created_at_ms: u64,
    target: String,
    state: String,
    closure: Vec<Pin>,
}

#[derive(Deserialize)]
struct Pin {
    #[serde(flatten)]
    package: Package,
    version: String,
}

impl TargetView {
    fn newest(self) -> Result<Option<Generation>, Refusal> {
        if self.ready.iter().any(|generation| !generation.is("ready"))
            || self
                .active
                .as_ref()
                .is_some_and(|generation| !generation.is("active"))
        {
            return Err(malformed_generation());
        }
        let mut ready = self.ready;
        ready.sort_unstable_by_key(|generation| generation.created_at_ms);
        let newest = ready.pop();
        if newest
            .as_ref()
            .zip(ready.last())
            .is_some_and(|(newest, other)| newest.created_at_ms == other.created_at_ms)
        {
            return Err(Refusal::new(
                "catalog_generation_invalid",
                "cannot order ready install generations",
            ));
        }
        Ok(newest.or(self.active))
    }
}

impl Generation {
    fn is(&self, state: &str) -> bool {
        self.target == "install" && self.state == state && !self.generation_id.is_empty()
    }
}

fn malformed_generation() -> Refusal {
    Refusal::new(
        "catalog_generation_invalid",
        "Entorhinal returned a malformed install generation",
    )
}

async fn target_view(peer: &impl CatalogPeer) -> Result<TargetView, Refusal> {
    serde_json::from_value(peer.call(INSTALL_GENERATION, json!({})).await?)
        .map_err(|_| malformed_generation())
}

async fn ack(peer: &impl CatalogPeer, id: &str) -> Result<(), Refusal> {
    let result = peer
        .call(ACK_ACTIVATION, json!({"target":"install","generation":id}))
        .await?;
    let generation: Generation =
        serde_json::from_value(result["generation"].clone()).map_err(|_| malformed_generation())?;
    if generation.generation_id != id || !(generation.is("ready") || generation.is("active")) {
        return Err(malformed_generation());
    }
    Ok(())
}

#[derive(Default)]
struct Activation {
    acked: Option<String>,
}

impl Activation {
    async fn reconcile(
        &mut self,
        store: &PlexusStore,
        peer: &impl CatalogPeer,
        changed: impl FnOnce(Vec<String>),
    ) -> Result<(), Refusal> {
        let Some(generation) = target_view(peer).await?.newest()? else {
            return Ok(());
        };
        let installed =
            blocking_section(|| store.catalog_plugin_installs()).map_err(store_failure)?;
        let mut seen = BTreeSet::new();
        let mut unchanged = BTreeSet::new();
        let mut reviewed = Vec::new();
        for pin in &generation.closure {
            let package = &pin.package;
            if package.kind != "plugin"
                || super::body::package_name_parts(&package.name).is_none()
                || !super::blobs::valid_digest(&package.manifest_sha256)
                || !super::blobs::valid_digest(&package.archive_sha256)
                || pin.version.is_empty()
                || !seen.insert(&package.name)
            {
                return Err(Refusal::new(
                    "catalog_generation_invalid",
                    format!("invalid or repeated pin for {:?}", package.name),
                ));
            }
            if installed.iter().any(|row| {
                row.package == package.name && row.manifest_sha256 == package.manifest_sha256
            }) {
                unchanged.insert(package.name.as_str());
                continue;
            }
            if let Some(connector) =
                review_package(package, peer, |_| Ok(false), Some(&pin.version))
                    .await
                    .map_err(|error| {
                        Refusal::new(
                            error.code,
                            format!("plugin {:?}: {}", package.name, error.detail),
                        )
                    })?
            {
                reviewed.push(ReviewedPlugin {
                    package: package.name.clone(),
                    version: pin.version.clone(),
                    manifest_sha256: package.manifest_sha256.clone(),
                    archive_sha256: package.archive_sha256.clone(),
                    key_provider: connector.key_provider,
                    manifest: connector.manifest,
                });
            }
        }
        let ids = blocking_section(|| {
            store.apply_catalog_plugins(&generation.generation_id, &reviewed, &unchanged)
        })
        .map_err(store_failure)?;
        changed(ids);
        if generation.state == "ready" && self.acked.as_ref() != Some(&generation.generation_id) {
            ack(peer, &generation.generation_id)
                .await
                .map_err(|error| {
                    Refusal::new(
                        error.code,
                        format!(
                            "acknowledge generation {:?}: {}",
                            generation.generation_id, error.detail
                        ),
                    )
                })?;
            self.acked = Some(generation.generation_id);
        }
        Ok(())
    }
}

fn store_failure(error: cortexkit_store::StoreError) -> Refusal {
    Refusal::new("catalog_activation_store", error.to_string())
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(connection_file) = state.runtime.catalog_consumer_connection_file.as_deref()
        else {
            return;
        };
        let mut activation = Activation::default();
        let mut vault = vault::Reconcile::default();
        let mut tick = tokio::time::interval(BACKSTOP);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_error = None;
        loop {
            let install = tokio::select! {
                _ = stop.recv() => return,
                _ = tick.tick() => true,
                _ = state.runtime.catalog_plugin_wakes.install.notified() => true,
                _ = state.runtime.catalog_plugin_wakes.vault.notified() => false,
            };
            if install {
                let peer = Entorhinal::new(Some(connection_file));
                let result = activation
                    .reconcile(state.store(), &peer, |ids| {
                        for id in ids {
                            unregister(&state, &id);
                        }
                    })
                    .await;
                let error = result.err().map(|error| (error.code, error.detail));
                if error != last_error {
                    if let Some((code, detail)) = &error {
                        diag!(warn catalog: "plugin activation deferred ({code}): {detail:?}");
                    }
                    last_error = error;
                }
            }
            blocking_section(|| vault.apply(&state));
        }
    })
}

fn unregister(state: &ModuleState, connection_id: &str) {
    state
        .runtime
        .mcp_transport
        .unregister_connection(connection_id);
    state
        .runtime
        .rest_transport
        .unregister_connection(connection_id);
}

#[cfg(test)]
mod tests;
