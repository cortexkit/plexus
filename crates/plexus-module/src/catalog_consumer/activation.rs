//! Reconcile Entorhinal's computer install target before acknowledging it.

mod backfill;
mod vault;

use super::{
    blobs::{CatalogPeer, Entorhinal},
    claims::Claims,
    key_is_loaded, picks, review_package, Package, Refusal,
};
use crate::{blocking_section, ModuleState};
use plexus_core::diag;
use plexus_core::storage::catalog_plugins::{
    CatalogPluginApply, PluginPackageAccess, PluginPairChange, ReviewedPlugin, OWNER,
};
use plexus_core::PlexusStore;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::{mpsc, Notify};

pub(super) const INSTALL_GENERATION: &str = "catalog.install_generation";
const ACK_ACTIVATION: &str = "catalog.ack_activation";
const BACKSTOP: Duration = Duration::from_secs(3_600);

#[derive(Default)]
pub(crate) struct Wakes {
    pub(crate) install: Notify,
    pub(crate) vault: Notify,
    pub(crate) install_marker: crate::bus_wakes::InstallMarkerWake,
    pub(crate) access_sink: OnceLock<Arc<dyn PluginAccessSink>>,
    pub(crate) uses: super::uses::Wakes,
    pub(crate) tools_changed: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

pub(crate) trait PluginAccessSink: Send + Sync {
    fn changed(&self, changes: &[PluginPairChange]);

    fn recovered(&self) {}
}

impl<F: Fn(&[PluginPairChange]) + Send + Sync> PluginAccessSink for F {
    fn changed(&self, changes: &[PluginPairChange]) {
        self(changes);
    }
}

impl PluginAccessSink for ModuleState {
    fn changed(&self, changes: &[PluginPairChange]) {
        crate::plugin_access::publish_changes(self, changes);
    }

    fn recovered(&self) {
        self.runtime.catalog_plugin_wakes.uses.recovered();
    }
}

#[derive(Deserialize)]
struct TargetView {
    generation: Option<u64>,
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
    card_id: Option<String>,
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
    install_generation: Option<u64>,
    acked: Option<String>,
    applied: Option<String>,
    backfill: backfill::Backfill,
}

impl Activation {
    async fn reconcile(
        &mut self,
        store: &PlexusStore,
        peer: &impl CatalogPeer,
        changed: impl FnOnce(Vec<String>, bool),
        events: &impl PluginAccessSink,
    ) -> Result<(), Refusal> {
        let view = target_view(peer).await;
        if view
            .as_ref()
            .ok()
            .and_then(|view| view.generation)
            .is_some_and(|number| Some(number) < self.install_generation)
        {
            return Ok(());
        }
        recover(store, events)?;
        blocking_section(|| store.prune_catalog_plugin_pick_offers()).map_err(store_failure)?;
        let view = view?;
        let number = view.generation;
        let generation = view.newest()?;
        let status = match generation.as_ref() {
            Some(generation) if self.applied.as_ref() != Some(&generation.generation_id) => {
                Some(picks::read_status(generation.card_id.as_deref(), peer).await?)
            }
            _ => None,
        };
        let backfilled = self.backfill.run(store, peer).await?;
        let Some(generation) = generation else {
            self.install_generation = number.or(self.install_generation);
            changed(Vec::new(), backfilled);
            return Ok(());
        };
        let applied = match apply(store, peer, &generation, status).await {
            Ok(applied) => applied,
            Err(error) => {
                changed(Vec::new(), backfilled);
                recover(store, events)?;
                return Err(error);
            }
        };
        let refresh = backfilled || !applied.changed_connections.is_empty();
        changed(applied.changed_connections, refresh);
        publish(events, &applied.pair_changes);
        self.applied = Some(generation.generation_id.clone());
        // The store is already updated, even if acknowledgement fails.
        self.install_generation = number.or(self.install_generation);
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

fn publish(events: &impl PluginAccessSink, changes: &[PluginPairChange]) {
    if !changes.is_empty() {
        events.changed(changes);
    }
}

fn recover(store: &PlexusStore, events: &impl PluginAccessSink) -> Result<(), Refusal> {
    if let Some(changes) =
        blocking_section(|| store.recover_pending_catalog_plugin_grants()).map_err(store_failure)?
    {
        publish(events, &changes);
        events.recovered();
    }
    Ok(())
}

async fn apply(
    store: &PlexusStore,
    peer: &impl CatalogPeer,
    generation: &Generation,
    status: Option<Result<serde_json::Value, &'static str>>,
) -> Result<CatalogPluginApply, Refusal> {
    let installed = blocking_section(|| store.catalog_plugin_installs()).map_err(store_failure)?;
    let mut seen = BTreeSet::new();
    let mut unchanged = BTreeSet::new();
    let mut reviewed = Vec::new();
    let mut access = BTreeMap::new();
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
        if let Some(connector) = review_package(
            package,
            peer,
            |key| blocking_section(|| key_is_loaded(store, &package.name, key)),
            Some(&pin.version),
        )
        .await
        .map_err(|error| plugin_error(&package.name, error))?
        {
            access.insert(
                package.name.clone(),
                PluginPackageAccess {
                    capability: connector.capability,
                    tool_names: connector.tool_names,
                    picks: None,
                },
            );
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
    blocking_section(|| {
        let mut claims = Claims::load(store, &installed, |row| {
            unchanged.contains(row.package.as_str()) || access.contains_key(&row.package)
        })?;
        for plugin in &reviewed {
            let info = &access[&plugin.package];
            claims
                .claim(
                    &plugin.package,
                    Some(&info.capability.tag),
                    &info.tool_names,
                )
                .map_err(|error| plugin_error(&plugin.package, error))?;
        }
        let skipped = match status {
            Some(Ok(status)) => match picks::approved(
                generation
                    .card_id
                    .as_deref()
                    .expect("status requires a card id"),
                status,
                store,
                |offer| {
                    reviewed.iter().any(|plugin| {
                        plugin.package == offer.package
                            && plugin.manifest_sha256 == offer.manifest_sha256
                    })
                },
            )
            .map_err(store_failure)?
            {
                Ok((package, picks)) => {
                    access
                        .get_mut(&package)
                        .expect("reviewed package has access metadata")
                        .picks = Some(picks);
                    None
                }
                Err(reason) => Some(reason),
            },
            Some(Err(reason)) => Some(reason),
            None => None,
        };
        let applied = store
            .apply_catalog_plugins_with_access(
                &generation.generation_id,
                &reviewed,
                &unchanged,
                &access,
            )
            .map_err(store_failure)?;
        if let Some(reason) = skipped {
            diag!(info catalog: "plugin picks ignored for generation {:?}: {reason}", generation.generation_id);
        }
        Ok(applied)
    })
}

fn plugin_error(package: &str, error: Refusal) -> Refusal {
    Refusal::new(error.code, format!("plugin {package:?}: {}", error.detail))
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
                    .reconcile(
                        state.store(),
                        &peer,
                        |ids, refresh| blocking_section(|| refresh_tools(&state, ids, refresh)),
                        &*state,
                    )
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

fn refresh_connection(state: &ModuleState, connection_id: &str) {
    unregister(state, connection_id);
    // Installs, upgrades, and sign-ins register the transport before the
    // first governed call. Registration reads the reviewed manifest; it
    // neither resolves credentials nor calls a vendor.
    match state.store().connection(OWNER, connection_id) {
        Ok(Some(connection)) if matches!(connection.status.as_str(), "active" | "degraded") => {
            if let Err(error) = state.runtime.reconciler.register_connection_transport(
                OWNER,
                connection_id,
                state.runtime.endpoint_override.as_deref(),
            ) {
                diag!(warn catalog: "plugin transport registration failed for {connection_id}: {error}");
            }
        }
        Err(error) => {
            diag!(warn catalog: "plugin transport registration skipped for {connection_id}: {error}")
        }
        Ok(_) => {}
    }
}

pub(crate) fn refresh_tools(state: &ModuleState, ids: Vec<String>, refresh: bool) {
    for id in ids {
        refresh_connection(state, &id);
    }
    if let Some(notify) = state
        .runtime
        .catalog_plugin_wakes
        .tools_changed
        .get()
        .filter(|_| refresh)
    {
        notify();
    }
}

#[cfg(test)]
mod tests;
