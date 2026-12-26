//! Reconcile Entorhinal's computer install target before acknowledging it.

pub(crate) mod vault;

use super::{
    blobs::{CatalogPeer, Entorhinal},
    claims::Claims,
    key_is_loaded, picks, skills, Package, Refusal,
};
use crate::{
    blocking_section, health_probes::read_tools, tool_provider::RevokedPlugins, ModuleState,
};
use cortexkit_fleet_guard::{CarrierBook, Tap};
use plexus_core::storage::catalog_plugins::{
    is_local_plugin, CatalogPluginApply, PluginPackageAccess, PluginPairChange, ReviewedPlugin,
    OWNER,
};
use plexus_core::storage::fleet_guard::{FleetMoment, InstallAnswer};
use plexus_core::{now_ms, PlexusStore};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::{mpsc, Notify};

pub(super) const INSTALL_GENERATION: &str = "catalog.install_generation";
pub(super) const ACK_ACTIVATION: &str = "catalog.ack_activation";
/// How often the install set is read, and the vault's list with it, while a
/// watch would have said that something changed.
const BACKSTOP: Duration = Duration::from_secs(3_600);
/// The same for the install set while no watch is open.
const UNWATCHED: Duration = Duration::from_secs(60);
/// The waits after a failed step, one after the other. The last one stays until
/// a step works: a person waits for the plugin, and nothing says when the other
/// program or the store is back.
const RETRIES: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

fn read_again_after(failures: usize, watched: bool) -> Duration {
    match failures.checked_sub(1) {
        Some(earlier) => RETRIES[earlier.min(RETRIES.len() - 1)],
        None if watched => BACKSTOP,
        None => UNWATCHED,
    }
}

#[derive(Default)]
pub(crate) struct Wakes {
    pub(crate) install: Notify,
    pub(crate) vault: Notify,
    pub(crate) install_marker: crate::bus_wakes::InstallMarkerWake,
    pub(crate) install_watches: crate::bus_wakes::InstallWatches,
    pub(crate) access_sink: OnceLock<Arc<dyn PluginAccessSink>>,
    pub(crate) skills_sink: OnceLock<crate::plugin_skills::Sink>,
    pub(crate) uses: super::uses::Wakes,
    pub(crate) tools_changed: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

pub(crate) trait PluginAccessSink: Send + Sync {
    fn changed(&self, changes: &[PluginPairChange]);

    fn skills_changed(&self, _agents: BTreeSet<String>) {}

    fn recovered(&self) {}

    fn revoked_plugins(&self, _revoked: &RevokedPlugins) {}

    fn reread_install(&self) {}

    /// The keys that signed permissions are checked with, and the time.
    fn signature_facts(&self) -> (Option<Arc<CarrierBook>>, i64) {
        (None, now_ms())
    }

    /// Whether a tap is enough here for the permissions that came with an answer.
    fn tap(&self) -> Tap {
        Tap::Unknown
    }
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

    fn skills_changed(&self, agents: BTreeSet<String>) {
        crate::plugin_skills::publish_changes(self, agents);
    }

    fn recovered(&self) {
        self.runtime.catalog_plugin_wakes.uses.recovered();
    }

    fn revoked_plugins(&self, revoked: &RevokedPlugins) {
        blocking_section(|| self.runtime.plugin_tools.set_revoked(self.store(), revoked));
    }

    fn reread_install(&self) {
        self.runtime.catalog_plugin_wakes.install.notify_one();
    }

    fn signature_facts(&self) -> (Option<Arc<CarrierBook>>, i64) {
        let shared = &self.runtime.fleet_guard;
        (shared.book(), shared.now_ms())
    }

    fn tap(&self) -> Tap {
        crate::fleet_guard::tap(self)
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
    #[serde(default, deserialize_with = "deserialize_consumers")]
    consumers: Option<Vec<String>>,
    #[serde(default)]
    pinned_status: Vec<PinnedStatus>,
}

fn deserialize_consumers<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    // Missing means unknown; a present member must be a list, not null.
    Vec::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct Pin {
    #[serde(flatten)]
    package: Package,
    version: String,
}

#[derive(Deserialize)]
struct PinnedStatus {
    name: String,
    version: String,
    state: String,
}

impl TargetView {
    fn newest(self) -> Result<Option<Generation>, Refusal> {
        if self.ready.iter().any(|generation| !generation.is("ready"))
            || self
                .active
                .as_ref()
                .is_some_and(|generation| !(generation.is("active") || generation.is("degraded")))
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

    fn revoked_plugins(&self) -> RevokedPlugins {
        self.active
            .iter()
            .chain(&self.ready)
            .flat_map(|generation| {
                generation.pinned_status.iter().filter(|status| {
                    status.state == "revoked"
                        && !is_local_plugin(&status.name)
                        && generation.closure.iter().any(|pin| {
                            pin.package.kind == "plugin"
                                && pin.package.name == status.name
                                && pin.version == status.version
                        })
                })
            })
            .map(|status| (status.name.clone(), status.version.clone()))
            .collect()
    }
}

impl Generation {
    fn is(&self, state: &str) -> bool {
        self.target == "install" && self.state == state && !self.generation_id.is_empty()
    }

    fn has_revoked_pin(&self) -> bool {
        self.pinned_status.iter().any(|pin| pin.state == "revoked")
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
    blocked: BTreeSet<String>,
    removal_skips_logged: BTreeSet<String>,
    revoked: RevokedPlugins,
    pending_revocations: Option<(String, RevokedPlugins)>,
}

struct InstallRead {
    number: Option<u64>,
    generation: Option<Generation>,
    revoked: RevokedPlugins,
    candidate_versions: RevokedPlugins,
}

impl Activation {
    fn publish_revocations(&mut self, revoked: RevokedPlugins, events: &impl PluginAccessSink) {
        if self.revoked != revoked {
            events.revoked_plugins(&revoked);
            self.revoked = revoked;
        }
    }

    fn observe(
        &mut self,
        view: TargetView,
        events: &impl PluginAccessSink,
    ) -> Result<InstallRead, Refusal> {
        let number = view.generation;
        let mut revoked = view.revoked_plugins();
        let keep_fence = self.pending_revocations.as_ref().is_some_and(|(id, _)| {
            view.ready
                .iter()
                .any(|ready| ready.generation_id == *id && !ready.has_revoked_pin())
        });
        // Compare with the last acknowledged pins, not the local rows: a
        // previous ack attempt may already have installed the candidate.
        let active_versions: BTreeMap<_, _> = view
            .active
            .iter()
            .flat_map(|active| &active.closure)
            .map(|pin| (pin.package.name.clone(), pin.version.clone()))
            .collect();
        let generation = view.newest()?;
        let candidate_versions = generation
            .iter()
            .filter(|generation| generation.is("ready"))
            .flat_map(|generation| &generation.closure)
            .filter(|pin| {
                pin.package.kind == "plugin"
                    && active_versions.get(&pin.package.name) != Some(&pin.version)
            })
            .map(|pin| (pin.package.name.clone(), pin.version.clone()))
            .collect();
        if keep_fence {
            // After a refused ack, an unchanged ready view does not yet say
            // which pins blocked it. Keep the fence until a read does.
            revoked.extend(
                self.pending_revocations
                    .iter()
                    .flat_map(|(_, pins)| pins.iter().cloned()),
            );
        } else {
            self.pending_revocations = None;
        }
        // Add new revocations before any more peer work. Keep the previous
        // fence while the local installation is being reconciled.
        let fenced = self.revoked.union(&revoked).cloned().collect();
        if self.revoked != fenced {
            self.publish_revocations(fenced, events);
            self.install_generation = number.or(self.install_generation);
        }
        Ok(InstallRead {
            number,
            generation,
            revoked,
            candidate_versions,
        })
    }

    fn block(&mut self, id: &str) {
        if self.blocked.insert(id.to_owned()) {
            tracing::warn!(
                target: "catalog",
                generation_id = %id,
                "plugin activation blocked (activation_blocked): a pinned version was revoked"
            );
        }
    }

    async fn reconcile(
        &mut self,
        store: &PlexusStore,
        peer: &impl CatalogPeer,
        mut changed: impl FnMut(Vec<String>, bool),
        events: &impl PluginAccessSink,
    ) -> Result<(), Refusal> {
        // An ack refused with invalid_transition or plan_stale means the
        // install set moved while the ack was in flight. Re-read it in the
        // same pass instead of deferring to the next wake.
        for _ in 0..2 {
            let view = target_view(peer).await;
            if view
                .as_ref()
                .ok()
                .and_then(|view| view.generation)
                .is_some_and(|number| Some(number) < self.install_generation)
            {
                return Ok(());
            }
            let read = view.and_then(|view| self.observe(view, events));
            recover(store, events)?;
            blocking_section(|| store.prune_catalog_plugin_pick_offers()).map_err(store_failure)?;
            let InstallRead {
                number,
                generation,
                revoked,
                candidate_versions,
            } = read?;
            if let Some(generation) = &generation {
                for pin in &generation.closure {
                    super::refuse_local_scope(&pin.package.name)?;
                }
            }
            if let Some(generation) = generation.as_ref().filter(|generation| {
                generation.has_revoked_pin()
                    || generation.is("degraded")
                    || self.blocked.contains(&generation.generation_id)
            }) {
                if generation.is("ready") {
                    self.block(&generation.generation_id);
                }
                self.publish_revocations(revoked, events);
                self.install_generation = number.or(self.install_generation);
                return Ok(());
            }
            // The applied id only deduplicates pick reads. The same id may
            // now be active and eligible to retire absent connections.
            let status = match generation.as_ref() {
                Some(generation) if self.applied.as_ref() != Some(&generation.generation_id) => {
                    Some(picks::read_status(generation.card_id.as_deref(), peer).await?)
                }
                _ => None,
            };
            let Some(generation) = generation else {
                self.install_generation = number.or(self.install_generation);
                self.publish_revocations(revoked, events);
                return Ok(());
            };
            let active = generation.is("active");
            let skip_active_removals = active
                && generation.consumers.as_ref().is_some_and(|consumers| {
                    !consumers.iter().any(|id| id == crate::DEFAULT_MODULE_ID)
                });
            let applied = match apply(
                store,
                peer,
                &generation,
                status,
                active && !skip_active_removals,
                events,
            )
            .await
            {
                Ok(applied) => applied,
                Err(error) => {
                    recover(store, events)?;
                    return Err(error);
                }
            };
            if skip_active_removals
                && self
                    .removal_skips_logged
                    .insert(generation.generation_id.clone())
            {
                let id = &generation.generation_id;
                tracing::info!(
                    target: "catalog",
                    generation_id = %id,
                    "plugin removals skipped: the generation was built without plexus as a consumer"
                );
            }
            let refresh = !applied.changed_connections.is_empty();
            changed(applied.changed_connections, refresh);
            self.publish_revocations(revoked, events);
            publish(events, &applied.pair_changes);
            let mut skill_agents = applied.skill_agents;
            for change in &applied.pair_changes {
                // Pair transitions already publish a skills invalidation.
                skill_agents.remove(&change.agent_id);
            }
            events.skills_changed(skill_agents);
            self.applied = Some(generation.generation_id.clone());
            // The store is already updated, even if acknowledgement fails.
            self.install_generation = number.or(self.install_generation);
            if generation.state == "ready" && self.acked.as_ref() != Some(&generation.generation_id)
            {
                match ack(peer, &generation.generation_id).await {
                    Ok(()) => self.acked = Some(generation.generation_id),
                    Err(error) if error.code == "caller_forbidden" => {
                        // This consumer is not required for the generation.
                        // The id is final: settle it without retrying it.
                        tracing::debug!(
                            target: "catalog",
                            generation_id = %generation.generation_id,
                            "plugin activation ack refused (caller_forbidden): not a required consumer; settling"
                        );
                        self.acked = Some(generation.generation_id);
                    }
                    Err(error)
                        if error.code == "invalid_transition" || error.code == "plan_stale" =>
                    {
                        continue;
                    }
                    Err(error) if error.code == "activation_blocked" => {
                        let revoked = self.revoked.union(&candidate_versions).cloned().collect();
                        self.publish_revocations(revoked, events);
                        self.block(&generation.generation_id);
                        self.pending_revocations =
                            Some((generation.generation_id, candidate_versions));
                        events.reread_install();
                    }
                    Err(error) => {
                        return Err(Refusal::new(
                            error.code,
                            format!(
                                "acknowledge generation {:?}: {}",
                                generation.generation_id, error.detail
                            ),
                        ));
                    }
                }
            }
            return Ok(());
        }
        events.reread_install();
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
    retire_omitted: bool,
    events: &impl PluginAccessSink,
) -> Result<CatalogPluginApply, Refusal> {
    let installed = blocking_section(|| store.catalog_plugin_installs()).map_err(store_failure)?;
    let mut seen = BTreeSet::new();
    let mut unchanged = BTreeSet::new();
    let mut reviewed = Vec::new();
    let mut access = BTreeMap::new();
    let mut skill_indexes = BTreeMap::new();
    for pin in &generation.closure {
        let package = &pin.package;
        super::refuse_local_scope(&package.name)?;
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
        let bytes = super::blobs::manifest(package, peer)
            .await
            .map_err(|error| plugin_error(&package.name, error))?;
        if let Some(connector) = super::review_package_bytes(
            package,
            peer,
            |key| blocking_section(|| key_is_loaded(store, &package.name, key)),
            Some(&pin.version),
            &bytes,
        )
        .await
        .map_err(|error| plugin_error(&package.name, error))?
        .connector
        {
            let manifest = super::parse_plugin_manifest(&bytes, package, Some(&pin.version))
                .map_err(|error| plugin_error(&package.name, error))?;
            let index = skills::index(package, &manifest, Some(&connector.capability.guide), peer)
                .await
                .map_err(|error| plugin_error(&package.name, error))?;
            skill_indexes.insert(package.name.clone(), index);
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
                scopes: connector.scopes,
                manifest: connector.manifest,
            });
        }
    }
    if !retire_omitted {
        // Keep both the install and its claims unless an eligible active
        // generation drops it. Proposals can still add or update connections.
        unchanged.extend(
            installed
                .iter()
                .filter(|row| !is_local_plugin(&row.package) && !access.contains_key(&row.package))
                .map(|row| row.package.as_str()),
        );
    }
    blocking_section(|| {
        let mut claims = Claims::load(store, &installed, |row| {
            is_local_plugin(&row.package)
                || unchanged.contains(row.package.as_str())
                || access.contains_key(&row.package)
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
        let mut ignored = Vec::new();
        let (book, now_ms) = events.signature_facts();
        let mut answer = None;
        let skipped = match status {
            Some(Ok(status)) => match picks::approved(
                generation
                    .card_id
                    .as_deref()
                    .expect("status requires a card id"),
                status,
                store,
                |package, manifest_sha256| {
                    reviewed.iter().any(|plugin| {
                        plugin.package == package && plugin.manifest_sha256 == manifest_sha256
                    })
                },
            )
            .map_err(store_failure)?
            {
                Ok(approved) => {
                    for (package, picks) in approved.picks {
                        access
                            .get_mut(&package)
                            .expect("reviewed package has access metadata")
                            .picks = Some(picks);
                    }
                    ignored = approved.ignored;
                    let tap = if approved.signed.is_empty() {
                        Tap::Unknown
                    } else {
                        events.tap()
                    };
                    answer = Some(InstallAnswer {
                        signed: approved.signed,
                        offered: approved.offered,
                        asked_at_ms: approved.asked_at_ms,
                        moment: FleetMoment {
                            book: book.as_deref(),
                            tap,
                            now_ms,
                            sign_ins: &[],
                        },
                    });
                    None
                }
                Err(reason) => Some(reason),
            },
            Some(Err(reason)) => Some(reason),
            None => None,
        };
        let applied = store
            .apply_catalog_plugins_with_answer(
                &generation.generation_id,
                &reviewed,
                &unchanged,
                &access,
                &skill_indexes,
                answer.as_ref(),
            )
            .map_err(store_failure)?;
        if let Some(reason) = skipped {
            tracing::info!(
                target: "catalog",
                generation_id = %generation.generation_id,
                detail = %reason,
                "plugin picks ignored"
            );
        }
        for (package, reason) in ignored {
            tracing::info!(
                target: "catalog",
                generation_id = %generation.generation_id,
                package = %package,
                detail = %reason,
                "plugin picks ignored for one plugin"
            );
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
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(connection_file) = state.runtime.catalog_consumer_connection_file.clone() else {
            return;
        };
        run(&state, stop, || Entorhinal::new(Some(&connection_file))).await;
    })
}

/// `peer` opens a connection of its own for each pass.
async fn run<P: CatalogPeer>(
    state: &ModuleState,
    mut stop: mpsc::Receiver<()>,
    peer: impl Fn() -> P,
) {
    let wakes = &state.runtime.catalog_plugin_wakes;
    let mut activation = Activation::default();
    let started = tokio::time::Instant::now();
    let mut vault = vault::Reconcile::starting_at(started);
    let mut last_error = None;
    let mut failures = 0;
    let mut read_at = None;
    let mut vault_read_at = None;
    loop {
        let vault_check = vault.next_check();
        let next_read = read_at.map_or(started, |at: tokio::time::Instant| {
            at + read_again_after(failures, wakes.install_watches.any())
        });
        let (install, told) = tokio::select! {
            // An installed or removed plugin goes first: reading tool lists
            // after sign-ins can take a minute for each server.
            biased;
            _ = stop.recv() => return,
            _ = wakes.install.notified() => (true, true),
            _ = tokio::time::sleep_until(next_read) => (true, false),
            // The next reading is now due sooner.
            _ = wakes.install_watches.last_closed() => continue,
            _ = wakes.vault.notified() => (false, true),
            _ = tokio::time::sleep_until(vault_check.unwrap_or(started)), if vault_check.is_some() => (false, true),
        };
        let mut changed = false;
        if install {
            let peer = peer();
            let result = activation
                .reconcile(
                    state.store(),
                    &peer,
                    |ids, refresh| {
                        changed |= !ids.is_empty();
                        blocking_section(|| installs_applied(state, ids, refresh));
                    },
                    state,
                )
                .await;
            failures = if result.is_ok() { 0 } else { failures + 1 };
            let error = result.err().map(|error| (error.code, error.detail));
            if error != last_error {
                if let Some((code, detail)) = &error {
                    tracing::warn!(
                        target: "catalog",
                        refusal_code = %code,
                        error = ?detail,
                        "plugin activation deferred"
                    );
                }
                last_error = error;
            }
            if let Err(error) = skills::backfill(state, &peer).await {
                tracing::warn!(
                    target: "catalog",
                    %error,
                    "plugin skill inventory backfill deferred"
                );
            }
            read_at = Some(tokio::time::Instant::now());
        }
        // The vault has a watch of its own. A look at the install set that
        // nobody asked for and that found nothing is no reason to list it.
        let long_ago =
            vault_read_at.is_none_or(|at: tokio::time::Instant| at.elapsed() >= BACKSTOP);
        if told || changed || long_ago {
            blocking_section(|| vault.apply(state, tokio::time::Instant::now()));
            vault_read_at = Some(tokio::time::Instant::now());
        }
    }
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
    state.runtime.local_mcp.unregister_connection(connection_id);
}

fn refresh_connection(state: &ModuleState, connection_id: &str) {
    unregister(state, connection_id);
    state.runtime.probe_waits.forget(OWNER, connection_id);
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
                tracing::warn!(
                    target: "catalog",
                    %connection_id,
                    %error,
                    "plugin transport registration failed"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                target: "catalog",
                %connection_id,
                %error,
                "plugin transport registration skipped"
            )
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

/// Take over what an applied generation changed. A plugin that can be used
/// without a sign-in, or keeps the one it has, gets its tool list read at once;
/// for the others that starts when their sign-in is bound.
pub(crate) fn installs_applied(state: &ModuleState, ids: Vec<String>, refresh: bool) {
    refresh_tools(state, ids.clone(), refresh);
    for id in &ids {
        ask_for_first_list(state, id);
    }
}

/// Have the probe task read this plugin's tools now, unless its list was read
/// before. The apps show that they wait for the first list, and the task's own
/// next pass can be a minute away.
fn ask_for_first_list(state: &ModuleState, id: &str) {
    match state.store().waits_for_first_tool_list(OWNER, id) {
        Ok(true) => state.runtime.probe_waits.ask(OWNER, id),
        Ok(false) => {}
        Err(error) => tracing::warn!(
            target: "catalog",
            connection_id = %id,
            %error,
            "plugin tool list waits for the next probe"
        ),
    }
}

pub(crate) fn discover_added(state: &ModuleState, id: &str) {
    #[cfg(test)]
    if state.runtime.offline_added_discovery {
        return;
    }
    if !state.store().connection(OWNER, id).is_ok_and(|row| {
        row.is_some_and(|row| matches!(row.status.as_str(), "active" | "degraded"))
    }) {
        return;
    }
    let result = read_tools(state, OWNER, id, || {
        state.runtime.reconciler.health_probe_connection(
            OWNER,
            id,
            state.runtime.credential_source().as_ref(),
        )
    });
    state
        .health
        .log_connection_probe(OWNER, id, result.map(|_| ()));
}

/// Read a plugin's tools with the person's new sign-in. Whether the list was
/// read completely.
pub(crate) fn discover_after_sign_in(
    state: &ModuleState,
    id: &str,
    sign_in: &plexus_core::storage::service_tool_lists::PersonSignIn,
) -> bool {
    #[cfg(test)]
    if state.runtime.offline_added_discovery {
        return false;
    }
    // A session at the service belongs to the sign-in it was opened with.
    refresh_connection(state, id);
    let result = read_tools(state, OWNER, id, || {
        state.runtime.reconciler.discover_after_sign_in(
            id,
            state.runtime.credential_source().as_ref(),
            sign_in,
        )
    });
    let read = result.is_ok();
    state
        .health
        .log_connection_probe(OWNER, id, result.map(|_| ()));
    read
}

#[cfg(test)]
pub(in crate::catalog_consumer) mod tests;
#[cfg(test)]
pub(crate) use tests::{apply_pins_for_test, reconcile_skills_for_test};
