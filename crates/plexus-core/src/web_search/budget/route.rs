use std::fmt;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use cortexkit_role_budget as contract;
use serde_json::json;
use subc_client_rs::{
    CallError, CallOptions, CatalogEntry, CatalogState, OutcomeUnknownCause, RouteHandle,
    SubcConsumer,
};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::{runtime::Handle, sync::Notify, task::JoinHandle, time};

use crate::github_identity::SubcPrefrontalRoutePeer;
use crate::web_search::routing::{catalog_owner_entry, DiscoveryFailure};

use super::credits::Answered;
use super::state::SpendMemory;
use super::TIMEOUT;

const REFRESH_BOUND: Duration = Duration::from_secs(2);
const RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub(super) enum VerdictFailure {
    OwnerAbsent,
    OwnerAmbiguous,
    CatalogUnavailable,
    RouteNotReady,
    CardWaitUnsupported,
    UnpricedUnsupported,
    RouteOpen(Option<String>),
    Timeout,
    Refusal { code: String, field: Option<String> },
    Decode,
    Transport,
}

impl fmt::Display for VerdictFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerAbsent => f.write_str("owner absent from the daemon catalog"),
            Self::OwnerAmbiguous => f.write_str("multiple owners in the daemon catalog"),
            Self::CatalogUnavailable => f.write_str("daemon catalog unavailable"),
            Self::RouteNotReady => f.write_str("budget route not ready"),
            Self::CardWaitUnsupported => {
                f.write_str("budget owner no longer declares card waiting")
            }
            Self::UnpricedUnsupported => {
                f.write_str("budget owner has not declared unpriced verdicts")
            }
            Self::RouteOpen(code) => {
                f.write_str("route-open failure")?;
                if let Some(code) = code {
                    write!(f, " code={code:?}")?;
                }
                Ok(())
            }
            Self::Timeout => f.write_str("budget.verdict timeout"),
            Self::Refusal { code, field } => {
                write!(f, "budget.verdict refusal code={code:?}")?;
                if let Some(field) = field {
                    write!(f, " field={field:?}")?;
                }
                Ok(())
            }
            Self::Decode => f.write_str("budget.verdict reply decode failure"),
            Self::Transport => f.write_str("budget.verdict transport failure"),
        }
    }
}

#[derive(Clone)]
pub(super) struct Owner {
    discovery: Discovery,
    handle: RouteHandle,
}

#[derive(Clone)]
pub(super) struct Discovery {
    pub(super) module: String,
    pub(super) card_wait: bool,
    pub(super) unpriced: bool,
    pub(super) limits_known: bool,
}

struct CatalogRoute {
    consumer: Arc<SubcConsumer>,
    connection_file: PathBuf,
    cache: Mutex<RouteCache>,
    memory: Arc<SpendMemory>,
    rewarm: Notify,
}

pub(super) struct RouteCache {
    ready: Result<Owner, VerdictFailure>,
    /// Whether the current catalog generation lists the Spending Tracker.
    /// None until that generation has been read, so no spend check is skipped
    /// on an answer from an older generation.
    tracker_installed: Option<bool>,
    /// The answer from the last generation read on this connection. A newer
    /// generation keeps it until its own read replaces it, and only a
    /// disconnect clears it. It only decides whether a missing owner is worth
    /// a warning, never whether to ask the Tracker.
    tracker_last_read: Option<bool>,
    tracker_off: bool,
    spend_catalog: Option<contract::CatalogAnswer>,
    snapshot_number: u64,
    ready_snapshot: Option<u64>,
    unpriced_declared: Option<bool>,
    // The owner that advertised unpriced verdicts in the current snapshot.
    // The priced path may still be using a route from the previous snapshot.
    unpriced_owner: Option<String>,
    retire: Option<RouteHandle>,
}

impl RouteCache {
    pub(super) fn new() -> Self {
        Self {
            ready: Err(VerdictFailure::CatalogUnavailable),
            tracker_installed: None,
            tracker_last_read: None,
            tracker_off: false,
            spend_catalog: None,
            snapshot_number: 0,
            ready_snapshot: None,
            unpriced_declared: None,
            unpriced_owner: None,
            retire: None,
        }
    }

    pub(super) fn owner_for_call(&self, unpriced: bool) -> Result<Owner, VerdictFailure> {
        if !unpriced {
            return self.ready.clone();
        }
        let expected = self
            .unpriced_owner
            .as_deref()
            .ok_or(VerdictFailure::UnpricedUnsupported)?;
        let owner = self.ready.clone()?;
        if owner.discovery.module != expected || !owner.discovery.unpriced {
            return Err(VerdictFailure::RouteNotReady);
        }
        Ok(owner)
    }

    pub(super) fn tracker_absent(&self) -> bool {
        self.tracker_installed == Some(false)
    }

    /// True while the last catalog read on this connection found no Tracker,
    /// including while a newer generation is still being read.
    pub(super) fn tracker_last_read_absent(&self) -> bool {
        self.tracker_last_read == Some(false)
    }

    pub(super) fn no_spend_owner(&self) -> bool {
        self.tracker_absent() || self.tracker_off
    }

    pub(super) fn owner_catalog(&self, memory: &SpendMemory) -> contract::OwnerCatalog {
        self.spend_catalog.map_or_else(
            || contract::OwnerCatalog::IncompleteOrUnreachable {
                last: memory.last_catalog(),
            },
            contract::OwnerCatalog::Definite,
        )
    }

    pub(super) fn checks_unpriced(&self) -> Option<bool> {
        self.unpriced_declared
    }

    pub(super) fn unpriced_read(&mut self, declared: bool) {
        self.unpriced_declared = Some(declared);
    }

    pub(super) fn ready_generation(&self, unpriced: bool) -> Option<u64> {
        self.ready_snapshot
            .filter(|_| self.owner_for_call(unpriced).is_ok())
    }

    pub(super) fn spend_catalog_read(
        &mut self,
        answer: contract::OwnerCatalog,
        memory: &SpendMemory,
    ) {
        self.spend_catalog = if let contract::OwnerCatalog::Definite(answer) = answer {
            memory.catalog_read(answer);
            Some(answer)
        } else {
            None
        };
        // Daemon generation numbers may start over on reconnect.
        self.snapshot_number += 1;
    }

    pub(super) fn catalog_read(&mut self, tracker_installed: bool) {
        self.tracker_installed = Some(tracker_installed);
        self.tracker_last_read = Some(tracker_installed);
    }

    pub(super) fn catalog_changed(&mut self) {
        self.tracker_installed = None;
        self.tracker_off = false;
        self.spend_catalog = None;
        self.ready_snapshot = None;
        self.unpriced_owner = None;
    }

    pub(super) fn disconnected(&mut self) {
        self.ready = Err(VerdictFailure::CatalogUnavailable);
        self.catalog_changed();
        self.tracker_last_read = None;
    }

    pub(super) fn publish(&mut self, owner: Result<Owner, VerdictFailure>) {
        // A verdict might time out while the watcher refreshes. Do not
        // publish a handle before closing the route that timed out.
        if self.retire.is_none() {
            self.ready = owner;
            self.ready_snapshot = self.ready.is_ok().then_some(self.snapshot_number);
        }
    }
}

pub(super) struct WarmRoute {
    catalog: Arc<CatalogRoute>,
    runtime: Option<Handle>,
    watcher: Option<JoinHandle<()>>,
}

impl WarmRoute {
    pub(super) fn start(peer: &SubcPrefrontalRoutePeer, memory: Arc<SpendMemory>) -> Self {
        let (consumer, connection_file, identity, runtime) = peer.budget_connection();
        let catalog = Arc::new(CatalogRoute {
            consumer: consumer.clone(),
            connection_file: connection_file.to_owned(),
            cache: Mutex::new(RouteCache::new()),
            memory,
            rewarm: Notify::new(),
        });
        let watcher = runtime.map(|runtime| {
            let (ready, initial) = mpsc::sync_channel(1);
            let task = runtime.spawn(catalog.clone().watch(identity.clone(), ready));
            // Give a running owner a chance to warm before the service starts
            // serving. A slow or absent daemon must not hold up module startup.
            let _ = wait_for_reply(|| initial.recv_timeout(REFRESH_BOUND));
            task
        });
        Self {
            catalog,
            runtime: runtime.cloned(),
            watcher,
        }
    }

    pub(super) fn tracker_absent(&self) -> bool {
        self.catalog.cache().tracker_absent()
    }

    pub(super) fn tracker_last_read_absent(&self) -> bool {
        self.catalog.cache().tracker_last_read_absent()
    }

    pub(super) fn no_spend_owner(&self) -> bool {
        self.catalog.cache().no_spend_owner()
    }

    pub(super) fn owner_catalog(&self) -> contract::OwnerCatalog {
        self.catalog.cache().owner_catalog(&self.catalog.memory)
    }

    pub(super) fn checks_unpriced(&self) -> Option<bool> {
        self.catalog.cache().checks_unpriced()
    }

    pub(super) fn ready_generation(&self, unpriced: bool) -> Option<u64> {
        self.catalog.cache().ready_generation(unpriced)
    }

    pub(super) fn call(
        &self,
        body: Vec<u8>,
        card_owner: Option<&str>,
        unpriced: bool,
    ) -> Result<(Discovery, Vec<u8>), VerdictFailure> {
        let owner = self.catalog.cache().owner_for_call(unpriced)?;
        if let Some(expected) = card_owner {
            // A different budget owner cannot settle the card this owner filed.
            if expected != owner.discovery.module {
                return Err(VerdictFailure::OwnerAbsent);
            }
            if !owner.discovery.card_wait {
                return Err(VerdictFailure::CardWaitUnsupported);
            }
        }
        let runtime = self.runtime.as_ref().ok_or(VerdictFailure::Transport)?;
        let handle = owner.handle;
        let catalog = self.catalog.clone();
        let (send, receive) = mpsc::sync_channel(1);
        runtime.spawn(async move {
            let started = time::Instant::now();
            // Let the client enforce the deadline so it can also send Cancel
            // for a timed-out request on routes that support it.
            let answer = catalog
                .consumer
                .request(
                    &handle,
                    body,
                    CallOptions {
                        timeout: TIMEOUT,
                        ..Default::default()
                    },
                )
                .await;
            let result = match answer {
                Ok(reply) => Ok(reply),
                Err(error) => {
                    Err(catalog.request_failure(handle, error, started.elapsed() >= TIMEOUT, true))
                }
            };
            let _ = send.send(result);
        });
        let reply = wait_for_reply(|| receive.recv()).map_err(|_| VerdictFailure::Transport)??;
        Ok((owner.discovery, reply))
    }

    /// Send a question without waiting. `answered` runs once, with nothing if
    /// the Tracker is absent or doesn't answer within `timeout`.
    pub(super) fn ask(&self, body: Vec<u8>, timeout: Duration, answered: Answered) {
        let (Ok(owner), Some(runtime)) = (
            self.catalog.cache().owner_for_call(false),
            self.runtime.as_ref(),
        ) else {
            return answered(None);
        };
        let catalog = self.catalog.clone();
        runtime.spawn(async move {
            let options = CallOptions {
                timeout,
                ..Default::default()
            };
            let reply = catalog
                .consumer
                .request(&owner.handle, body, options)
                .await
                .map_err(|error| catalog.request_failure(owner.handle, error, false, false));
            answered(reply.ok());
        });
    }
}

pub(super) fn request_body(method: &str, params: &impl serde::Serialize) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params}))
        .expect("budget params serialize to a JSON object")
}

impl Drop for WarmRoute {
    fn drop(&mut self) {
        if let Some(watcher) = &self.watcher {
            watcher.abort();
        }
    }
}

impl CatalogRoute {
    fn cache(&self) -> std::sync::MutexGuard<'_, RouteCache> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn watch(self: Arc<Self>, identity: BindIdentity, ready: mpsc::SyncSender<()>) {
        let mut ready = Some(ready);
        loop {
            let established = self.follow(&identity, &mut ready).await;
            // The watch ends on disconnect. Its next subscription takes a new
            // snapshot and opens a route on the reconnected transport.
            self.cache().disconnected();
            signal_ready(&mut ready);
            if !established {
                time::sleep(RETRY_DELAY).await;
            }
        }
    }

    async fn follow(
        &self,
        identity: &BindIdentity,
        ready: &mut Option<mpsc::SyncSender<()>>,
    ) -> bool {
        let Ok(Ok(mut feed)) = time::timeout(REFRESH_BOUND, self.consumer.catalog_watch()).await
        else {
            return false;
        };
        // A queued subscription is not established until the daemon sends
        // the first generation. Read it before taking a snapshot so no change
        // between the snapshot and the subscription can be missed.
        if !matches!(
            time::timeout(REFRESH_BOUND, feed.next()).await,
            Ok(Ok(Some(_)))
        ) {
            return false;
        }
        let mut snapshot = None;
        loop {
            let retired = self.cache().retire.take();
            if let Some(handle) = retired {
                let _ = time::timeout(
                    REFRESH_BOUND,
                    self.consumer.close_handle(&handle, Default::default()),
                )
                .await;
            }
            if snapshot.is_none() {
                snapshot = self.read_catalog().await;
            }
            let owner = match &snapshot {
                Some((_, Ok(module))) => self.warm(identity, module).await,
                Some((_, Err(failure))) => Err(failure.clone()),
                None => Err(VerdictFailure::CatalogUnavailable),
            };
            let retry = matches!(
                owner,
                Err(VerdictFailure::CatalogUnavailable | VerdictFailure::RouteOpen(_))
            );
            self.cache().publish(owner);
            signal_ready(ready);
            let retry_at = time::Instant::now() + RETRY_DELAY;
            loop {
                tokio::select! {
                    biased;
                    next = feed.next() => match next {
                        Ok(Some(change)) if snapshot.as_ref().is_some_and(|(seen, _)| change.generation <= *seen) => continue,
                        Ok(Some(_)) => {
                            self.cache().catalog_changed();
                            snapshot = None;
                            break;
                        }
                        _ => return true,
                    },
                    () = self.rewarm.notified() => break,
                    () = time::sleep_until(retry_at), if retry => break,
                }
            }
        }
    }

    async fn read_catalog(&self) -> Option<(u64, Result<Discovery, VerdictFailure>)> {
        let catalog = time::timeout(REFRESH_BOUND, self.consumer.catalog_snapshot(None))
            .await
            .ok()?
            .ok()?;
        let (has_provider, complete) = spend_catalog(&catalog.modules, catalog.catalog_complete);
        let tracker_installed = has_provider
            || catalog
                .modules
                .iter()
                .any(|entry| entry.module_id == "astrocyte");
        let mut entries = catalog
            .modules
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        crate::subc_catalog::project_for_discovery(&self.connection_file, &mut entries);
        entries.retain(|entry| {
            entry
                .get("configured_enabled")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
        });
        let owner = catalog_owner_entry(&serde_json::Value::Array(entries), contract::CONTRACT)
            .map(|(module, entry)| {
                let provides = entry
                    .pointer("/capabilities/provides")
                    .and_then(serde_json::Value::as_array);
                let supports = |capability| {
                    provides.is_some_and(|values| {
                        values
                            .iter()
                            .any(|value| value.as_str() == Some(capability))
                    })
                };
                Discovery {
                    module: module.to_owned(),
                    card_wait: supports(contract::BUDGET_CARD_WAIT_CAPABILITY),
                    unpriced: supports(contract::BUDGET_UNPRICED_CAPABILITY),
                    limits_known: supports(contract::LIMITS_KNOWN_CAPABILITY),
                }
            })
            .map_err(|failure| match failure {
                DiscoveryFailure::None => VerdictFailure::OwnerAbsent,
                DiscoveryFailure::Ambiguous => VerdictFailure::OwnerAmbiguous,
            });
        // Installation and capabilities come from the snapshot, even if
        // opening a route fails.
        {
            let mut cache = self.cache();
            let answer = contract::OwnerCatalog::from_response(
                has_provider,
                complete,
                self.memory.last_catalog(),
            );
            cache.spend_catalog_read(answer, &self.memory);
            if tracker_installed || complete != Some(false) {
                cache.catalog_read(tracker_installed);
            }
            cache.tracker_off = complete != Some(false)
                && !has_provider
                && owner.is_err()
                && catalog.modules.iter().any(|entry| {
                    entry.module_id == "astrocyte" && entry.configured_enabled == Some(false)
                });
            let declares_unpriced = catalog.modules.iter().any(|entry| {
                entry.configured_enabled != Some(false)
                    && provides(entry, contract::CONTRACT)
                    && provides(entry, contract::BUDGET_UNPRICED_CAPABILITY)
            });
            if declares_unpriced || complete != Some(false) {
                cache.unpriced_read(declares_unpriced);
            }
            cache.unpriced_owner = owner
                .as_ref()
                .ok()
                .filter(|owner| owner.unpriced)
                .map(|owner| owner.module.clone());
        }
        // Live-daemon tests wait for this line before searching, since the
        // daemon's own catalog can drop the Tracker before this route has
        // read that change and stopped using the Tracker's closed route.
        #[cfg(feature = "test-support")]
        tracing::info!(
            target: "search",
            catalog_generation = catalog.generation,
            is_tracker_installed = tracker_installed,
            "budget route read the daemon catalog"
        );
        Some((catalog.generation, owner))
    }

    async fn warm(
        &self,
        identity: &BindIdentity,
        discovery: &Discovery,
    ) -> Result<Owner, VerdictFailure> {
        let target = RouteTarget::ManagementSurface {
            module_id: discovery.module.clone(),
        };
        self.consumer
            .open_route(
                target,
                identity.clone(),
                CallOptions {
                    timeout: REFRESH_BOUND,
                    ..Default::default()
                }
                .with_consumer_capability(contract::LIMITS_KNOWN_CONSUMER)
                .and_then(|options| {
                    options.with_consumer_capability(contract::SPENDING_UNSETTLED_CONSUMER)
                })
                .expect("budget consumer capabilities are valid"),
            )
            .await
            .map(|handle| Owner {
                discovery: discovery.clone(),
                handle,
            })
            .map_err(|error| {
                VerdictFailure::RouteOpen(
                    error
                        .route_open_refusal()
                        .map(|body| body.code.as_str())
                        .or_else(|| error.code())
                        .map(str::to_owned),
                )
            })
    }

    fn invalidate(&self, handle: RouteHandle, failure: VerdictFailure, retire: bool) {
        let mut cache = self.cache();
        if cache
            .ready
            .as_ref()
            .is_ok_and(|owner| owner.handle == handle)
        {
            cache.ready = Err(failure);
            cache.retire = retire.then_some(handle);
            self.rewarm.notify_one();
        }
    }

    fn request_failure(
        &self,
        handle: RouteHandle,
        error: CallError,
        deadline_elapsed: bool,
        retire_on_timeout: bool,
    ) -> VerdictFailure {
        match error {
            CallError::Module(body) => VerdictFailure::Refusal {
                code: body.code,
                field: body
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.get("field")?.as_str())
                    .map(str::to_owned),
            },
            error
                if error.is_route_dead()
                    || error.close_reason().is_some()
                    || matches!(error, CallError::StaleRouteHandle(_)) =>
            {
                let failure = VerdictFailure::RouteOpen(error.code().map(str::to_owned));
                self.invalidate(handle, failure.clone(), false);
                failure
            }
            error if error.outcome_cause() == Some(OutcomeUnknownCause::Deadline) => {
                // A slow optional read must not take away the route used for
                // the selected provider's spend check.
                if retire_on_timeout {
                    self.invalidate(handle, VerdictFailure::RouteNotReady, true);
                }
                VerdictFailure::Timeout
            }
            _ if deadline_elapsed => VerdictFailure::Timeout,
            _ => VerdictFailure::Transport,
        }
    }
}

fn provides(entry: &CatalogEntry, capability: &str) -> bool {
    entry
        .capabilities
        .as_ref()
        .is_some_and(|declaration| declaration.provides.iter().any(|claim| claim == capability))
}

fn spend_catalog(modules: &[CatalogEntry], complete: Option<bool>) -> (bool, Option<bool>) {
    let enabled = || {
        modules
            .iter()
            .filter(|entry| entry.configured_enabled != Some(false))
    };
    let has_provider = enabled().any(|entry| provides(entry, contract::LIMITS_KNOWN_CAPABILITY));
    let undeclared = enabled().any(|entry| {
        entry.capabilities.is_none()
            && matches!(
                entry.state,
                Some(CatalogState::Starting | CatalogState::Restarting)
            )
    });
    (
        has_provider,
        if undeclared { Some(false) } else { complete },
    )
}

fn signal_ready(ready: &mut Option<mpsc::SyncSender<()>>) {
    if let Some(ready) = ready.take() {
        let _ = ready.send(());
    }
}

pub(super) fn wait_for_reply<T>(wait: impl FnOnce() -> T) -> T {
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_catalog_sees_installed_owners_and_unread_declarations() {
        let mut tracker = CatalogEntry::new("astrocyte", vec![], vec![]);
        tracker.state = Some(CatalogState::Stopped);
        tracker.capabilities = Some(subc_protocol::manifest::CapabilityDeclarations {
            provides: vec![contract::LIMITS_KNOWN_CAPABILITY.into()],
            requires: vec![],
            must_never_reach: vec![],
        });
        assert_eq!(
            spend_catalog(&[tracker.clone()], Some(true)),
            (true, Some(true))
        );
        tracker.configured_enabled = Some(false);
        assert_eq!(
            spend_catalog(&[tracker.clone()], Some(true)),
            (false, Some(true))
        );
        tracker.capabilities = None;
        tracker.state = Some(CatalogState::Starting);
        assert_eq!(
            spend_catalog(&[tracker.clone()], Some(true)),
            (false, Some(true))
        );
        tracker.configured_enabled = None;
        assert_eq!(
            spend_catalog(&[tracker.clone()], Some(true)),
            (false, Some(false))
        );
        tracker.state = Some(CatalogState::Restarting);
        assert_eq!(
            spend_catalog(&[tracker.clone()], None),
            (false, Some(false))
        );
        tracker.state = Some(CatalogState::Failed);
        assert_eq!(spend_catalog(&[tracker], Some(true)), (false, Some(true)));
    }
}
