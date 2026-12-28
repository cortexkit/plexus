//! Keeps plexus's routing declaration in step with its live web search
//! connections.
//!
//! Routing only chooses among search routes a module declares in its daemon
//! catalog entry. HELLO declares every route in the provider table, because
//! the store cannot be read before HELLO. After readiness and whenever a
//! connection changes, plexus works out which providers have a live connection
//! and, when that set differs from what it last declared, replaces its
//! declaration with `catalog.update_role_declarations` on its own daemon
//! connection. The housekeeping pass each minute does the same and so repeats an
//! update that failed. Routing hears of the change from the daemon, or rereads
//! the catalog about every 30 seconds, so a route just added is not chosen at
//! once; the search service is told when routes are added so it can read an
//! early `no_route` as "not seen yet".

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plexus_core::web_search::routing::{self, RouteRef};
use plexus_core::web_search::WebSearchService;
use plexus_core::PlexusStore;
use subc_protocol::session::{ModuleControlRequestFromModule, ModuleControlResponseToModule};
use tokio::sync::mpsc;

use crate::daemon_calls::DaemonCalls;

/// How long one declaration update may take before it counts as unanswered.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SearchDeclarations {
    calls: DaemonCalls,
    /// The routes the daemon catalog currently carries for plexus.
    declared: Mutex<Vec<RouteRef>>,
    /// Connected providers without a catalog row already logged, so each is
    /// named once per process rather than on every pass.
    unrouted_logged: Mutex<BTreeSet<&'static str>>,
    /// What health reports, kept apart from `declared` so a health answer
    /// never waits behind an update in flight.
    status: Mutex<DeclarationStatus>,
    #[cfg(test)]
    connection_list_reads: std::sync::atomic::AtomicUsize,
}

/// The routes the daemon catalog carries for plexus, and when plexus last
/// replaced them (Unix milliseconds; `None` while HELLO's declaration stands).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationStatus {
    pub routes: Vec<RouteRef>,
    pub updated_at_ms: Option<i64>,
}

impl DeclarationStatus {
    /// The declaration HELLO made: every route in the provider table.
    pub fn at_hello() -> Self {
        let mut routes = routing::table_routes();
        routes.sort();
        Self {
            routes,
            updated_at_ms: None,
        }
    }
}

/// Declare every change of the connections at once. A person who has just stored
/// their first search key may try a search long before the next housekeeping pass.
pub(crate) fn spawn(
    state: Arc<crate::ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let mut changes = state.store().subscribe_connections_overview();
    tokio::spawn(async move {
        let Some(declarations) = &state.runtime.search_declarations else {
            return;
        };
        let mut seen = None;
        loop {
            let structure = Some(changes.borrow_and_update().structure);
            if seen != structure {
                seen = structure;
                crate::blocking_section(|| {
                    let principals = crate::background::health_probe_principals(&state);
                    declarations.reconcile(state.store(), &principals, &state.runtime.web_search);
                });
            }
            tokio::select! {
                _ = stop.recv() => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    })
}

impl SearchDeclarations {
    pub fn new(calls: DaemonCalls) -> Self {
        Self {
            calls,
            // What the HELLO manifest declared.
            declared: Mutex::new(DeclarationStatus::at_hello().routes),
            unrouted_logged: Mutex::new(BTreeSet::new()),
            status: Mutex::new(DeclarationStatus::at_hello()),
            #[cfg(test)]
            connection_list_reads: Default::default(),
        }
    }

    /// The declaration as the daemon catalog last accepted it.
    pub fn status(&self) -> DeclarationStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Bring the declaration in line with the live connections of
    /// `principals`. Sends nothing when it already matches. A failed update
    /// is logged and retried on the next call.
    pub fn reconcile(&self, store: &PlexusStore, principals: &[String], search: &WebSearchService) {
        #[cfg(test)]
        self.connection_list_reads
            .fetch_add(principals.len(), std::sync::atomic::Ordering::Relaxed);
        let (live, unrouted) = match routing::live_routes(store, principals) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(
                    target: "search",
                    %error,
                    "web search routes could not be read for the routing declaration"
                );
                return;
            }
        };
        {
            let mut logged = self
                .unrouted_logged
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for provider in unrouted {
                if logged.insert(provider) {
                    tracing::info!(
                        target: "search",
                        %provider,
                        "web search provider is connected but has no routing catalog row, so it is not declared and searches will not use it"
                    );
                }
            }
        }
        let mut declared = self
            .declared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *declared == live {
            return;
        }
        if let Err(error) = crate::blocking_section(|| self.send(&live)) {
            tracing::warn!(target: "search", %error, "routing declaration update failed");
            return;
        }
        if live.iter().any(|route| !declared.contains(route)) {
            search.note_routes_added();
        }
        tracing::info!(
            target: "search",
            route_count = live.len(),
            "routing declaration updated"
        );
        *self
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = DeclarationStatus {
            routes: live.clone(),
            updated_at_ms: Some(plexus_core::storage::now_ms()),
        };
        *declared = live;
    }

    fn send(&self, routes: &[RouteRef]) -> Result<(), String> {
        let declarations = serde_json::to_value(crate::manifest::role_declarations(routes))
            .map_err(|error| format!("encode declarations: {error}"))?;
        let reply = self
            .calls
            .call(
                &ModuleControlRequestFromModule::CatalogUpdateRoleDeclarations {
                    role_declarations: declarations,
                },
                UPDATE_TIMEOUT,
            )
            .map_err(|error| format!("catalog.update_role_declarations: {error}"))?;
        match serde_json::from_slice::<ModuleControlResponseToModule>(&reply) {
            Ok(ModuleControlResponseToModule::CatalogUpdateRoleDeclarations {}) => Ok(()),
            _ => Err("unexpected catalog.update_role_declarations reply".into()),
        }
    }
}

#[cfg(test)]
#[path = "search_declarations_tests.rs"]
mod tests;
