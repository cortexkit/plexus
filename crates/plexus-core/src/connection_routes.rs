//! The transport selected for each registered connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::catalog::{CatalogError, LocalMcpTransport};
use crate::mcp_remote::{McpConnection, McpRemoteTransport};
use crate::mcp_route::McpRouteConnection;
use crate::rest_api::{RestConnection, RestTransport};
use crate::storage::{ConnectionRecord, PlexusStore};
use crate::transport::{BeforeSend, Transport, TransportRequest, TransportResponse};
use crate::ResolvedCredential;

pub(crate) enum Way {
    Rest(RestConnection),
    McpRemote(McpConnection),
    Local(McpRouteConnection),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rest,
    McpRemote,
    Local,
}

impl Way {
    fn kind(&self) -> Kind {
        match self {
            Self::Rest(_) => Kind::Rest,
            Self::McpRemote(_) => Kind::McpRemote,
            Self::Local(_) => Kind::Local,
        }
    }
}

#[derive(Clone)]
struct Route {
    kind: Kind,
    current: Arc<AtomicBool>,
}

impl Route {
    fn is_rest(&self) -> bool {
        self.kind == Kind::Rest
    }
}

struct Registered {
    route: Route,
    principal: String,
    generation: i64,
}

/// Owns the table and keeps it in step with the transports' configurations.
pub struct ConnectionRoutes {
    pub(crate) mcp: Arc<McpRemoteTransport>,
    pub(crate) rest: Arc<RestTransport>,
    pub(crate) local: Option<Arc<LocalMcpTransport>>,
    table: Mutex<HashMap<String, Registered>>,
}

impl ConnectionRoutes {
    pub fn new(
        mcp: Arc<McpRemoteTransport>,
        rest: Arc<RestTransport>,
        local: Option<Arc<LocalMcpTransport>>,
    ) -> Self {
        Self {
            mcp,
            rest,
            local,
            table: Mutex::default(),
        }
    }

    pub fn knows(&self, connection_id: &str) -> bool {
        self.lookup(connection_id).is_some()
    }

    pub fn is_rest(&self, connection_id: &str) -> bool {
        self.lookup(connection_id)
            .is_some_and(|route| route.is_rest())
    }

    pub fn remove(&self, connection_id: &str) {
        if let Ok(mut table) = self.table.lock() {
            self.remove_locked(&mut table, connection_id);
        }
    }

    fn lookup(&self, connection_id: &str) -> Option<Route> {
        Some(self.table.lock().ok()?.get(connection_id)?.route.clone())
    }

    /// Only catalog loading publishes a route. The status and owner are read
    /// again under the table lock so a stale load can't undo a removal.
    pub(crate) fn register_checked(
        &self,
        store: &PlexusStore,
        principal: &str,
        loaded: &ConnectionRecord,
        way: Way,
    ) -> Result<(), CatalogError> {
        let connection_id = &loaded.connection_id;
        let mut table = self.table.lock().map_err(|_| {
            CatalogError::Store("transport registration lock is unavailable".into())
        })?;
        let current = store
            .connection(principal, connection_id)?
            .ok_or_else(|| CatalogError::Store("connection row not found".into()))?;
        if matches!(current.status.as_str(), "disabled" | "revoked") {
            return Err(CatalogError::Store(
                "connection transport is disabled or revoked".into(),
            ));
        }
        if let Some(other) = store.other_transport_owner(principal, connection_id)? {
            self.remove_locked(&mut table, connection_id);
            tracing::error!(
                target: "transport",
                %connection_id,
                %principal,
                other_principal = %other,
                "connection id cannot be registered for two owners"
            );
            return Err(CatalogError::Store(
                "connection transport is ambiguous".into(),
            ));
        }
        // Reading the adapter entry can update the local connection's
        // generation itself. The server name comes from the reviewed manifest.
        if current.app_key != loaded.app_key
            || current.instance_url != loaded.instance_url
            || (way.kind() != Kind::Local && current.generation != loaded.generation)
        {
            return Err(CatalogError::Superseded);
        }
        self.set(&mut table, current, way);
        Ok(())
    }

    fn set(&self, table: &mut HashMap<String, Registered>, connection: ConnectionRecord, way: Way) {
        let id = &connection.connection_id;
        let kind = way.kind();
        if let Some(old) = table.get(id) {
            if old.route.kind != kind {
                self.remove_locked(table, id);
            } else if old.principal == connection.principal
                && old.generation == connection.generation
                && match &way {
                    Way::Rest(connection) => self.rest.matches_connection(connection),
                    Way::McpRemote(connection) => self.mcp.matches_connection(connection),
                    Way::Local(connection) => self
                        .local
                        .as_ref()
                        .is_some_and(|local| local.matches_connection(connection)),
                }
            {
                return;
            } else {
                old.route.current.store(false, Ordering::Release);
            }
        }
        match way {
            Way::Rest(connection) => self.rest.register_connection(connection),
            Way::McpRemote(connection) => self.mcp.register_connection(connection),
            Way::Local(connection) => {
                if let Some(local) = &self.local {
                    local.register_connection(connection);
                }
            }
        }
        table.insert(
            connection.connection_id,
            Registered {
                route: Route {
                    kind,
                    current: Arc::new(AtomicBool::new(true)),
                },
                principal: connection.principal,
                generation: connection.generation,
            },
        );
    }

    fn remove_locked(&self, table: &mut HashMap<String, Registered>, id: &str) {
        let Some(old) = table.remove(id) else { return };
        old.route.current.store(false, Ordering::Release);
        match old.route.kind {
            Kind::Rest => self.rest.unregister_connection(id),
            Kind::McpRemote => self.mcp.unregister_connection(id),
            Kind::Local => {
                if let Some(local) = &self.local {
                    local.unregister_connection(id);
                }
            }
        }
    }
}

impl Transport for ConnectionRoutes {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.dispatch_after_check(request, credential, false, &mut || true)
    }

    fn dispatch_github_facade(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.dispatch_after_check(request, credential, true, &mut || true)
    }

    fn dispatch_after_check(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
        github_facade: bool,
        before_send: &mut BeforeSend<'_>,
    ) -> TransportResponse {
        let Some(route) = self.lookup(&request.connection_id) else {
            return if github_facade {
                not_registered()
            } else {
                self.mcp
                    .dispatch_after_check(request, credential, false, before_send)
            };
        };
        if github_facade && !route.is_rest() {
            return not_registered();
        }
        let transport: &dyn Transport = match route.kind {
            Kind::Rest => self.rest.as_ref(),
            Kind::McpRemote => self.mcp.as_ref(),
            Kind::Local => match &self.local {
                Some(local) => local.as_ref(),
                None => return not_registered(),
            },
        };
        // The owning transport calls this after its waits. A removed route
        // doesn't need another table lookup, and the authority check never
        // holds the table lock.
        let mut replaced = false;
        let response =
            transport.dispatch_after_check(request, credential, github_facade, &mut || {
                if !before_send() {
                    return false;
                }
                replaced = !route.current.load(Ordering::Acquire);
                !replaced
            });
        if replaced {
            not_registered()
        } else {
            response
        }
    }
}

fn not_registered() -> TransportResponse {
    TransportResponse::vendor_error("connection_not_registered").not_sent()
}
