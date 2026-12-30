//! The transport selected for each registered connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::catalog::{CatalogError, LocalMcpTransport};
use crate::http_support::TransportClock;
use crate::mcp_remote::{McpConnection, McpRemoteTransport};
use crate::mcp_route::McpRouteConnection;
use crate::rest_api::{RestConnection, RestTransport};
use crate::storage::{ConnectionRecord, PlexusStore};
use crate::transport::{BeforeSend, Retryability, Transport, TransportRequest, TransportResponse};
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

const MAX_LOADS: usize = 8;
const LOAD_WAIT: Duration = Duration::from_secs(5);
const FAILED_LOAD_PAUSE: Duration = Duration::from_secs(30);

type Loader = dyn Fn(&str) -> Result<(), CatalogError> + Send + Sync;
type Load = OnceLock<Result<(), Miss>>;

#[derive(Clone, Copy)]
enum Miss {
    Final,
    Retry,
}

#[derive(Default)]
struct Table {
    routes: HashMap<String, Registered>,
    loading: HashMap<String, Arc<Load>>,
    failed: HashMap<String, (Instant, Miss)>,
    stopped: bool,
}

struct Shared {
    table: Mutex<Table>,
    changed: Condvar,
    clock: TransportClock,
}

/// Owns the table and keeps it in step with the transports' configurations.
pub struct ConnectionRoutes {
    pub(crate) mcp: Arc<McpRemoteTransport>,
    pub(crate) rest: Arc<RestTransport>,
    pub(crate) local: Option<Arc<LocalMcpTransport>>,
    shared: Arc<Shared>,
    loader: OnceLock<Arc<Loader>>,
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
            shared: Arc::new(Shared {
                table: Mutex::default(),
                changed: Condvar::new(),
                clock: TransportClock::real(),
            }),
            loader: OnceLock::new(),
        }
    }

    pub(crate) fn set_loader(
        &self,
        loader: impl Fn(&str) -> Result<(), CatalogError> + Send + Sync + 'static,
    ) {
        let _ = self.loader.set(Arc::new(loader));
    }

    /// End pending dispatch waits and prevent late loads from publishing routes.
    pub fn stop(&self) {
        if let Ok(mut table) = self.shared.table.lock() {
            table.stopped = true;
            self.shared.changed.notify_all();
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
        if let Ok(mut table) = self.shared.table.lock() {
            self.remove_locked(&mut table.routes, connection_id);
        }
    }

    fn lookup(&self, connection_id: &str) -> Option<Route> {
        Some(
            self.shared
                .table
                .lock()
                .ok()?
                .routes
                .get(connection_id)?
                .route
                .clone(),
        )
    }

    fn lookup_or_load(&self, id: &str) -> Result<Route, Miss> {
        let mut table = self.shared.table.lock().map_err(|_| Miss::Retry)?;
        if table.stopped {
            return Err(Miss::Final);
        }
        if let Some(registered) = table.routes.get(id) {
            return Ok(registered.route.clone());
        }
        let start = self.shared.clock.now();
        let load = if let Some(load) = table.loading.get(id) {
            load.clone()
        } else {
            let loader = self.loader.get().ok_or(Miss::Final)?;
            table.failed.retain(|_, (until, _)| *until > start);
            if let Some((_, miss)) = table.failed.get(id) {
                return Err(*miss);
            }
            if table.loading.len() >= MAX_LOADS {
                return Err(Miss::Retry);
            }
            let load = Arc::new(Load::new());
            table.loading.insert(id.to_owned(), load.clone());
            drop(table);
            self.start_load(id, loader.clone(), load.clone());
            table = self.shared.table.lock().map_err(|_| Miss::Retry)?;
            load
        };
        let deadline = start + LOAD_WAIT;
        loop {
            if table.stopped {
                return Err(Miss::Final);
            }
            let remaining = deadline.saturating_duration_since(self.shared.clock.now());
            if remaining.is_zero() {
                return Err(Miss::Retry);
            }
            if let Some(result) = load.get() {
                (*result)?;
                return table
                    .routes
                    .get(id)
                    .map(|registered| registered.route.clone())
                    .ok_or(Miss::Final);
            }
            (table, _) = self
                .shared
                .changed
                .wait_timeout(table, remaining)
                .map_err(|_| Miss::Retry)?;
        }
    }

    fn start_load(&self, id: &str, loader: Arc<Loader>, load: Arc<Load>) {
        let shared = self.shared.clone();
        let connection_id = id.to_owned();
        let worker_load = load.clone();
        let worker = std::thread::Builder::new()
            .name("plexus-connection-load".into())
            .spawn(move || {
                let result = if shared.table.lock().is_ok_and(|table| !table.stopped) {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        loader(&connection_id)
                    }))
                    .unwrap_or_else(|_| {
                        Err(CatalogError::Store("connection loader panicked".into()))
                    })
                } else {
                    Err(CatalogError::ConnectionNotRoutable)
                };
                shared.finish_load(&connection_id, &worker_load, result);
            });
        if let Err(error) = worker {
            self.shared
                .finish_load(id, &load, Err(CatalogError::Store(error.to_string())));
        }
    }

    /// Only catalog loading publishes a route. The status and owner are read
    /// again under the table lock so a stale load can't undo a removal.
    pub(crate) fn register_checked(
        &self,
        store: &PlexusStore,
        principal: &str,
        loaded: &ConnectionRecord,
        revision: &str,
        way: Way,
        require_live: bool,
    ) -> Result<(), CatalogError> {
        let connection_id = &loaded.connection_id;
        let mut table = self.shared.table.lock().map_err(|_| {
            CatalogError::Store("transport registration lock is unavailable".into())
        })?;
        if table.stopped {
            return Err(CatalogError::ConnectionNotRoutable);
        }
        let checked = store
            .route_registration(principal, connection_id)?
            .ok_or(CatalogError::ConnectionNotRoutable)?;
        let current = checked.connection;
        if matches!(current.status.as_str(), "disabled" | "revoked")
            || (require_live && !matches!(current.status.as_str(), "active" | "degraded"))
        {
            return Err(CatalogError::ConnectionNotRoutable);
        }
        if let Some(other) = checked.other_owner {
            self.remove_locked(&mut table.routes, connection_id);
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
        if checked.manifest_hash.as_deref() != Some(revision)
            || current.app_key != loaded.app_key
            || current.instance_url != loaded.instance_url
            || (way.kind() != Kind::Local && current.generation != loaded.generation)
        {
            return Err(CatalogError::Superseded);
        }
        table.failed.remove(connection_id);
        self.set(&mut table.routes, current, way);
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

impl Shared {
    fn finish_load(&self, id: &str, load: &Load, result: Result<(), CatalogError>) {
        let pause = !matches!(&result, Err(CatalogError::Superseded));
        let result = match result {
            Ok(()) => Ok(()),
            Err(CatalogError::ConnectionNotRoutable) => Err(Miss::Final),
            Err(CatalogError::Superseded) => Err(Miss::Retry),
            Err(error) => {
                tracing::warn!(
                    target: "catalog",
                    connection_id = %id,
                    %error,
                    "connection could not be loaded for dispatch"
                );
                Err(Miss::Retry)
            }
        };
        if let Ok(mut table) = self.table.lock() {
            if let Err(miss) = result {
                if pause && !table.stopped && !table.routes.contains_key(id) {
                    table
                        .failed
                        .insert(id.to_owned(), (self.clock.now() + FAILED_LOAD_PAUSE, miss));
                }
            }
            let _ = load.set(result);
            table.loading.remove(id);
            self.changed.notify_all();
        }
    }
}

impl Transport for ConnectionRoutes {
    fn dispatch_assigned_mail(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
        before_send: &mut BeforeSend<'_>,
    ) -> Result<
        crate::governance::assigned_mail::AssignedMailReply,
        crate::governance::assigned_mail::AssignedMailRefusal,
    > {
        use crate::governance::assigned_mail::AssignedMailRefusal;

        let route = self
            .lookup_or_load(&request.connection_id)
            .map_err(|_| AssignedMailRefusal::Temporary)?;
        if !matches!(route.kind, Kind::McpRemote) {
            return Err(AssignedMailRefusal::PermissionMissing);
        }
        self.mcp
            .dispatch_assigned_mail(request, credential, &mut || {
                before_send() && route.current.load(Ordering::Acquire)
            })
    }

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
        let route = match self.lookup_or_load(&request.connection_id) {
            Ok(route) => route,
            Err(Miss::Final) => return not_registered(),
            Err(Miss::Retry) => {
                return not_now(
                    "Service Connections couldn't load this connection. Nothing was sent. Try again in a minute.",
                )
            }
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
        let id = request.connection_id.clone();
        let mut replaced = false;
        let response =
            transport.dispatch_after_check(request, credential, github_facade, &mut || {
                if !before_send() {
                    return false;
                }
                replaced = !route.current.load(Ordering::Acquire);
                !replaced
            });
        if !replaced {
            response
        } else if self.knows(&id) {
            not_now("This connection changed while the call waited. Nothing was sent. Try again.")
        } else {
            not_registered()
        }
    }
}

fn not_registered() -> TransportResponse {
    TransportResponse {
        error_message: Some("This connection can't take calls. Nothing was sent.".into()),
        ..TransportResponse::vendor_error("connection_not_registered").not_sent()
    }
}

fn not_now(message: &str) -> TransportResponse {
    TransportResponse {
        retryability: Retryability::AutoRetryable,
        error_message: Some(message.into()),
        ..not_registered()
    }
}

#[cfg(test)]
mod tests;
