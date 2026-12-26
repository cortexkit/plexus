//! Catalog discovery, reconciliation, and risk-scaled freshness checks.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::connect_problem::ConnectProblem;
use crate::connection_routes::{ConnectionRoutes, Way};
use crate::credentials::{
    ConnectionCredentialBinding, CredentialError, CredentialSource, TransientCredentialError,
};
use crate::governance::Severity;
use crate::jcs::jcs_sha256;
use crate::manifest::{AppManifest, AuthMode, Risk, Tools, TransportKind};
use crate::mcp_remote::{
    DiscoveredAction, McpConnection, McpRemoteConfig, McpRemoteError, McpRemoteTransport,
};
use crate::mcp_route::{
    LocalServerSettings, McpRouteConnection, McpRoutePeer, McpRouteTransport, RouteDiscoveryError,
    ServerEntryError,
};
use crate::rest_api::{RestConnection, RestTransport};
use crate::storage::catalog_plugins::{LocalServer, LocalServerRecord};
use crate::storage::service_tool_lists::{ListAccess, ListRead, PersonSignIn};
use crate::storage::{CatalogAction, CatalogActionInput, PlexusStore, ServerObservation};
use crate::ResolvedCredential;
use cortexkit_store::StoreError;

/// Classify an action against the reviewed manifest, not an unreviewed catalog row.
/// Missing or invalid authority is treated as facade-only so an ordinary invoke
/// cannot bypass the facade when classification fails.
///
/// A manifest that takes its tool list from the server names only its
/// exceptions in `actions_baseline`, so a tool absent there is an ordinary
/// server-listed tool, not an unreviewed one. Facade-only actions are GitHub
/// REST actions, which such a manifest cannot declare.
pub fn facade_only_from_stored_manifest(store: &PlexusStore, action: &CatalogAction) -> bool {
    let Ok(Some(connection)) = store.connection(&action.principal, &action.connection_id) else {
        return true;
    };
    let Ok(Some(Ok(manifest))) = store.validated_manifest(&connection.app_key, || Ok(false)) else {
        return true;
    };
    match manifest
        .actions_baseline
        .iter()
        .find(|declared| declared.name == action.name)
    {
        Some(declared) => declared.facade_only,
        None => manifest.tools != Some(crate::manifest::Tools::FromServer),
    }
}

/// Whether this call performed successful catalog discovery or used an existing observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    AlreadyFresh,
    Refreshed,
}

const DEFAULT_CATALOG_TTL: Duration = Duration::from_secs(crate::manifest::DEFAULT_CATALOG_TTL_S);
const S3_WRITE_CEILING: Duration = Duration::from_secs(60 * 60);
/// How a server's tool listing is named while it is on the wire, in place of
/// an action name, when shutdown reports what the scheduler is waiting on.
const DISCOVERY_CALL: &str = "catalog discovery";
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    Transport(McpRemoteError),
    /// A store read or write failed. The payload is the rendered cause (the
    /// store error's text, or which row was missing), so a log line can say
    /// WHAT failed rather than only that something did. Store errors describe
    /// tables, columns and SQL failures, and binding decryption reports fixed
    /// strings, so no credential byte can reach this text.
    Store(String),
    /// The connection is absent, inactive or stopping and cannot take calls.
    ConnectionNotRoutable,
    StaleWrite,
    /// A vendor answered discovery successfully while serving NO tools, and the
    /// connection already knows of some. Treated as a failed observation rather
    /// than as a vendor that removed everything.
    EmptyDiscovery,
    /// The connection got another sign-in, credential or address while its
    /// tools were read, so the answer was ignored. It says nothing about the
    /// connection as it is now, neither that it works nor that it fails.
    Superseded,
    /// The connection's transport kind is not yet wired into this code path.
    TransportUnavailable {
        kind: String,
    },
    Credential,
    /// The vault says that the person has to sign in again.
    CredentialAuthRequired,
    /// The sign-in is kept on another of the person's computers, which can't be
    /// reached. The connection is marked with it.
    CredentialHomeUnreachable,
    Manifest,
    /// A local server's adapter entry or its program could not be used. The
    /// text names the adapter's refusal code or the route failure, never a
    /// settings value.
    LocalServer(String),
}

impl CatalogError {
    /// The pause that the service asked for while its tools were read, zero if
    /// it named no time. It says nothing against the connection, so the
    /// connection isn't marked as failing.
    pub fn pause(&self) -> Option<Duration> {
        match self {
            Self::Transport(error) => error.pause(),
            _ => None,
        }
    }
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The cause is carried in the variant and must reach the
            // message. Without it every TRANSPORT failure rendered as the
            // same fixed string -- a connect failure and a rejected
            // credential were indistinguishable -- so a reader had to
            // re-probe the vendor by hand to learn which had happened. The
            // sibling variants below already name their own causes; this one
            // was discarding a cause it was holding.
            Self::Transport(error) => write!(formatter, "MCP catalog refresh failed: {error}"),
            Self::Store(cause) => write!(formatter, "catalog store operation failed: {cause}"),
            Self::ConnectionNotRoutable => formatter.write_str("connection is not routable"),
            Self::StaleWrite => formatter.write_str("catalog is stale and writes are blocked"),
            Self::EmptyDiscovery => formatter.write_str(
                "vendor served no tools while the connection has active actions; \
                 refusing to disable them on one empty observation",
            ),
            Self::Superseded => formatter
                .write_str("the connection's sign-in or address changed while its tools were read"),
            Self::TransportUnavailable { kind } => {
                write!(formatter, "transport kind '{kind}' is not available")
            }
            Self::Credential => formatter.write_str("credential could not be resolved for catalog"),
            Self::CredentialAuthRequired => {
                formatter.write_str("the credential needs a new sign-in")
            }
            Self::CredentialHomeUnreachable => formatter
                .write_str("the sign-in is kept on another computer, which can't be reached"),
            Self::Manifest => formatter.write_str("connection manifest is missing or invalid"),
            Self::LocalServer(cause) => {
                write!(formatter, "local MCP server refresh failed: {cause}")
            }
        }
    }
}

impl std::error::Error for CatalogError {}

/// A connection resolved by `prepare_connection`, typed by transport kind so
/// each caller can only drive the machinery that matches it.
pub enum PreparedConnection {
    Mcp(McpConnection),
    Rest(RestConnection),
    /// A local server reached through the stdio adapter's route.
    Route(McpRouteConnection),
}

/// The route transport to the local MCP adapter, shared by discovery and
/// dispatch.
pub type LocalMcpTransport = McpRouteTransport<dyn McpRoutePeer>;

/// What one read of a local server's adapter entry found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEntryCheck {
    /// The entry is the one recorded on the connection.
    Unchanged,
    /// The entry changed and every tool was held again.
    Changed,
}

/// Why a local server's program could not be used, as the connection's
/// overview row shows it.
fn local_start_error(
    code: &str,
    detail: Option<&serde_json::Value>,
) -> Option<(&'static str, Option<String>)> {
    match code {
        "spawn_failed" => {
            let detail = detail?;
            if detail.get("cause").and_then(serde_json::Value::as_str)
                == Some("credential_resolution")
            {
                let env_var = detail
                    .get("env_var")
                    .and_then(serde_json::Value::as_str)
                    .filter(|name| valid_env_name(name))
                    .map(str::to_owned);
                Some(("credential_unavailable", env_var))
            } else {
                Some(("start_failed", None))
            }
        }
        "initialize_failed" => Some(("start_failed", None)),
        "server_disabled" => Some(("server_disabled", None)),
        "server_unknown" => Some(("server_not_configured", None)),
        _ => None,
    }
}

/// An environment variable name the overview may show: a portable shell
/// name of at most 128 bytes. Anything else is dropped rather than echoed.
fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    (1..=128).contains(&name.len())
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Read the adapter's entry for a local connection and record it. A changed
/// digest holds every tool again. When the entry cannot be read or matched,
/// the connection is marked degraded (with `server_not_configured` when the
/// entry is gone) and the error says why; the caller must not use the
/// connection until a later read succeeds.
pub fn check_local_server_entry(
    store: &PlexusStore,
    route: &LocalMcpTransport,
    principal: &str,
    connection_id: &str,
) -> Result<LocalEntryCheck, CatalogError> {
    check_local_server_entry_inner(store, route, principal, connection_id, None, false)
}

fn check_local_server_entry_inner(
    store: &PlexusStore,
    route: &LocalMcpTransport,
    principal: &str,
    connection_id: &str,
    expected_server: Option<&str>,
    discovery: bool,
) -> Result<LocalEntryCheck, CatalogError> {
    let recorded = match store.local_server(principal, connection_id)? {
        LocalServer::Record(recorded) => recorded,
        LocalServer::NotLocal => return Err(CatalogError::Manifest),
        LocalServer::Unreadable => {
            mark_refresh_failed(store, principal, connection_id, None, None, None);
            return Err(CatalogError::LocalServer("record_unreadable".into()));
        }
    };
    if expected_server.is_some_and(|server| server != recorded.server) {
        return Err(CatalogError::Manifest);
    }
    let address = discovery.then(|| recorded.tool_listing_address());
    let fail = |start_error| {
        mark_refresh_failed(
            store,
            principal,
            connection_id,
            address.as_deref(),
            start_error,
            None,
        );
    };
    let settings = match route.server_settings(&recorded.server) {
        Ok(settings) => settings,
        Err(ServerEntryError::NotConfigured) => {
            fail(Some(("server_not_configured", None)));
            return Err(CatalogError::LocalServer("server_not_configured".into()));
        }
        Err(ServerEntryError::Unavailable) => {
            fail(None);
            return Err(CatalogError::LocalServer("adapter_unavailable".into()));
        }
        Err(ServerEntryError::Protocol(reason)) => {
            tracing::warn!(
                target: "catalog",
                %connection_id,
                error = %reason,
                "local MCP adapter entry is invalid"
            );
            fail(None);
            return Err(CatalogError::LocalServer("adapter_protocol_error".into()));
        }
    };
    record_local_server_entry(store, principal, connection_id, &settings)
}

/// Record an entry that was just read for a local connection. A changed digest
/// holds every tool again.
pub fn record_local_server_entry(
    store: &PlexusStore,
    principal: &str,
    connection_id: &str,
    settings: &LocalServerSettings,
) -> Result<LocalEntryCheck, CatalogError> {
    match store.observe_local_server_entry(principal, connection_id, settings)? {
        crate::storage::catalog_plugins::LocalEntryObservation::Missing => {
            Err(CatalogError::Manifest)
        }
        crate::storage::catalog_plugins::LocalEntryObservation::Unchanged => {
            Ok(LocalEntryCheck::Unchanged)
        }
        crate::storage::catalog_plugins::LocalEntryObservation::Changed => {
            tracing::info!(
                target: "catalog",
                %connection_id,
                "local MCP server settings changed; its tools are held for review"
            );
            Ok(LocalEntryCheck::Changed)
        }
        crate::storage::catalog_plugins::LocalEntryObservation::Restored => {
            tracing::info!(
                target: "catalog",
                %connection_id,
                "local MCP server settings are the reviewed ones again; the tools held for the change are active"
            );
            Ok(LocalEntryCheck::Changed)
        }
    }
}

fn mark_refresh_failed(
    store: &PlexusStore,
    principal: &str,
    connection_id: &str,
    listing_address: Option<&str>,
    start_error: Option<(&str, Option<&str>)>,
    problem: Option<ConnectProblem>,
) {
    mark_reading_failed(
        store,
        principal,
        connection_id,
        listing_address,
        None,
        start_error,
        problem,
    );
}

/// [`mark_refresh_failed`] for a reading that began with `access`. Returns
/// whether the failure is about the connection as it is now; only then it was
/// marked.
fn mark_reading_failed(
    store: &PlexusStore,
    principal: &str,
    connection_id: &str,
    listing_address: Option<&str>,
    access: Option<&ListAccess>,
    start_error: Option<(&str, Option<&str>)>,
    problem: Option<ConnectProblem>,
) -> bool {
    let mut health = serde_json::json!({"reason": "catalog_refresh_failed"});
    if let Some(problem) = problem {
        health["problem"] = serde_json::json!(problem.code());
    }
    if let Some((code, env_var)) = start_error {
        health["start_error"] = serde_json::json!(code);
        if let Some(name) = env_var {
            health["env_var"] = serde_json::json!(name);
        }
    }
    let marked =
        store.mark_tool_listing_failed(principal, connection_id, listing_address, access, &health);
    marked.unwrap_or_else(|error| {
        tracing::warn!(
            target: "catalog",
            %principal,
            %connection_id,
            %error,
            "mark degraded health failed"
        );
        true
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogRefreshPolicy {
    pub ttl: Duration,
}

impl Default for CatalogRefreshPolicy {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_CATALOG_TTL,
        }
    }
}

type ConnectionRefreshGates =
    std::sync::Mutex<HashMap<(String, String), std::sync::Weak<std::sync::Mutex<()>>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadFor {
    Registration,
    Discovery,
    Dispatch,
}

/// Store-backed reconciler for the MCP action catalog. It is intentionally
/// separate from governance: governance still owns every authorization gate,
/// while this type owns only observation freshness and catalog rows.
pub struct CatalogReconciler {
    store: Arc<PlexusStore>,
    routes: Arc<ConnectionRoutes>,
    refresh_gates: ConnectionRefreshGates,
    policy: CatalogRefreshPolicy,
    #[cfg(any(test, feature = "test-support"))]
    endpoint_overrides: std::sync::Mutex<HashMap<(String, String), String>>,
}

impl CatalogReconciler {
    pub fn new(
        store: Arc<PlexusStore>,
        transport: Arc<McpRemoteTransport>,
        policy: CatalogRefreshPolicy,
    ) -> Self {
        Self::with_routes(
            store,
            Arc::new(ConnectionRoutes::new(transport, Arc::default(), None)),
            policy,
        )
    }

    pub fn with_routes(
        store: Arc<PlexusStore>,
        routes: Arc<ConnectionRoutes>,
        policy: CatalogRefreshPolicy,
    ) -> Self {
        Self {
            store,
            routes,
            refresh_gates: std::sync::Mutex::new(HashMap::new()),
            policy,
            #[cfg(any(test, feature = "test-support"))]
            endpoint_overrides: Default::default(),
        }
    }

    /// Use the same catalog loader for boot registration and for a dispatch
    /// that finds no route. The engine can keep the routes without keeping the
    /// reconciler alive through this callback.
    pub fn enable_loading_on_miss(self: &Arc<Self>) {
        let reconciler = Arc::downgrade(self);
        self.routes.set_loader(move |connection_id| {
            let reconciler = reconciler
                .upgrade()
                .ok_or(CatalogError::ConnectionNotRoutable)?;
            let owner = reconciler
                .store
                .live_transport_owner(connection_id)?
                .ok_or(CatalogError::ConnectionNotRoutable)?;
            let loaded = reconciler
                .load_connection_inner(&owner, connection_id, None, LoadFor::Dispatch)
                .map(|_| ());
            // A revocation during an adapter read can make that read fail
            // before registration reaches its final status check.
            if loaded.is_err()
                && !reconciler
                    .store
                    .connection(&owner, connection_id)?
                    .is_some_and(|row| matches!(row.status.as_str(), "active" | "degraded"))
            {
                return Err(CatalogError::ConnectionNotRoutable);
            }
            loaded
        });
    }

    /// Share the REST transport that also serves dispatch, so a connection
    /// registered here for discovery carries its config into dispatch. MCP-only
    /// callers can leave the default in place.
    pub fn with_rest_transport(mut self, rest_transport: Arc<RestTransport>) -> Self {
        self.routes = Arc::new(ConnectionRoutes::new(
            self.routes.mcp.clone(),
            rest_transport,
            self.routes.local.clone(),
        ));
        self
    }

    /// Share the local MCP adapter's route transport, so added local servers
    /// can be discovered and registered for dispatch. Without it their
    /// connections report the `mcp_stdio` transport as unavailable.
    pub fn with_route_transport(mut self, route_transport: Arc<LocalMcpTransport>) -> Self {
        self.routes = Arc::new(ConnectionRoutes::new(
            self.routes.mcp.clone(),
            self.routes.rest.clone(),
            Some(route_transport),
        ));
        self
    }

    #[cfg(test)]
    fn rest_transport(&self) -> &Arc<RestTransport> {
        &self.routes.rest
    }

    /// Refresh at connect, health-probe, listChanged, or an explicit request.
    pub fn refresh(
        &self,
        principal: &str,
        connection: &McpConnection,
        manifest: &AppManifest,
        credential: &ResolvedCredential,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        self.refresh_read(principal, connection, manifest, credential, None)
    }

    fn refresh_read(
        &self,
        principal: &str,
        connection: &McpConnection,
        manifest: &AppManifest,
        credential: &ResolvedCredential,
        read: Option<&ListRead<'_>>,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        let address =
            (manifest.tools == Some(Tools::FromServer)).then_some(manifest.transport.url.as_str());
        let fail = |error, problem| {
            let counts = mark_reading_failed(
                &self.store,
                principal,
                &connection.connection_id,
                address,
                read.map(|read| read.access),
                None,
                problem,
            );
            Err(if counts {
                error
            } else {
                CatalogError::Superseded
            })
        };
        let listed = {
            let _watched =
                crate::poller::enter_watched_call(&connection.connection_id, DISCOVERY_CALL);
            self.routes.mcp.discover(connection, credential)
        };
        let discovered = match listed {
            Ok(discovered) => discovered,
            Err(error) if error.pause().is_some() => return Err(CatalogError::Transport(error)),
            Err(error) => {
                let problem = match &error {
                    McpRemoteError::NoConnection(problem) => Some(*problem),
                    _ => None,
                };
                return fail(CatalogError::Transport(error), problem);
            }
        };
        if let Err(error) = self.reconcile_actions_held(
            principal,
            &connection.connection_id,
            manifest,
            &discovered,
            None,
            read,
        ) {
            return fail(error, None);
        }
        // Clear a previous refresh failure now that one has succeeded.
        //
        // Without this, `mark_degraded` is a one-way door: nothing else in the
        // system writes the status back, so a single transient vendor failure
        // left a connection degraded permanently. The call is a no-op unless
        // the row is currently `degraded`, so a healthy connection is untouched
        // and an operator-revoked one is not resurrected by a lucky probe.
        if address.is_none() {
            self.clear_recovery_health(principal, &connection.connection_id);
        }
        Ok(discovered)
    }

    /// Resolve the connection manifest, register its endpoint on the transport
    /// matching its kind (MCP or REST) when supported, and run connect-time
    /// discovery. Keep the raw credential handle within this crate.
    pub fn discover_for_connection(
        &self,
        principal: &str,
        connection_id: &str,
        credential_source: &dyn CredentialSource,
        endpoint_override: Option<&str>,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        self.discover_with_sign_in(
            principal,
            connection_id,
            credential_source,
            endpoint_override,
            None,
        )
    }

    /// Read a plugin's tools again because the person signed in anew. `sign_in`
    /// is that sign-in as the vault lists it.
    pub fn discover_after_sign_in(
        &self,
        connection_id: &str,
        credential_source: &dyn CredentialSource,
        sign_in: &PersonSignIn,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        self.discover_with_sign_in(
            crate::storage::catalog_plugins::OWNER,
            connection_id,
            credential_source,
            None,
            Some(sign_in),
        )
    }

    /// `new_sign_in` is one that the store hasn't seen yet. Without it the
    /// list belongs to the one that the store knows.
    fn discover_with_sign_in(
        &self,
        principal: &str,
        connection_id: &str,
        credential_source: &dyn CredentialSource,
        endpoint_override: Option<&str>,
        new_sign_in: Option<&PersonSignIn>,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        // Taken before the credential is resolved, so an answer never counts
        // for a sign-in that arrived while the list was read.
        let access = self.store.list_access(principal, connection_id)?;
        let (manifest, prepared, credential, binding) = self.prepare_connection(
            principal,
            connection_id,
            credential_source,
            endpoint_override,
            &access,
        )?;
        let read = ListRead {
            access: &access,
            sign_in: new_sign_in.or(access.sign_in.as_ref()).filter(|sign_in| {
                matches!(&binding, Some(ConnectionCredentialBinding::Reference(id))
                    if *id == sign_in.credential_id)
            }),
        };
        let outcome = self.refresh_prepared(principal, &prepared, &manifest, &credential, &read);
        if matches!(
            &outcome,
            Err(CatalogError::Transport(McpRemoteError::AuthRejected))
        ) {
            if let Some(binding) = binding {
                if self
                    .store
                    .is_catalog_plugin_connection(principal, connection_id, &manifest.key)
                    .unwrap_or(false)
                    || self
                        .store
                        .is_github_key_connection(principal, connection_id)
                        .unwrap_or(false)
                {
                    // Report against the exact record used for discovery, not
                    // a binding that may have changed during the vendor call.
                    binding.report_auth_failure(credential_source);
                }
            }
        }
        outcome
    }

    /// Re-register every stored connection's endpoint on its transport, with no
    /// vendor contact and no credential resolution.
    ///
    /// TRANSPORT CONFIG IS IN-MEMORY PROCESS STATE. It is populated as a side
    /// effect of connect-time discovery and of health probes, so after a restart
    /// the map is EMPTY while the store still holds every connection. A poll in
    /// that window falls back to the default config, whose endpoint is the empty
    /// string, and the MCP transport refuses it as a configuration error --
    /// reported as `mcp_transport_error`, NotSent.
    ///
    /// It self-heals when the supervisor's first health probe re-registers
    /// everything, roughly 30s after boot. The scheduler does not wait that long:
    /// its first pass runs within a second of start, and because the cadence is
    /// stamped BEFORE dispatch, every subscription that fails this way waits a
    /// full cadence before retrying. After a restart, every due subscription can
    /// lose its first poll this way and wait a full cadence for the next one.
    ///
    /// Deliberately does NOT resolve credentials or contact the vendor. Those
    /// belong to discovery, they can block on a locked vault or a slow endpoint,
    /// and making boot depend on either would trade a bounded delay for an
    /// unbounded one. Registration needs only the stored connection and its
    /// reviewed manifest.
    ///
    /// Failures are skipped rather than propagated: one unreadable manifest must
    /// not stop the remaining connections from being registered, and anything
    /// missed here is still repaired by the health probe that covers this today.
    pub fn register_transports(&self, principal: &str) -> usize {
        let connections = match self.store.list_connections(principal) {
            Ok(connections) => connections,
            Err(_) => {
                tracing::warn!(
                    target: "catalog",
                    "transport registration skipped: connection store read failed"
                );
                return 0;
            }
        };
        let mut registered = 0;
        for summary in connections {
            // Only active or degraded connections are routable. Pending and
            // revoked connections, and any other status, stay unregistered.
            if summary.status != "active" && summary.status != "degraded" {
                continue;
            }
            match self.load_connection(principal, &summary.connection_id, None) {
                Ok(_) => registered += 1,
                Err(error) => {
                    tracing::warn!(
                        target: "catalog",
                        %principal,
                        connection_id = %summary.connection_id,
                        %error,
                        "transport registration skipped"
                    )
                }
            }
        }
        registered
    }

    /// Register one connection's endpoint on its transport from the stored
    /// row and its reviewed manifest, with no vendor contact and no
    /// credential resolution. This is the per-connection form of
    /// [`Self::register_transports`]: a handle import commits a new
    /// connection at runtime without running discovery, so without this the
    /// router has no REST config for it until a restart or health probe
    /// re-registers it. Failures propagate so the caller can log the
    /// connection id and keep the committed import.
    pub fn register_connection_transport(
        &self,
        principal: &str,
        connection_id: &str,
        endpoint_override: Option<&str>,
    ) -> Result<(), CatalogError> {
        self.load_connection(principal, connection_id, endpoint_override)
            .map(|_| ())
    }

    /// Health-probe refresh for one stored connection.
    pub fn health_probe_connection(
        &self,
        principal: &str,
        connection_id: &str,
        credential_source: &dyn CredentialSource,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        if self
            .store
            .is_github_handle_connection(principal, connection_id)?
        {
            return self.health_probe_handle_connection(principal, connection_id);
        }
        self.discover_for_connection(principal, connection_id, credential_source, None)
    }

    /// Health probe for a connection created by a GitHub handle import.
    ///
    /// Two steps of the ordinary probe do not apply to these connections, so
    /// they are skipped rather than attempted and failed:
    ///
    /// - Credential resolution. A handle connection has no stored credential
    ///   binding: its installation token comes from the App vault through the
    ///   handle credential provider, per request, at dispatch. REST catalog
    ///   refresh never uses a credential anyway (`refresh_rest` builds the
    ///   catalog from the manifest), so resolving one here would only fetch a
    ///   token every probe to throw it away.
    /// - Catalog reconcile. For a REST connector the reviewed manifest is the
    ///   catalog and there is no vendor discovery to reconcile against.
    ///   Manifest ingest updates reviewed policy and adds newly declared actions
    ///   to existing handle connections, preserving operator decisions (status,
    ///   quarantine, schema pin) as they are; reconciling here every probe
    ///   would add a second writer that can change those rows.
    ///
    /// What remains is what the probe is for on these connections: the stored
    /// row and its manifest must load, the REST transport config is registered
    /// again (transport config is in-memory and the probe is what repairs it),
    /// and success clears `degraded` through the same guarded store update as
    /// `refresh_rest`, so that recovery path keeps
    /// working. A failure here never marks the connection degraded. Returns no
    /// actions because no discovery ran.
    fn health_probe_handle_connection(
        &self,
        principal: &str,
        connection_id: &str,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        let (_manifest, _prepared) = self.load_connection(principal, connection_id, None)?;
        self.clear_recovery_health(principal, connection_id);
        Ok(Vec::new())
    }

    /// Check that the stored connection and action are fresh enough for a
    /// write, using the action's risk level to determine the required freshness.
    /// The risk is the stored one, so a tool that was a read when the list was
    /// last read counts as fresh, even if the service has changed it since.
    pub fn ensure_fresh_for_action(
        &self,
        principal: &str,
        connection_id: &str,
        action: &str,
        credential_source: &dyn CredentialSource,
    ) -> Result<Freshness, CatalogError> {
        let action_row = self
            .store
            .catalog_action(principal, connection_id, action)
            .map_err(CatalogError::from)?
            .ok_or_else(|| CatalogError::Store(format!("catalog action {action} not found")))?;
        if action_row.risk != "write" && action_row.risk != "destructive" {
            return Ok(Freshness::AlreadyFresh);
        }
        let severity = severity_from_action(&action_row.risk, &action_row.severity);
        let (manifest, _prepared) = self.load_connection(principal, connection_id, None)?;
        self.ensure_fresh_with(principal, connection_id, &manifest, severity, || {
            self.discover_for_connection(principal, connection_id, credential_source, None)
        })
    }

    fn prepare_connection(
        &self,
        principal: &str,
        connection_id: &str,
        credential_source: &dyn CredentialSource,
        endpoint_override: Option<&str>,
        access: &ListAccess,
    ) -> Result<
        (
            Arc<AppManifest>,
            PreparedConnection,
            ResolvedCredential,
            Option<ConnectionCredentialBinding>,
        ),
        CatalogError,
    > {
        let (manifest, prepared) = self.load_connection_inner(
            principal,
            connection_id,
            endpoint_override,
            LoadFor::Discovery,
        )?;
        // Whether a credential is required is decided by the REVIEWED MANIFEST,
        // never inferred just from a missing binding. Only auth.mode = none or
        // optional_api_key permits an anonymous request. A bound optional key
        // must still resolve; its failure never falls back to anonymous access.
        if matches!(manifest.auth.mode, AuthMode::None)
            || (manifest.auth.mode == AuthMode::OptionalApiKey
                && !self
                    .store
                    .connection(principal, connection_id)?
                    .ok_or(CatalogError::Credential)?
                    .has_credential_binding)
        {
            return Ok((manifest, prepared, ResolvedCredential::anonymous(), None));
        }
        let handle = self
            .store
            .connection_credential_binding(principal, connection_id)
            .map_err(CatalogError::from)?
            .ok_or(CatalogError::Credential)?;
        let credential = handle.resolve(credential_source).map_err(|error| {
            tracing::warn!(
                target: "catalog",
                %principal,
                %connection_id,
                code = error.class(),
                "catalog credential resolution failed"
            );
            match error {
                CredentialError::AuthRequired => CatalogError::CredentialAuthRequired,
                CredentialError::Transient(TransientCredentialError::HomeUnreachable) => {
                    // Calls fail for the same reason, for as long as the other
                    // computer is off. No other failure to get a credential
                    // says anything about the connection.
                    let address = (manifest.tools == Some(Tools::FromServer))
                        .then_some(manifest.transport.url.as_str());
                    let counts = mark_reading_failed(
                        &self.store,
                        principal,
                        connection_id,
                        address,
                        Some(access),
                        None,
                        Some(ConnectProblem::SignInElsewhere),
                    );
                    if counts {
                        CatalogError::CredentialHomeUnreachable
                    } else {
                        CatalogError::Superseded
                    }
                }
                _ => CatalogError::Credential,
            }
        })?;
        Ok((manifest, prepared, credential, Some(handle)))
    }

    /// Load the stored connection and its reviewed manifest, and register the
    /// connection on the transport matching the manifest's kind. Resolves no
    /// credential and contacts no vendor.
    fn load_connection(
        &self,
        principal: &str,
        connection_id: &str,
        endpoint_override: Option<&str>,
    ) -> Result<(Arc<AppManifest>, PreparedConnection), CatalogError> {
        self.load_connection_inner(
            principal,
            connection_id,
            endpoint_override,
            LoadFor::Registration,
        )
    }

    fn load_connection_inner(
        &self,
        principal: &str,
        connection_id: &str,
        endpoint_override: Option<&str>,
        load_for: LoadFor,
    ) -> Result<(Arc<AppManifest>, PreparedConnection), CatalogError> {
        #[cfg(not(any(test, feature = "test-support")))]
        if endpoint_override.is_some() {
            return Err(CatalogError::Manifest);
        }
        #[cfg(any(test, feature = "test-support"))]
        let endpoint = {
            let mut overrides = self
                .endpoint_overrides
                .lock()
                .map_err(|_| CatalogError::Manifest)?;
            let key = (principal.to_string(), connection_id.to_string());
            if let Some(endpoint) = endpoint_override {
                overrides.insert(key.clone(), endpoint.to_string());
            }
            overrides.get(&key).cloned()
        };
        #[cfg(any(test, feature = "test-support"))]
        let endpoint_override = endpoint.as_deref();
        let connection = self
            .store
            .connection(principal, connection_id)
            .map_err(CatalogError::from)?
            .ok_or(CatalogError::ConnectionNotRoutable)?;
        let require_live = load_for == LoadFor::Dispatch;
        if require_live && !matches!(connection.status.as_str(), "active" | "degraded") {
            return Err(CatalogError::ConnectionNotRoutable);
        }
        // Only a connection that records a local server's adapter entry may
        // carry the `mcp_stdio` transport; every other stored manifest is
        // held to the catalog rule that refuses it.
        let is_added_local = || {
            let server = self.store.local_server(principal, connection_id)?;
            Ok::<_, StoreError>(matches!(server, LocalServer::Record(_)))
        };
        let manifest = self
            .store
            .validated_manifest(&connection.app_key, is_added_local)
            .map_err(CatalogError::from)?
            .ok_or(CatalogError::Manifest)?
            .map_err(|error| {
                let class = match error {
                    crate::manifest::ManifestError::InvalidJson(_) => "invalid_json",
                    crate::manifest::ManifestError::InvalidField(_) => "invalid_field",
                };
                tracing::warn!(
                    target: "catalog",
                    %principal,
                    %connection_id,
                    app = %connection.app_key,
                    code = class,
                    "catalog manifest validation failed"
                );
                CatalogError::Manifest
            })?;
        let prepared = match manifest.transport.kind {
            TransportKind::McpRemote => {
                let mut mcp_connection = McpConnection::from_manifest(connection_id, &manifest);
                if let Some(endpoint) = endpoint_override {
                    mcp_connection.config = McpRemoteConfig::new(endpoint.to_string())
                        .with_bindings(manifest.credential_bindings.clone())
                        .with_app_key(manifest.key.clone());
                } else if self
                    .store
                    .is_cortexkit_catalog_connection(principal, connection_id, &manifest.key)
                    .map_err(CatalogError::from)?
                {
                    mcp_connection.config.use_catalog_approval_policy();
                }
                self.routes.register_checked(
                    &self.store,
                    principal,
                    &connection,
                    Way::McpRemote(mcp_connection.clone()),
                    require_live,
                )?;
                PreparedConnection::Mcp(mcp_connection)
            }
            TransportKind::RestApi => {
                let mut rest_connection = RestConnection::from_manifest(connection_id, &manifest);
                if manifest.transport.url_from_connection {
                    rest_connection.config.base_url = connection
                        .instance_url
                        .as_ref()
                        .ok_or(CatalogError::Manifest)?
                        .as_str()
                        .to_string();
                }
                if let Some(endpoint) = endpoint_override {
                    // Only the base URL moves to the override; the per-action
                    // HTTP shapes and credential bindings still come from the
                    // reviewed manifest.
                    rest_connection.config.base_url = endpoint.to_string();
                }
                self.routes.register_checked(
                    &self.store,
                    principal,
                    &connection,
                    Way::Rest(rest_connection.clone()),
                    require_live,
                )?;
                PreparedConnection::Rest(rest_connection)
            }
            TransportKind::McpStdio => {
                let Some(route) = self.routes.local.as_ref() else {
                    return Err(CatalogError::TransportUnavailable {
                        kind: crate::manifest::transport_kind_label(manifest.transport.kind)
                            .to_string(),
                    });
                };
                let route_connection =
                    McpRouteConnection::new(connection_id, manifest.transport.server.clone());
                // Calls reach the program only after a read of the adapter's
                // entry succeeds, at boot as at every discovery. Until then the
                // connection stays off the route, so its calls fail closed.
                if let Err(error) = check_local_server_entry_inner(
                    &self.store,
                    route,
                    principal,
                    connection_id,
                    Some(&route_connection.server),
                    load_for == LoadFor::Discovery,
                ) {
                    self.routes.remove(connection_id);
                    return Err(error);
                }
                self.routes.register_checked(
                    &self.store,
                    principal,
                    &connection,
                    Way::Local(route_connection.clone()),
                    require_live,
                )?;
                PreparedConnection::Route(route_connection)
            }
            _ => {
                return Err(CatalogError::TransportUnavailable {
                    kind: crate::manifest::transport_kind_label(manifest.transport.kind)
                        .to_string(),
                });
            }
        };
        Ok((manifest, prepared))
    }

    fn refresh_prepared(
        &self,
        principal: &str,
        prepared: &PreparedConnection,
        manifest: &AppManifest,
        credential: &ResolvedCredential,
        read: &ListRead<'_>,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        match prepared {
            PreparedConnection::Mcp(connection) => {
                self.refresh_read(principal, connection, manifest, credential, Some(read))
            }
            PreparedConnection::Rest(connection) => {
                self.refresh_rest(principal, connection, manifest)
            }
            PreparedConnection::Route(connection) => {
                self.refresh_local(principal, connection, manifest)
            }
        }
    }

    /// Local server discovery. Loading the connection already read and
    /// recorded the adapter's entry, holding the tools if it changed. Tools
    /// are listed through the adapter; when the entry is not the one the
    /// person reviewed, every listed tool is held, first-seen ones included,
    /// and the connection is marked `server_changed`. A refusal that says why
    /// the program did not start is kept on the connection for its overview
    /// row.
    fn refresh_local(
        &self,
        principal: &str,
        connection: &McpRouteConnection,
        manifest: &AppManifest,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        let id = &connection.connection_id;
        let route =
            self.routes
                .local
                .as_ref()
                .ok_or_else(|| CatalogError::TransportUnavailable {
                    kind: "mcp_stdio".into(),
                })?;
        let record = match self.store.local_server(principal, id)? {
            LocalServer::Record(record) => record,
            _ => return Err(CatalogError::Manifest),
        };
        let address = record.tool_listing_address();
        let fail = |start_error| {
            mark_refresh_failed(
                &self.store,
                principal,
                id,
                Some(&address),
                start_error,
                None,
            );
        };
        let listed = {
            let _watched = crate::poller::enter_watched_call(id, DISCOVERY_CALL);
            route.discover_with_refusal(id)
        };
        let discovered = match listed {
            Ok(discovered) => discovered,
            // The adapter checked `expect_digest` and its entry is not the
            // reviewed one: nothing was listed, so hold what is known.
            Err(RouteDiscoveryError::Refused { code, .. }) if code == "server_changed" => {
                if let Err(error) = self.store.hold_local_server_after_failed_listing(
                    principal,
                    id,
                    &address,
                    "server_changed",
                ) {
                    tracing::warn!(
                        target: "catalog",
                        %principal,
                        connection_id = %id,
                        %error,
                        "local server could not be held"
                    );
                }
                return Err(CatalogError::LocalServer(code));
            }
            Err(RouteDiscoveryError::Refused { code, detail }) => {
                let start_error = local_start_error(&code, detail.as_ref());
                fail(
                    start_error
                        .as_ref()
                        .map(|(code, var)| (*code, var.as_deref())),
                );
                return Err(CatalogError::LocalServer(code));
            }
            Err(RouteDiscoveryError::Route(error)) => {
                fail(None);
                return Err(CatalogError::LocalServer(format!("route {error:?}")));
            }
        };
        if let Err(error) =
            self.reconcile_actions_held(principal, id, manifest, &discovered, Some(&record), None)
        {
            fail(None);
            return Err(error);
        }
        if !record.reviewed() {
            return Err(CatalogError::LocalServer("server_changed".into()));
        }
        Ok(discovered)
    }

    /// REST discovery: synthesize the discovered-action list from the reviewed
    /// manifest instead of asking the vendor. A REST vendor has no `tools/list`
    /// surface, and this buys drift protection for free: a REST connector's
    /// catalog cannot drift from its manifest, because the manifest IS the
    /// catalog — there is no vendor-side surface to reconcile against.
    pub fn refresh_rest(
        &self,
        principal: &str,
        connection: &RestConnection,
        manifest: &AppManifest,
    ) -> Result<Vec<DiscoveredAction>, CatalogError> {
        let discovered = discovered_from_manifest(manifest);
        if let Err(error) =
            self.reconcile_actions(principal, &connection.connection_id, manifest, &discovered)
        {
            self.mark_degraded_id(principal, &connection.connection_id);
            return Err(error);
        }
        // Same recovery as the MCP path: a status set on failure that nothing
        // ever clears is a one-way door. Fixed at both call sites rather than
        // one, because a rule applied at N-1 of N sites is the shape that
        // leaves the surviving case to be discovered in production.
        self.clear_recovery_health(principal, &connection.connection_id);
        Ok(discovered)
    }

    fn ensure_fresh_with(
        &self,
        principal: &str,
        connection_id: &str,
        manifest: &AppManifest,
        severity: Severity,
        refresh: impl FnOnce() -> Result<Vec<DiscoveredAction>, CatalogError>,
    ) -> Result<Freshness, CatalogError> {
        let gate = {
            let mut gates = self
                .refresh_gates
                .lock()
                .map_err(|_| CatalogError::Store("catalog refresh map poisoned".into()))?;
            let key = (principal.to_owned(), connection_id.to_owned());
            if let Some(gate) = gates.get(&key).and_then(std::sync::Weak::upgrade) {
                gate
            } else {
                gates.retain(|_, gate| gate.strong_count() > 0);
                let gate = Arc::new(std::sync::Mutex::new(()));
                gates.insert(key, Arc::downgrade(&gate));
                gate
            }
        };
        // Age must be read after acquiring this connection's refresh gate: a
        // caller waiting for discovery must see the preceding caller's result.
        // The shared map is never held across credential or vendor I/O.
        let _guard = gate
            .lock()
            .map_err(|_| CatalogError::Store("catalog refresh gate poisoned".into()))?;
        let last_seen = self
            .store
            .catalog_last_seen_at(principal, connection_id)
            .map_err(CatalogError::from)?;
        let age = last_seen
            .and_then(|value| {
                let now = now_ms();
                u64::try_from(now.saturating_sub(value)).ok()
            })
            .map(Duration::from_millis)
            .unwrap_or(Duration::MAX);
        let bound = self.staleness_bound(manifest, severity);
        if age < bound {
            return Ok(Freshness::AlreadyFresh);
        }
        let access = self.store.list_access(principal, connection_id)?;
        match refresh() {
            Ok(_) => Ok(Freshness::Refreshed),
            // The reading has marked the connection with this reason already, and
            // the caller is told it instead of a stale catalog.
            Err(error @ CatalogError::CredentialHomeUnreachable) => Err(error),
            Err(error) => {
                tracing::warn!(
                    target: "catalog",
                    %principal,
                    %connection_id,
                    %error,
                    "catalog freshness refresh failed"
                );
                if error.pause().is_none() {
                    mark_reading_failed(
                        &self.store,
                        principal,
                        connection_id,
                        None,
                        Some(&access),
                        None,
                        None,
                    );
                }
                if error == CatalogError::CredentialAuthRequired {
                    return Err(error);
                }
                Err(CatalogError::StaleWrite)
            }
        }
    }

    pub fn reconcile(
        &self,
        principal: &str,
        connection: &McpConnection,
        manifest: &AppManifest,
        discovered: &[DiscoveredAction],
    ) -> Result<(), CatalogError> {
        self.reconcile_actions(principal, &connection.connection_id, manifest, discovered)
    }

    fn reconcile_actions(
        &self,
        principal: &str,
        connection_id: &str,
        manifest: &AppManifest,
        discovered: &[DiscoveredAction],
    ) -> Result<(), CatalogError> {
        self.reconcile_actions_held(principal, connection_id, manifest, discovered, None, None)
    }

    /// When a local entry differs from the one reviewed, hold every tool,
    /// including tools seen for the first time, which otherwise start active.
    /// `read` says with what a remote server was asked, and the store refuses
    /// a list of an earlier sign-in.
    fn reconcile_actions_held(
        &self,
        principal: &str,
        connection_id: &str,
        manifest: &AppManifest,
        discovered: &[DiscoveredAction],
        local: Option<&LocalServerRecord>,
        read: Option<&ListRead<'_>>,
    ) -> Result<(), CatalogError> {
        // A successful call that returned NO tools is a failed observation, not
        // a vendor that removed its entire surface.
        //
        // The sweep below disables every previously-known action absent from
        // `discovered`, and disabling cascades: reservations are invalidated
        // and every trigger subscription on the action is suspended. Only watches
        // of a tool that Plexus itself manages can resume automatically. An empty
        // list would take a working connector apart in response to what is
        // far more likely a vendor blip, a partial outage, or a credential that
        // yields an empty view than a real removal of everything.
        //
        // Guarded only when the connection already HAS actions, so a genuinely
        // empty first discovery can complete without removing anything.
        //
        // `compare` in crates/plexus-conformance/src/drift.rs refuses the same
        // shape for the same reason. That check only reports; this one writes
        // to the store, so the rule matters more here.
        if discovered.is_empty() {
            let existing = self
                .store
                .list_catalog_actions_all(principal, connection_id)
                .map_err(CatalogError::from)?;
            if existing.iter().any(|action| action.status != "disabled") {
                return Err(CatalogError::EmptyDiscovery);
            }
        }

        let baseline: HashMap<_, _> = manifest
            .actions_baseline
            .iter()
            .map(|action| (action.name.as_str(), action))
            .collect();
        if manifest.tools == Some(Tools::FromServer) {
            let hold_all = local.is_some_and(|record| !record.reviewed());
            let local_address = local.map(LocalServerRecord::tool_listing_address);
            let address = local_address.as_deref().unwrap_or(&manifest.transport.url);
            let only_tightens = self
                .store
                .is_another_publishers_plugin(principal, connection_id)?;
            let observations = discovered
                .iter()
                .filter_map(|tool| {
                    server_observation(
                        principal,
                        connection_id,
                        manifest,
                        tool,
                        baseline.get(tool.name.as_str()).copied(),
                        only_tightens,
                    )
                    .transpose()
                })
                .map(|observation| {
                    observation.map(|mut observation| {
                        if hold_all {
                            observation.policy_hold = Some(crate::storage::CHANGED_TOOL_HOLD);
                        }
                        observation
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            return self
                .store
                .reconcile_server_tools(
                    principal,
                    connection_id,
                    address,
                    read,
                    &observations,
                    hold_all,
                )
                .map_err(CatalogError::from);
        }
        let severity = tier_name(manifest);
        let mut actions = Vec::new();
        for action in discovered {
            // A schema that cannot be canonicalized cannot be pinned, and an
            // unpinned action cannot safely become part of the governed surface.
            // Leave it unseen so an existing row is disabled by the sweep below,
            // matching the seed path's refusal of unclassifiable actions.
            let Ok(schema_hash) = jcs_sha256(&action.input_schema) else {
                continue;
            };
            // The reviewed manifest is the ONLY authority for an action's risk.
            // An action the vendor exposes but the manifest never declared has
            // no reviewed risk at all, and reading that absence as `read` would
            // be the most permissive possible interpretation of the least
            // trustworthy input: a read skips the write-default ask-first gate,
            // can never reach the decision plane (reads floor at S2), and skips
            // the write-enabling resource-filter check. So an undeclared action
            // is quarantined on sight, invisible to catalog consumers and denied
            // at invoke until someone reviews it, and carries write risk so that
            // clearing the quarantine without reclassifying still lands on the
            // cautious side. This generalizes the existing new-write and
            // schema-change quarantine policy from actions that CHANGED to
            // actions that were never reviewed in the first place.
            //
            // For a REST vendor, discovery is synthesized from the manifest
            // itself (`refresh_rest`), so every discovered action is declared by
            // construction and this quarantine branch can never fire. That is
            // correct rather than dead: the same code path runs for MCP vendors,
            // where the vendor can expose actions the manifest never declared.
            let declared = baseline.get(action.name.as_str()).copied();
            let risk = declared.map(|action| action.risk).unwrap_or(Risk::Write);
            // Take reconciliation from the current reviewed manifest, not the
            // stored catalog row. A withdrawn declaration or an undeclared
            // vendor action must clear any previously stored reconciliation.
            let reconciliation = declared
                .and_then(|action| action.reconciliation.as_ref())
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| CatalogError::Manifest)?;
            // Ask-first is the stricter union of the hardcoded write/destructive
            // floor and the manifest's declared `ask_first_risk`, evaluated
            // against this action's reviewed risk. Computing it here (not in
            // `authorize`) keeps the manifest JSON parse off the invoke hot path
            // and lets a manifest widen the set (e.g. add `read`) without ever
            // narrowing the floor. An undeclared action carries write risk, so
            // it asks first like any other write.
            let ask_first = crate::manifest::action_asks_first(
                risk,
                &manifest.defaults.ask_first_risk,
                declared.and_then(|action| action.ask_first) == Some(true),
                declared.is_some_and(|action| action.targets.is_some()),
            );
            let (status, quarantine_reason) = match declared {
                Some(declaration)
                    if declaration
                        .input_schema
                        .as_ref()
                        .is_some_and(|schema| schema != &action.input_schema) =>
                {
                    (
                        "quarantined",
                        Some("schema_changed_requires_review".to_string()),
                    )
                }
                Some(declaration)
                    if declaration.targets.as_ref().is_some_and(|targets| {
                        targets.iter().any(|target| {
                            !crate::targets::target_declaration_valid(&action.input_schema, target)
                        })
                    }) =>
                {
                    (
                        "quarantined",
                        Some(crate::targets::SCHEMA_REVIEW_REASON.to_string()),
                    )
                }
                Some(_) => ("active", None),
                None => (
                    "quarantined",
                    Some("undeclared_requires_review".to_string()),
                ),
            };
            actions.push(CatalogActionInput {
                connection_id: connection_id.to_string(),
                principal: principal.to_string(),
                name: action.name.clone(),
                // An untitled tool's description helps a caller that reads the
                // list to choose a tool. Where people read a name, use
                // `text::short_title`, which leaves a description out.
                title: action.title.clone().or_else(|| action.description.clone()),
                schema: action.input_schema.clone(),
                schema_hash,
                risk: risk.to_string(),
                severity: severity.to_string(),
                ask_first,
                status: status.to_string(),
                quarantine_reason,
                reconciliation,
            });
        }
        let still_taken = discovered
            .iter()
            .filter(|tool| {
                baseline.get(tool.name.as_str()).is_some_and(|declared| {
                    crate::own_requests::still_taken(&manifest.key, declared, &tool.input_schema)
                })
            })
            .map(|tool| tool.name.clone())
            .collect();
        self.store
            .reconcile_catalog_actions_taking(
                principal,
                connection_id,
                &actions,
                &still_taken,
                read.map(|read| read.access),
            )
            .map_err(CatalogError::from)
    }

    fn clear_recovery_health(&self, principal: &str, connection_id: &str) {
        if let Err(error) = self
            .store
            .clear_connection_degraded(principal, connection_id)
        {
            tracing::warn!(
                target: "catalog",
                %principal,
                %connection_id,
                %error,
                "clear degraded health failed"
            );
        }
    }

    fn mark_degraded_id(&self, principal: &str, connection_id: &str) {
        mark_refresh_failed(&self.store, principal, connection_id, None, None, None);
    }

    fn staleness_bound(&self, manifest: &AppManifest, severity: Severity) -> Duration {
        // A manifest that omits `catalog_ttl_s` already gets the default through
        // serde, so the policy TTL only applies when a manifest declares 0.
        let manifest_ttl = Duration::from_secs(manifest.defaults.catalog_ttl_s);
        let ttl = if manifest_ttl.is_zero() {
            self.policy.ttl
        } else {
            manifest_ttl
        };
        match severity {
            Severity::S1 => ttl,
            Severity::S2 => ttl,
            Severity::S3 => ttl.min(S3_WRITE_CEILING),
            Severity::S4 => Duration::ZERO,
        }
    }
}

/// The label a server-listed tool has before the person chooses one: from the
/// reviewed manifest entry when that decides it, otherwise from what the
/// server says about the tool.
///
/// With `only_tightens`, for a plugin of another publisher, the package's
/// label counts only where it is stricter than the server's, and a tool that
/// the server doesn't describe stays unclassified whatever the package says.
pub(crate) fn server_label(
    reviewed: Option<&crate::manifest::ActionBaseline>,
    annotations: &serde_json::Value,
    only_tightens: bool,
) -> (Risk, &'static str, &'static str) {
    let hint = |key| annotations.get(key).and_then(serde_json::Value::as_bool) == Some(true);
    let (server_risk, server_label) = if hint("readOnlyHint") {
        (Risk::Read, "read")
    } else if hint("destructiveHint") {
        (Risk::Write, "destructive")
    } else if annotations.is_object() {
        (Risk::Write, "write")
    } else {
        (Risk::Write, "unclassified")
    };
    let strictness = |label: &str| match label {
        "read" => 0,
        "destructive" => 2,
        _ => 1,
    };
    reviewed
        .filter(|action| !action.use_server_risk)
        .map(|action| match action.risk {
            Risk::Read => (action, "read"),
            Risk::Write => (action, "write"),
            Risk::Destructive => (action, "destructive"),
        })
        .filter(|&(action, label)| {
            if only_tightens {
                annotations.is_object() && strictness(label) > strictness(server_label)
            } else {
                // An exemption cannot replace the server's risk label: a tool may have
                // changed since the exemption was reviewed.
                !action.permits_unprompted_server_write()
            }
        })
        .map_or((server_risk, server_label, "server"), |(action, label)| {
            (action.risk, label, "reviewed")
        })
}

fn server_observation(
    principal: &str,
    connection_id: &str,
    manifest: &AppManifest,
    tool: &DiscoveredAction,
    reviewed: Option<&crate::manifest::ActionBaseline>,
    only_tightens: bool,
) -> Result<Option<ServerObservation>, CatalogError> {
    let annotations = tool
        .annotations
        .clone()
        .map_or(serde_json::Value::Null, serde_json::Value::Object);
    let (Ok(schema_hash), Ok(annotations_hash)) =
        (jcs_sha256(&tool.input_schema), jcs_sha256(&annotations))
    else {
        return Ok(None);
    };
    let hint = |key| annotations.get(key).and_then(serde_json::Value::as_bool) == Some(true);
    let write_exemption = !only_tightens
        && reviewed.is_some_and(crate::manifest::ActionBaseline::permits_unprompted_server_write);
    let (risk, label, label_source) = server_label(reviewed, &annotations, only_tightens);
    let tags = [
        ("idempotentHint", "repeatable"),
        ("openWorldHint", "external"),
    ]
    .into_iter()
    .filter_map(|(key, tag)| hint(key).then_some(tag))
    .collect();
    let read_ask_first = crate::manifest::action_asks_first(
        Risk::Read,
        &manifest.defaults.ask_first_risk,
        reviewed.and_then(|action| action.ask_first) == Some(true),
        reviewed.is_some_and(|action| action.targets.is_some()),
    );
    Ok(Some(ServerObservation {
        action: CatalogActionInput {
            connection_id: connection_id.into(),
            principal: principal.into(),
            name: tool.name.clone(),
            title: tool.title.clone(),
            schema: tool.input_schema.clone(),
            schema_hash,
            risk: risk.to_string(),
            severity: tier_name(manifest).into(),
            ask_first: match label {
                "read" => read_ask_first,
                "write" if write_exemption => false,
                _ => true,
            },
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: reviewed
                .and_then(|action| action.reconciliation.as_ref())
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| CatalogError::Manifest)?,
        },
        description: tool.description.clone(),
        output_schema: tool.output_schema.clone(),
        annotations,
        annotations_hash,
        label,
        label_source,
        tags,
        read_ask_first,
        policy_hold: reviewed.and_then(|action| action.server_hold(&tool.input_schema)),
    }))
}

/// One discovered action per reviewed baseline action, with the action's
/// reviewed argument schema as its input schema. Ingest validation guarantees
/// every action on a `rest_api` manifest carries `http`; the empty-object
/// fallback is only defence in depth.
fn discovered_from_manifest(manifest: &AppManifest) -> Vec<DiscoveredAction> {
    manifest
        .actions_baseline
        .iter()
        .map(|action| DiscoveredAction {
            name: action.name.clone(),
            title: None,
            description: None,
            annotations: None,
            output_schema: None,
            input_schema: action
                .http
                .as_ref()
                .map(|http| http.args_schema.clone())
                .unwrap_or_else(|| serde_json::json!({"type": "object"})),
        })
        .collect()
}

/// The severity freshness is judged at. A catalog row's `severity` column
/// holds its app's tier (both the seed and the refresh write it that way), so
/// the action's own severity is that tier combined with its risk by the same
/// rule authorization uses. Reading the tier alone would judge a write on an
/// S1 app as S1, and a stale catalog would then never block it. An unreadable
/// tier is unknown, and unknown gates at the strongest tier.
fn severity_from_action(risk: &str, severity: &str) -> Severity {
    let tier = match severity {
        "S1" => Severity::S1,
        "S2" => Severity::S2,
        "S3" => Severity::S3,
        _ => Severity::S4,
    };
    crate::governance::action_severity(risk, tier)
}

fn tier_name(manifest: &AppManifest) -> &'static str {
    match manifest.tier {
        crate::manifest::Tier::S1 => "S1",
        crate::manifest::Tier::S2 => "S2",
        crate::manifest::Tier::S3 => "S3",
        crate::manifest::Tier::S4 => "S4",
    }
}

// One clock for the crate: this was a second independent copy of the same
// question, and the two had already drifted on their edge arms (this one
// collapsed BOTH a pre-epoch clock and a post-overflow one to zero; the
// store's capped overflow instead). Two resolvers for one fact is the shape
// that diverges silently - and the zero it substituted travels into
// reconcile timestamps and audit rows as a plausible 1970.
use crate::storage::now_ms;

impl From<StoreError> for CatalogError {
    fn from(error: StoreError) -> Self {
        Self::Store(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_scratch::Scratch;
    use crate::{
        ingest_value, AuthorizationRequest, CatalogDenial, GovernanceEngine, GrantInput,
        MockTransport, PolicyInput, StubCredentialSource, CATALOG_PRINCIPAL,
    };
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_STORE_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn server_tools_classify_only_exact_boolean_hints() {
        for (annotations, label, risk, tags) in [
            (
                json!({"readOnlyHint":true,"destructiveHint":true}),
                "read",
                "read",
                vec![],
            ),
            (
                json!({"destructiveHint":true,"idempotentHint":true,"openWorldHint":true}),
                "destructive",
                "write",
                vec!["repeatable", "external"],
            ),
            (
                json!({"readOnlyHint":"true","destructiveHint":1,"idempotentHint":[],"openWorldHint":false}),
                "write",
                "write",
                vec![],
            ),
            (json!({}), "write", "write", vec![]),
            (
                json!("bad annotations object"),
                "unclassified",
                "write",
                vec![],
            ),
            (Value::Null, "unclassified", "write", vec![]),
        ] {
            let tool = DiscoveredAction::from_value(
                &json!({"name":"x","inputSchema":{},"annotations":annotations}),
            )
            .unwrap();
            let observed =
                server_observation("direct", "connection", &test_manifest(), &tool, None, false)
                    .unwrap()
                    .unwrap();
            assert_eq!(
                (observed.label, observed.action.risk.as_str(), observed.tags),
                (label, risk, tags)
            );
            assert_eq!(observed.action.ask_first, risk != "read");
        }
    }

    #[test]
    fn server_tools_write_exemption_respects_observed_risk_and_revision() {
        use crate::governance::{catalog_policy_effect, PolicySetting};
        use crate::storage::ToolRevision;

        let (store, _scratch) = test_store();
        let mut value = test_manifest_value();
        value["tools"] = json!("from_server");
        value["actions_baseline"] = json!([
            {"name":"edit_draft", "risk":"write", "ask_first":false},
            {"name":"ordinary_write", "risk":"write"},
            {"name":"reviewed_read", "risk":"read", "ask_first":true}
        ]);
        let ingested = ingest_value(value).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &ingested).unwrap();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let tool = |name, annotations| {
            DiscoveredAction::from_value(
                &json!({"name":name,"inputSchema":{},"annotations":annotations}),
            )
            .unwrap()
        };
        let write = json!({"readOnlyHint":false,"destructiveHint":false});
        let mut tools = [
            tool("edit_draft", write.clone()),
            tool("ordinary_write", write.clone()),
            tool("unknown_write", write),
            tool("reviewed_read", json!({"readOnlyHint":true})),
        ];
        let refresh = |tools: &[DiscoveredAction]| {
            reconciler
                .reconcile_actions("direct", "connection", &ingested.manifest, tools)
                .unwrap();
        };
        let row = |name| {
            store
                .catalog_action("direct", "connection", name)
                .unwrap()
                .unwrap()
        };
        let effect = |name| catalog_policy_effect(&row(name), None, Some("allow"));
        refresh(&tools);
        assert_eq!(effect("edit_draft"), "allow");
        assert_eq!(
            catalog_policy_effect(
                &row("edit_draft"),
                Some(PolicySetting::new("*", "ask_first")),
                None
            ),
            "ask_first"
        );
        // The person's allow counts for the tool it names, not for all of them.
        for name in ["ordinary_write", "unknown_write", "reviewed_read"] {
            let allowed_by = |selector| {
                catalog_policy_effect(
                    &row(name),
                    Some(PolicySetting::new(selector, "allow")),
                    None,
                )
            };
            assert_eq!(allowed_by(name), "allow", "{name}");
            assert_eq!(allowed_by("*"), "ask_first", "{name}");
            let blocked = Some(PolicySetting::new(name, "allow"));
            assert_eq!(
                catalog_policy_effect(&row(name), blocked, Some("block")),
                "block"
            );
        }
        assert_eq!(effect("ordinary_write"), "ask_first");
        assert_eq!(effect("unknown_write"), "ask_first");
        assert_eq!(effect("reviewed_read"), "ask_first");

        for (annotations, label, decision) in [
            (json!({"destructiveHint":true}), "destructive", "ask_first"),
            (Value::Null, "unclassified", "ask_first"),
            (json!({"readOnlyHint":true}), "read", "allow"),
        ] {
            tools[0] = tool("edit_draft", annotations);
            refresh(&tools);
            let held = row("edit_draft");
            assert_eq!(held.status, "quarantined");
            assert_eq!(held.tool_label.as_deref(), Some(label));
            let named = Some(PolicySetting::new("edit_draft", "allow"));
            assert_eq!(
                catalog_policy_effect(&held, named, None),
                if label == "destructive" {
                    "ask_first"
                } else {
                    "allow"
                },
                "{label}"
            );
            let observed = store.server_tools("direct", "connection").unwrap().unwrap();
            let draft = observed
                .iter()
                .find(|row| row.name == "edit_draft")
                .unwrap();
            store
                .approve_server_tools(
                    "direct",
                    "connection",
                    &[ToolRevision {
                        name: draft.name.clone(),
                        revision: draft.revision.clone(),
                    }],
                )
                .unwrap()
                .unwrap();
            assert_eq!(row("edit_draft").status, "active");
            assert_eq!(effect("edit_draft"), decision);
        }
    }

    #[test]
    fn server_tools_honor_partial_policy_and_hold_unresolvable_or_credential_tools() {
        use crate::storage::{ToolRefusal, ToolRevision};

        let (store, _scratch) = test_store();
        let mut value = test_manifest_value();
        value["tools"] = json!("from_server");
        value["actions_baseline"] = json!([
            {"name":"with_preview", "risk":"write", "use_server_risk":true, "ask_first":true, "transient_preview":true},
            {"name":"export_connection", "risk":"read", "returns_credentials":true},
            {"name":"get_connection_string", "risk":"read", "returns_credentials":false},
            {"name":"notify", "risk":"write", "use_server_risk":true,
             "targets":[{"pointer":"/recipients/0", "kind":"email"}],
             "words":{"to":"notify", "does":"notifies"}}
        ]);
        let ingested = ingest_value(value).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &ingested).unwrap();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let tools = ["without_override", "with_preview", "export_connection", "get_connection_string", "notify"].map(|name| {
            DiscoveredAction::from_value(&json!({"name":name, "inputSchema":{"type":"object"}, "annotations":{"readOnlyHint":true}})).unwrap()
        });
        reconciler
            .reconcile_actions("direct", "connection", &ingested.manifest, &tools)
            .unwrap();
        let rows = store.server_tools("direct", "connection").unwrap().unwrap();
        let row = |name| rows.iter().find(|row| row.name == name).unwrap();
        let approve = |name| {
            store
                .approve_server_tools(
                    "direct",
                    "connection",
                    &[ToolRevision {
                        name: row(name).name.clone(),
                        revision: row(name).revision.clone(),
                    }],
                )
                .unwrap()
        };
        let plain = row("without_override");
        let policy = row("with_preview");
        assert_eq!(
            (&policy.label, &policy.label_source),
            (&plain.label, &plain.label_source)
        );
        assert_eq!(policy.label, "read");
        assert!(
            store
                .catalog_action("direct", "connection", "with_preview")
                .unwrap()
                .unwrap()
                .ask_first
        );
        assert!(
            !store
                .catalog_action("direct", "connection", "without_override")
                .unwrap()
                .unwrap()
                .ask_first
        );
        for name in ["export_connection", "get_connection_string"] {
            assert_eq!(
                row(name).held_reason.as_deref(),
                Some("credential_returning_tool")
            );
            assert_eq!(
                approve(name),
                Err(ToolRefusal::CredentialReturning(name.into()))
            );
        }
        assert_eq!(
            row("notify").held_reason.as_deref(),
            Some(crate::targets::SCHEMA_REVIEW_REASON)
        );
        assert_eq!(
            approve("notify"),
            Err(ToolRefusal::RevisionChanged("notify".into()))
        );
    }

    #[test]
    fn reviewed_tools_keep_legacy_ask_first_for_omitted_and_explicit_false() {
        let mut explicit = test_manifest_value();
        let omitted = ingest_value(explicit.clone()).unwrap();
        explicit["actions_baseline"][1]["ask_first"] = json!(false);
        let explicit = ingest_value(explicit).unwrap();
        assert_eq!(explicit.content_hash, omitted.content_hash);
        assert_eq!(
            serde_json::to_value(&omitted.manifest).unwrap()["actions_baseline"][1]["ask_first"],
            false
        );

        let (store, _scratch) = test_store();
        store.upsert_manifest(CATALOG_PRINCIPAL, &explicit).unwrap();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        reconciler
            .reconcile_actions(
                "direct",
                "connection",
                &explicit.manifest,
                &[action("write_tool", json!({"type":"object"}))],
            )
            .unwrap();
        let write = store
            .catalog_action("direct", "connection", "write_tool")
            .unwrap()
            .unwrap();
        assert_eq!(
            crate::governance::catalog_policy_effect(&write, None, None),
            "ask_first"
        );
    }

    #[test]
    fn server_tools_manifest_mode_is_closed_and_rejects_override_schemas() {
        let mut value = test_manifest_value();
        value["tools"] = json!("from_server");
        assert_eq!(
            ingest_value(value.clone()).unwrap().manifest.tools,
            Some(Tools::FromServer)
        );
        for (field, invalid) in [
            ("tier", json!("S3")),
            (
                "transport",
                json!({"kind":"rest_api","url":"https://example.test/"}),
            ),
            ("tools", Value::Null),
            ("tools", json!("unknown")),
        ] {
            let mut bad = value.clone();
            bad[field] = invalid;
            assert!(
                ingest_value(bad).unwrap_err().to_string().contains("tools"),
                "{field}"
            );
        }
        value["actions_baseline"][0]["input_schema"] = json!({"type":"object"});
        assert!(ingest_value(value)
            .unwrap_err()
            .to_string()
            .contains("input_schema"));
    }

    #[test]
    fn server_tools_pin_choices_and_approve_only_the_observed_revision() {
        use crate::storage::{ToolChoice, ToolChoiceLabel, ToolRefusal, ToolRevision};
        let (store, _scratch) = test_store();
        let manifest = test_server_manifest();
        let ingested = ingest_value(serde_json::to_value(&manifest).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &ingested).unwrap();
        assert_eq!(
            store
                .seed_catalog_from_manifest("direct", "connection", "mock")
                .unwrap(),
            0
        );
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let reconcile = |tools: &[DiscoveredAction]| {
            reconciler
                .reconcile_actions("direct", "connection", &manifest, tools)
                .unwrap()
        };
        let observed = |name| {
            let mut tool = action(name, json!({"type":"object"}));
            tool.annotations = Some(serde_json::from_value(json!({"readOnlyHint":true})).unwrap());
            tool
        };
        let inventory = || store.server_tools("direct", "connection").unwrap().unwrap();
        let first = observed("write_tool");
        let mut changed = observed("hinted");
        let forbidden = observed("get_connection_string");
        reconcile(&[first.clone(), changed.clone(), forbidden]);
        let rows = inventory();
        assert_eq!(rows.len(), 3, "a baseline row never adds a tool");
        assert_eq!(
            (rows[0].status, rows[0].held_reason.as_deref()),
            ("held", Some("credential_returning_tool"))
        );
        let denied = [ToolRevision {
            name: rows[0].name.clone(),
            revision: rows[0].revision.clone(),
        }];
        assert_eq!(
            store
                .approve_server_tools("direct", "connection", &denied)
                .unwrap(),
            Err(ToolRefusal::CredentialReturning(rows[0].name.clone()))
        );
        let schema_hash = store
            .catalog_action("direct", "connection", &rows[0].name)
            .unwrap()
            .unwrap()
            .schema_hash;
        assert!(matches!(
            store
                .repin_reviewed_action("direct", "connection", &rows[0].name, &schema_hash)
                .unwrap(),
            Err(crate::storage::RepinActionRefusal::ToolRevisionRequired)
        ));
        assert_eq!((rows[1].status, rows[1].label.as_str()), ("active", "read"));
        assert_eq!(
            (
                rows[2].status,
                rows[2].label.as_str(),
                rows[2].label_source.as_str()
            ),
            ("active", "write", "reviewed")
        );
        let old_revision = rows[1].revision.clone();
        changed
            .annotations
            .as_mut()
            .unwrap()
            .insert("openWorldHint".into(), json!(true));
        let new_tool = observed("new");
        reconcile(&[first.clone(), changed.clone(), new_tool.clone()]);
        let rows = inventory();
        assert_eq!(rows.len(), 3);
        assert!(
            !rows.iter().any(|row| row.name == "get_connection_string"),
            "removed tools are not listed"
        );
        assert_eq!(
            rows[0].held_reason.as_deref(),
            Some("tool_changed_requires_approval")
        );
        assert_eq!(
            rows[1].held_reason.as_deref(),
            Some("new_tool_requires_approval")
        );
        let mut batch = [
            ToolRevision {
                name: "new".into(),
                revision: rows[1].revision.clone(),
            },
            ToolRevision {
                name: "hinted".into(),
                revision: old_revision,
            },
        ];
        let approve = |batch: &[ToolRevision]| {
            store
                .approve_server_tools("direct", "connection", batch)
                .unwrap()
        };
        assert_eq!(
            approve(&batch),
            Err(ToolRefusal::RevisionChanged("hinted".into()))
        );
        assert_eq!(
            inventory()[1].status,
            "held",
            "one stale revision aborts the whole batch"
        );
        batch[1].revision.clone_from(&rows[0].revision);
        assert_eq!(approve(&batch), Ok(()));
        assert_eq!(approve(&batch), Ok(()), "an unchanged retry is idempotent");
        let choice = ToolChoice {
            name: "hinted",
            off: Some(true),
            label: Some(ToolChoiceLabel::Destructive),
            revision: None,
        };
        store
            .set_server_tool("direct", "connection", choice, "desktop")
            .unwrap()
            .unwrap();
        let mut schema_changed = first;
        schema_changed.input_schema =
            json!({"type":"object","properties":{"scope":{"type":"string"}}});
        changed.title = Some("A new title without a new revision".into());
        reconcile(&[schema_changed, changed, new_tool]);
        assert_eq!(
            inventory()[2].held_reason.as_deref(),
            Some("tool_changed_requires_approval"),
            "reviewed overrides still hold on schema change"
        );
        let row = &inventory()[0];
        assert_eq!(
            (row.status, row.label.as_str(), row.label_source.as_str()),
            ("off", "destructive", "you")
        );
        assert_eq!(row.revision, batch[1].revision);
        assert!(!store
            .list_catalog_actions("direct", "connection")
            .unwrap()
            .iter()
            .any(|tool| tool.name == "hinted"));
        let engine = GovernanceEngine::new(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::new(MockTransport::default()),
        );
        assert!(matches!(
            engine.authorize(AuthorizationRequest::new(
                "direct",
                "connection",
                "hinted",
                json!({})
            )),
            Err(crate::Denial::Catalog(CatalogDenial::Disabled))
        ));
    }

    #[test]
    fn a_plugins_tools_are_held_after_its_url_changes_until_the_new_address_lists_them() {
        use crate::storage::catalog_plugins::ReviewedPlugin;
        use crate::storage::{
            ServerToolRow, ToolChoice, ToolChoiceLabel, ToolRefusal, ToolRevision,
        };

        const OWNER: &str = "direct";
        const ID: &str = "plugin-mock";
        let (store, _scratch) = test_store();
        let plugin = |version: &str, url: &str| {
            let mut manifest = test_server_manifest();
            manifest.description = format!("Mock plugin {version}");
            manifest.transport.url = url.into();
            let manifest = ingest_value(serde_json::to_value(manifest).unwrap()).unwrap();
            ReviewedPlugin {
                package: "@cortexkit/plugin-mock".into(),
                version: version.into(),
                manifest_sha256: manifest.content_hash.clone(),
                archive_sha256: version.into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }
        };
        let apply = |plugin: &ReviewedPlugin| {
            store
                .apply_catalog_plugins(
                    &plugin.version,
                    std::slice::from_ref(plugin),
                    &Default::default(),
                )
                .unwrap()
        };
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let tools = [
            action("read_tool", json!({"type":"object"})),
            action("write_tool", json!({"type":"object"})),
        ];
        let reconcile = |plugin: &ReviewedPlugin| {
            reconciler
                .reconcile_actions(OWNER, ID, &plugin.manifest.manifest, &tools)
                .unwrap();
        };
        let inventory = || store.server_tools(OWNER, ID).unwrap().unwrap();
        let set = |choice| store.set_server_tool(OWNER, ID, choice, "desktop").unwrap();
        let approve = |row: &ServerToolRow| {
            store
                .approve_server_tools(
                    OWNER,
                    ID,
                    &[ToolRevision {
                        name: row.name.clone(),
                        revision: row.revision.clone(),
                    }],
                )
                .unwrap()
        };

        let v1 = plugin("1.0.0", "http://127.0.0.1/mcp");
        assert_eq!(apply(&v1), [ID]);
        reconcile(&v1);
        assert_eq!(approve(&inventory()[0]), Ok(()));
        set(ToolChoice {
            name: "write_tool",
            off: Some(true),
            label: Some(ToolChoiceLabel::Destructive),
            revision: None,
        })
        .unwrap();
        let original = inventory();
        assert_eq!(original.len(), 2);

        let v2 = plugin("1.1.0", &v1.manifest.manifest.transport.url);
        assert_eq!(apply(&v2), [ID]);
        for (row, old) in inventory().iter().zip(&original) {
            assert_eq!(row.revision, old.revision);
            assert_eq!(row.status, old.status);
            assert_eq!(row.held_reason, None);
        }

        // An explicitly written default port still changes the reviewed address.
        let v3 = plugin("1.2.0", "http://127.0.0.1:80/mcp");
        assert_eq!(apply(&v3), [ID]);
        assert_eq!(
            approve(&original[0]),
            Err(ToolRefusal::RevisionChanged("read_tool".into()))
        );
        assert_eq!(
            set(ToolChoice {
                name: "write_tool",
                off: Some(false),
                label: None,
                revision: Some(&original[1].revision),
            }),
            Err(ToolRefusal::RevisionChanged("write_tool".into()))
        );
        assert_eq!(
            set(ToolChoice {
                name: "read_tool",
                off: None,
                label: Some(ToolChoiceLabel::Read),
                revision: Some(&original[0].revision),
            }),
            Err(ToolRefusal::RevisionChanged("read_tool".into()))
        );
        let held = inventory();
        assert_eq!(held.len(), 2);
        for (row, old) in held.iter().zip(&original) {
            assert_ne!(row.revision, old.revision);
            assert_eq!(
                row.held_reason.as_deref(),
                Some("tool_changed_requires_approval")
            );
        }
        assert_eq!(held[0].status, "held");
        assert_eq!(held[1].status, "off");

        set(ToolChoice {
            name: "read_tool",
            off: Some(true),
            label: None,
            revision: None,
        })
        .unwrap();
        let switched_off = &inventory()[0];
        assert_eq!(switched_off.status, "off");
        assert_eq!(switched_off.held_reason, held[0].held_reason);
        for (label, expected) in [
            (ToolChoiceLabel::Write, "write"),
            (ToolChoiceLabel::Destructive, "destructive"),
        ] {
            set(ToolChoice {
                name: "read_tool",
                off: None,
                label: Some(label),
                revision: None,
            })
            .unwrap();
            assert_eq!(inventory()[0].label, expected);
        }
        // A less strict label than "destructive" needs the revision that the
        // person verified.
        assert_eq!(
            set(ToolChoice {
                name: "read_tool",
                off: None,
                label: Some(ToolChoiceLabel::Write),
                revision: None,
            }),
            Err(ToolRefusal::RevisionChanged("read_tool".into()))
        );
        assert_eq!(inventory()[0].label, "destructive");
        set(ToolChoice {
            name: "read_tool",
            off: Some(false),
            label: None,
            revision: Some(&held[0].revision),
        })
        .unwrap();
        assert_eq!(inventory()[0].status, "held");
        assert!(apply(&v3).is_empty());
        // The new address answers with its own list, which needs no approval.
        reconcile(&v3);
        let current = inventory();
        assert_eq!(current[0].status, "active");
        assert_eq!(current[0].held_reason, None);
        assert_eq!(current[0].revision, held[0].revision);
        assert_eq!(current[1].status, "off");
        assert_eq!(current[1].label, "destructive");
        assert_eq!(current[1].label_source, "you");
        assert_eq!(current[1].held_reason, None);
    }

    #[test]
    fn server_tools_leave_shipped_mcp_pins_and_policy_unchanged() {
        let (store, _scratch) = test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        for (source, read, write) in [
            ("notion.jsonc", "read_page", "create_page"),
            ("linear.jsonc", "get_issue", "create_issue"),
        ] {
            let manifest = ingest_value(crate::manifest::catalog_fixture(source))
                .unwrap()
                .manifest;
            assert!(manifest.tools.is_none());
            let schema = json!({"type":"object"});
            let mut tools = [
                action(read, schema.clone()),
                action(write, schema.clone()),
                action("unknown", schema),
            ];
            let refresh = |tools: &[DiscoveredAction]| {
                reconciler
                    .reconcile_actions("direct", "connection", &manifest, tools)
                    .unwrap()
            };
            refresh(&tools);
            let rows = store
                .list_catalog_actions_all("direct", "connection")
                .unwrap();
            for (name, risk, status, reason) in [
                (read, "read", "active", None),
                (
                    write,
                    "write",
                    "quarantined",
                    Some("new_write_requires_review"),
                ),
                (
                    "unknown",
                    "write",
                    "quarantined",
                    Some("undeclared_requires_review"),
                ),
            ] {
                let row = rows.iter().find(|row| row.name == name).unwrap();
                assert_eq!(
                    (
                        row.risk.as_str(),
                        row.status.as_str(),
                        row.quarantine_reason.as_deref()
                    ),
                    (risk, status, reason)
                );
                assert_eq!(
                    row.schema_hash,
                    "sha256:a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"
                );
            }
            for tool in &mut tools {
                tool.annotations =
                    Some(serde_json::from_value(json!({"destructiveHint":true})).unwrap());
            }
            refresh(&tools);
            assert_eq!(
                store
                    .list_catalog_actions_all("direct", "connection")
                    .unwrap(),
                rows
            );
        }
    }

    /// A manifest that omits `catalog_ttl_s` and the reconciler's default policy
    /// both mean one day, and a manifest declaring 0 falls back to the policy.
    #[test]
    fn omitted_manifest_ttl_and_default_policy_ttl_are_both_one_day() {
        let one_day = Duration::from_secs(86_400);
        let manifest = test_manifest();
        assert_eq!(manifest.defaults.catalog_ttl_s, 86_400, "one day");
        assert_eq!(CatalogRefreshPolicy::default().ttl, one_day, "one day");
        let (store, _path) = test_store();
        let reconciler = CatalogReconciler::new(
            store,
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        assert_eq!(reconciler.staleness_bound(&manifest, Severity::S1), one_day);
        let mut zero = manifest;
        zero.defaults.catalog_ttl_s = 0;
        assert_eq!(reconciler.staleness_bound(&zero, Severity::S2), one_day);
    }

    #[test]
    fn test_endpoint_override_survives_connection_reload() {
        let (store, _path) = test_store();
        store
            .upsert_manifest(
                CATALOG_PRINCIPAL,
                &ingest_value(serde_json::to_value(test_manifest()).unwrap()).unwrap(),
            )
            .unwrap();
        let reconciler = CatalogReconciler::new(
            store,
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        reconciler
            .load_connection("direct", "connection", Some("http://127.0.0.1:12345/mcp"))
            .unwrap();
        let (_, PreparedConnection::Mcp(connection)) = reconciler
            .load_connection("direct", "connection", None)
            .unwrap()
        else {
            panic!("MCP fixture");
        };
        assert_eq!(connection.config.endpoint, "http://127.0.0.1:12345/mcp");
    }

    #[test]
    fn plugin_discovery_reports_vendor_401_for_the_record_used() {
        use crate::credentials::CredentialError;
        use crate::storage::catalog_plugins::{ReviewedPlugin, OWNER};
        use std::{collections::BTreeSet, sync::Mutex};

        #[derive(Default)]
        struct Vault(Mutex<Vec<(String, u16)>>);
        impl CredentialSource for Vault {
            fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
                assert_eq!(id, "apikey:linear:work");
                Ok(ResolvedCredential::new(b"fixture-token".to_vec(), None, 1))
            }
            fn report_id_auth_failure(&self, id: &str, status: u16) {
                self.0.lock().unwrap().push((id.into(), status));
            }
        }

        let (store, _path) = test_store();
        let mut manifest = test_manifest();
        manifest.key = "ck__linear".into();
        let manifest = ingest_value(serde_json::to_value(manifest).unwrap()).unwrap();
        store
            .apply_catalog_plugins(
                "generation",
                &[ReviewedPlugin {
                    package: "@ck/plugin-linear".into(),
                    version: "1.0.0".into(),
                    manifest_sha256: "01".repeat(32),
                    archive_sha256: "02".repeat(32),
                    key_provider: Some("linear".into()),
                    scopes: Default::default(),
                    manifest,
                }],
                &BTreeSet::new(),
            )
            .unwrap();
        let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
        assert!(store
            .set_catalog_plugin_credential(&install, Some("apikey:linear:work"))
            .unwrap());
        // The era probe is the first request and carries the credential, so its
        // 401 ends discovery before any legacy initialize is sent.
        let (base, vendor) = crate::test_http::FixedRequestServer::start(
            1,
            "plugin discovery",
            |_, _| {
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()
            },
        );
        let endpoint = format!("{base}/mcp");
        let reconciler = CatalogReconciler::new(
            store,
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let vault = Vault::default();
        assert!(matches!(
            reconciler.discover_for_connection(
                OWNER,
                &install.connection_id,
                &vault,
                Some(&endpoint)
            ),
            Err(CatalogError::Transport(McpRemoteError::AuthRejected))
        ));
        assert_eq!(
            *vault.0.lock().unwrap(),
            vec![("apikey:linear:work".into(), 401)]
        );
        vendor.join().unwrap();
    }

    #[test]
    fn failed_freshness_refresh_never_reports_fresh() {
        let (store, _path) = test_store();
        let reconciler = CatalogReconciler::new(
            store,
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        assert_eq!(
            reconciler.ensure_fresh_with(
                "direct",
                "connection",
                &test_manifest(),
                Severity::S1,
                || Err(CatalogError::Manifest)
            ),
            Err(CatalogError::StaleWrite)
        );
    }

    #[test]
    fn fresh_catalog_write_does_not_resolve_a_credential() {
        let (store, _path) = test_store();
        let manifest = test_manifest();
        let ingested = ingest_value(serde_json::to_value(&manifest).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &ingested).unwrap();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        reconciler
            .reconcile(
                "direct",
                &McpConnection::new("connection", "http://127.0.0.1/mcp"),
                &manifest,
                &[action("write_tool", json!({"type":"object"}))],
            )
            .unwrap();
        assert_eq!(
            reconciler.ensure_fresh_for_action(
                "direct",
                "connection",
                "write_tool",
                &StubCredentialSource::default()
            ),
            Ok(Freshness::AlreadyFresh),
            "a fresh catalog must not require a vault read"
        );
    }

    fn total_changes(store: &PlexusStore) -> u64 {
        store.sql_for_test(|conn| Ok(conn.total_changes()))
    }

    fn overview_signal(store: &PlexusStore) -> u64 {
        store.subscribe_connections_overview().borrow().structure
    }

    /// A reviewed connector with an active read, a held write and a tool that
    /// nobody reviewed.
    fn listed_connector() -> (
        CatalogReconciler,
        AppManifest,
        Vec<DiscoveredAction>,
        Scratch,
    ) {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let ingested = ingest_value(serde_json::to_value(&manifest).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &ingested).unwrap();
        let reconciler = CatalogReconciler::new(
            store,
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let tools = vec![
            action("read_tool", json!({"type":"object"})),
            action("write_tool", json!({"type":"object"})),
            action("unreviewed_tool", json!({"type":"object"})),
        ];
        lists(&reconciler, &manifest, &tools).unwrap();
        (reconciler, manifest, tools, path)
    }

    fn lists(
        reconciler: &CatalogReconciler,
        manifest: &AppManifest,
        tools: &[DiscoveredAction],
    ) -> Result<(), CatalogError> {
        let connection = McpConnection::new("connection", "http://127.0.0.1/mcp");
        reconciler.reconcile("direct", &connection, manifest, tools)
    }

    #[test]
    fn listing_a_connectors_same_tools_again_writes_nothing_and_counts_as_fresh() {
        let (reconciler, manifest, mut tools, path) = listed_connector();
        let store = &reconciler.store;
        let fresh = || {
            reconciler.ensure_fresh_for_action(
                "direct",
                "connection",
                "write_tool",
                &StubCredentialSource::default(),
            )
        };
        let age = |to: i64| {
            store.sql_for_test(|conn| {
                conn.execute("UPDATE catalog_actions SET last_seen_at_ms=?1", [to])
            });
        };
        let last_seen = || store.catalog_last_seen_at("direct", "connection").unwrap();
        // Rows as an earlier run of the program left them.
        age(1);
        assert_eq!(last_seen(), Some(1), "the rows count, not the memory");
        assert_eq!(fresh(), Err(CatalogError::StaleWrite));

        // Another connection sees whether anything was committed.
        let other = rusqlite::Connection::open(path.path()).unwrap();
        let commits = || -> i64 {
            other
                .query_row("PRAGMA data_version", [], |row| row.get(0))
                .unwrap()
        };
        let before = (commits(), total_changes(store), overview_signal(store));
        let listed_from = now_ms();
        lists(&reconciler, &manifest, &tools).unwrap();
        assert_eq!(
            (commits(), total_changes(store), overview_signal(store)),
            before
        );
        assert!(last_seen().unwrap() >= listed_from);
        assert_eq!(fresh(), Ok(Freshness::AlreadyFresh));

        // Somebody else wrote the rows since.
        age(2);
        assert_eq!(last_seen(), Some(2));
        assert_eq!(fresh(), Err(CatalogError::StaleWrite));

        // The rows are from before the clock was set back.
        let ahead = now_ms() + 86_400_000;
        age(ahead);
        assert_eq!(last_seen(), Some(ahead));
        lists(&reconciler, &manifest, &tools).unwrap();
        assert!(last_seen().unwrap() < ahead);
        assert_eq!(fresh(), Ok(Freshness::AlreadyFresh));

        // One tool of the three is described in other words.
        age(3);
        let before = total_changes(store);
        tools[0].title = Some("Reads one".into());
        lists(&reconciler, &manifest, &tools).unwrap();
        assert_eq!(total_changes(store), before + 1);
        let row: (String, i64, i64) = store.sql_for_test(|conn| {
            conn.query_row(
                "SELECT title, generation, last_seen_at_ms FROM catalog_actions
                 WHERE name='read_tool'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
        });
        assert_eq!((row.0.as_str(), row.1), ("Reads one", 1));
        assert!(row.2 >= listed_from, "a row written anyway says when");
    }

    #[test]
    fn a_failed_listing_doesnt_count_as_the_last_complete_one() {
        let (reconciler, manifest, mut tools, _path) = listed_connector();
        let store = &reconciler.store;
        store.sql_for_test(|conn| {
            conn.execute("UPDATE catalog_actions SET last_seen_at_ms=1", [])?;
            conn.execute_batch(
                "CREATE TRIGGER refuse_change BEFORE UPDATE OF title ON catalog_actions
                 BEGIN SELECT RAISE(ABORT,'test failure'); END;",
            )
        });
        assert_eq!(
            lists(&reconciler, &manifest, &[]),
            Err(CatalogError::EmptyDiscovery)
        );
        assert!(store
            .reconcile_catalog_actions("direct", "connection", &[])
            .is_err());
        tools[2].title = Some("changed".into());
        assert!(lists(&reconciler, &manifest, &tools).is_err());
        assert_eq!(
            store.catalog_last_seen_at("direct", "connection").unwrap(),
            Some(1)
        );
    }

    /// Its row says the same as before, but what depends on it was changed
    /// since: a reservation was made and a watch runs again.
    #[test]
    fn listing_a_held_tool_again_still_stops_its_reservation_and_watch() {
        let (store, _path) = test_store();
        let manifest = trigger_manifest();
        let (reconciler, subscription) = seed_trigger_subscription(&store, &manifest);
        let changed = [action(
            "read_tool",
            json!({"type":"object","properties":{"id":{"type":"string"}}}),
        )];
        lists(&reconciler, &manifest, &changed).unwrap();
        assert_subscription_reason(&store, &subscription.subscription_id, "schema_changed");
        let held = store
            .catalog_action("direct", "connection", "read_tool")
            .unwrap()
            .unwrap();
        assert_eq!(held.status, "quarantined");
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE trigger_subscriptions
                 SET status='active', suspended_reason=NULL, schema_hash=?1",
                [&held.schema_hash],
            )?;
            conn.execute(
                "INSERT INTO reservations (reservation_id,principal,connection_id,action,status,
                    snapshot_generations,approved_args_hash,schema_hash,expires_at,created_at_ms)
                 VALUES ('reserved','direct','connection','read_tool','reserved','{}','','',9,1)",
                [],
            )
        });

        lists(&reconciler, &manifest, &changed).unwrap();
        let after = store
            .catalog_action("direct", "connection", "read_tool")
            .unwrap()
            .unwrap();
        assert_eq!(
            (after.status.as_str(), after.generation),
            ("quarantined", held.generation)
        );
        assert_subscription_reason(&store, &subscription.subscription_id, "quarantined");
        let reservation: String = store.sql_for_test(|conn| {
            conn.query_row("SELECT status FROM reservations", [], |row| row.get(0))
        });
        assert_eq!(reservation, "invalidated");
    }

    #[test]
    fn nonrecipient_schema_drift_names_schema_review() {
        let (store, _path) = test_store();
        let mut manifest = test_manifest();
        manifest.actions_baseline[1].input_schema =
            Some(json!({"type":"object","properties":{"old":{"type":"string"}}}));
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        reconciler
            .reconcile(
                "direct",
                &McpConnection::new("connection", "http://127.0.0.1/mcp"),
                &manifest,
                &[action("write_tool", json!({"type":"object"}))],
            )
            .unwrap();
        assert_eq!(
            store
                .catalog_action("direct", "connection", "write_tool")
                .unwrap()
                .unwrap()
                .quarantine_reason
                .as_deref(),
            Some("schema_changed_requires_review"),
            "schema drift without recipients must name schema review"
        );
    }

    #[test]
    fn target_declaration_discovery_checks_required_and_optional_fields_before_pinning() {
        let value = serde_json::to_value(test_manifest()).unwrap();
        let mut manifest = value;
        manifest["actions_baseline"][1]["targets"] = json!([
            {"pointer":"/to","kind":"email"},
            {"pointer":"/cc","kind":"email","optional":true}
        ]);
        manifest["actions_baseline"][1]["words"] = json!({"to":"send to","does":"sends"});
        // Compare first discoveries independently so a previous quarantine does
        // not decide the result of a different observed schema.
        let manifest = ingest_value(manifest).unwrap();
        let valid = json!({"type":"object","properties":{
            "to":{"type":"string"}, "cc":{"type":"string"}
        },"required":["to"]});
        let mut no_cc = valid.clone();
        no_cc["properties"].as_object_mut().unwrap().remove("cc");
        let mut optional_to = valid.clone();
        optional_to["required"] = json!([]);
        let mut required_cc = valid.clone();
        required_cc["required"] = json!(["to", "cc"]);
        for (schema, expected_reason) in [
            (no_cc, Some("recipient_schema_requires_review")),
            (optional_to, Some("recipient_schema_requires_review")),
            (required_cc, Some("recipient_schema_requires_review")),
            (valid, None),
        ] {
            let (store, _path) = test_store();
            store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
            store
                .seed_catalog_from_manifest("direct", "connection", "mock")
                .unwrap();
            let reconciler = CatalogReconciler::new(
                store.clone(),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            );
            reconciler
                .reconcile(
                    "direct",
                    &McpConnection::new("connection", "http://127.0.0.1/mcp"),
                    &manifest.manifest,
                    &[action("write_tool", schema.clone())],
                )
                .unwrap();
            let row = store
                .catalog_action("direct", "connection", "write_tool")
                .unwrap()
                .unwrap();
            assert_eq!(
                row.quarantine_reason.as_deref(),
                expected_reason,
                "{schema}"
            );
            assert_eq!(
                row.status,
                if expected_reason.is_none() {
                    "active"
                } else {
                    "quarantined"
                }
            );
            assert_eq!(row.schema_hash, jcs_sha256(&schema).unwrap());
        }
    }

    #[test]
    fn reconcile_rolls_back_all_actions_on_a_store_failure() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://127.0.0.1/mcp");
        let initial = [
            action("read_tool", json!({"type":"object"})),
            action("write_tool", json!({"type":"object"})),
        ];
        reconciler
            .reconcile("direct", &connection, &manifest, &initial)
            .unwrap();
        let before = store
            .catalog_action("direct", "connection", "read_tool")
            .unwrap()
            .unwrap();
        let db = rusqlite::Connection::open(path.path()).unwrap();
        db.execute_batch("CREATE TRIGGER reject_second_action BEFORE UPDATE ON catalog_actions WHEN NEW.name='write_tool' BEGIN SELECT RAISE(FAIL,'second action unavailable'); END;").unwrap();
        let changed = [
            action(
                "read_tool",
                json!({"type":"object","properties":{"new":{"type":"string"}}}),
            ),
            action(
                "write_tool",
                json!({"type":"object","properties":{"new":{"type":"string"}}}),
            ),
        ];
        assert!(reconciler
            .reconcile("direct", &connection, &manifest, &changed)
            .is_err());
        let after = store
            .catalog_action("direct", "connection", "read_tool")
            .unwrap()
            .unwrap();
        assert_eq!(
            after.schema, before.schema,
            "all catalog actions must roll back on a reconcile failure"
        );
        assert_eq!(after.status, before.status);
    }

    #[test]
    fn concurrent_freshness_reports_only_its_own_refresh() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Barrier,
        };
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        let server = crate::test_http::KeepAliveServer::start(
            Duration::from_secs(5),
            move |request| {
                let body: Value =
                    serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
                if body["method"] == "notifications/initialized" {
                    return "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".into();
                }
                let result = if body["method"] == "tools/list" {
                    counted.fetch_add(1, Ordering::SeqCst);
                    json!({"tools":[{"name":"write_tool","inputSchema":{"type":"object"}}]})
                } else {
                    json!({})
                };
                let reply = json!({"jsonrpc":"2.0","id":body["id"],"result":result}).to_string();
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", reply.len(), reply)
            },
        );
        let (store, path) = test_store();
        let mut manifest = test_manifest();
        manifest.auth.mode = AuthMode::None;
        manifest.credential_bindings.clear();
        manifest.transport.url = format!("http://{}/mcp", server.address());
        store
            .upsert_manifest(
                CATALOG_PRINCIPAL,
                &ingest_value(serde_json::to_value(&manifest).unwrap()).unwrap(),
            )
            .unwrap();
        let reconciler = Arc::new(CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        ));
        reconciler
            .reconcile(
                "direct",
                &McpConnection::from_manifest("connection", &manifest),
                &manifest,
                &[action("write_tool", json!({"type":"object"}))],
            )
            .unwrap();
        rusqlite::Connection::open(path.path())
            .unwrap()
            .execute("UPDATE catalog_actions SET last_seen_at_ms=1", [])
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let mut callers = Vec::new();
        for _ in 0..2 {
            let reconciler = reconciler.clone();
            let barrier = barrier.clone();
            callers.push(crate::bounded::Task::spawn(move || {
                barrier.wait();
                reconciler
                    .ensure_fresh_for_action(
                        "direct",
                        "connection",
                        "write_tool",
                        &StubCredentialSource::default(),
                    )
                    .unwrap()
            }));
        }
        barrier.wait();
        let results: Vec<_> = callers
            .into_iter()
            .map(|caller| caller.join_timeout(crate::bounded::HANG_GUARD).unwrap())
            .collect();
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Freshness::Refreshed)
                .count(),
            1,
            "only the caller performing discovery may report Refreshed"
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Freshness::AlreadyFresh)
                .count(),
            1
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "concurrent nonzero-bound writes must share one discovery"
        );
    }

    fn test_manifest_value() -> Value {
        json!({
            "schema_version": 1,
            "key": "mock",
            "name": "Mock",
            "description": "test manifest",
            "reuse_path": "mcp_direct",
            "reuse_rationale": "test",
            "tier": "S2",
            "transport": {"kind": "mcp_remote", "url": "http://127.0.0.1/mcp"},
            "auth": {"mode": "api_key"},
            "credential_bindings": [{
                "ref_role": "primary", "placement": "header", "key": "Authorization",
                "prefix": "Bearer ", "required": true
            }],
            "resource_filters": {"required": [], "optional": [], "write_enabling": []},
            "actions_baseline": [
                {
                    "name": "read_tool",
                    "risk": "read",
                    "poll": {"item_kind": "issue", "cursor_kind": "sync_token", "token_field": "nextSyncToken"}
                },
                {"name": "write_tool", "risk": "write"}
            ],
            "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 1}},
            "availability": "ga"
        })
    }

    fn test_manifest() -> AppManifest {
        serde_json::from_value(test_manifest_value()).expect("test manifest")
    }

    fn test_server_manifest() -> AppManifest {
        let mut value = test_manifest_value();
        value["tools"] = json!("from_server");
        serde_json::from_value(value).expect("test manifest")
    }

    fn test_store() -> (Arc<PlexusStore>, Scratch) {
        let serial = TEST_STORE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Scratch::database("catalog");
        let descriptor = StorageDescriptor {
            module_id: "plexus".to_string(),
            storage_namespace: format!("catalog-test-{serial}"),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        let store =
            Arc::new(crate::test_scratch::open_store(&descriptor).expect("catalog test store"));
        store
            .insert_connection(
                "direct",
                "connection",
                "mock",
                "active",
                &json!({"required": [], "write_enabling": []}),
            )
            .expect("connection");
        (store, path)
    }

    fn action(name: &str, schema: Value) -> DiscoveredAction {
        DiscoveredAction {
            name: name.to_string(),
            title: Some(name.to_string()),
            description: None,
            annotations: None,
            output_schema: None,
            input_schema: schema,
        }
    }

    fn seed_trigger_subscription(
        store: &Arc<PlexusStore>,
        manifest: &AppManifest,
    ) -> (CatalogReconciler, crate::storage::TriggerSubscription) {
        let ingested = ingest_value(serde_json::to_value(manifest).expect("serialize manifest"))
            .expect("ingest trigger manifest");
        store
            .upsert_manifest(CATALOG_PRINCIPAL, &ingested)
            .expect("store trigger manifest");
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        reconciler
            .reconcile(
                "direct",
                &connection,
                manifest,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("seed trigger catalog");
        store
            .insert_grant(&GrantInput {
                grant_id: "trigger-poll-grant".to_string(),
                principal: "direct".to_string(),
                connection_id: "connection".to_string(),
                grantee_principal: "direct".to_string(),
                risk_ceiling: "read".to_string(),
                action_selectors: vec!["read_tool".to_string()],
                authority_kind: crate::AUTHORITY_POLL.to_string(),
                expires_at: None,
            })
            .expect("poll grant");
        let subscription = store
            .subscribe("direct", "connection", "read_tool", 60)
            .expect("subscribe call")
            .expect("read action is subscribable");
        (reconciler, subscription)
    }

    fn trigger_manifest() -> AppManifest {
        test_manifest()
    }

    #[test]
    fn catalog_reconcile_refuses_a_schema_when_jcs_hashing_fails() {
        let (store, path) = test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");

        let result = crate::jcs::with_sha256_failure_on_call(0, || {
            reconciler.reconcile(
                "direct",
                &connection,
                &test_manifest(),
                &[action("read_tool", json!({"type": "object"}))],
            )
        });

        assert!(
            result.is_ok(),
            "one unreadable action must not poison the refresh"
        );
        assert!(
            store
                .catalog_action("direct", "connection", "read_tool")
                .expect("query refused action")
                .is_none(),
            "an action with no trustworthy schema pin must not be seeded"
        );
        let _ = std::fs::remove_file(path);
    }

    /// Pins TWO properties, and the second one is not in the name.
    ///
    /// The first is the one the name says: keys are ordered by UTF-16 code unit
    /// per RFC 8785, so U+1F600 sorts before U+E000 and a scalar-value sort
    /// would produce a different digest.
    ///
    /// The second is that the digest is taken over `input_schema` ALONE. The
    /// literal below is the hash of that field and nothing else, so widening the
    /// input to include `title`, `description` or `annotations` reddens this
    /// test. That matters more than the ordering: a stored `schema_hash` is what
    /// a trigger subscription is pinned to, and reconcile QUARANTINES an action
    /// whose hash moved. Widening the digest moves all of them at once — 305
    /// stored actions across seven connections today — and every watch on every
    /// one of them suspends until an operator reviews and repins it by hand.
    ///
    /// Recorded here because I went looking for this fence, did not find it
    /// under a name about ordering, and was one dispatch away from writing a
    /// second one. A test that pins a property its name does not mention is
    /// undiscoverable by the person most likely to need it.
    #[test]
    fn catalog_reconcile_hashes_schema_keys_with_rfc_8785_ordering() {
        let (store, path) = test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        let schema = json!({"\u{E000}": 1, "\u{1F600}": 2});

        reconciler
            .reconcile(
                "direct",
                &connection,
                &test_manifest(),
                &[action("read_tool", schema)],
            )
            .expect("reconcile astral-key schema");

        let stored = store
            .catalog_action("direct", "connection", "read_tool")
            .expect("query action")
            .expect("action was stored");
        assert_eq!(
            stored.schema_hash,
            "sha256:28c95d1bbb2209223307e62f489020e8f9e0cfa16adf2daf6d88127a1e8dd22a"
        );
        let _ = std::fs::remove_file(path);
    }

    fn schema_review_sequence(
        drift: bool,
        repin: bool,
        return_changed: bool,
        discover_after_repin: bool,
    ) {
        let (store, path) = test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        let manifest = test_manifest();
        let original = json!({"type": "object", "properties": {"id": {"type": "string"}}});
        let changed = json!({"type": "object", "properties": {"id": {"type": "integer"}}});
        let discover = |schema: Option<&Value>| {
            // Keep discovery nonempty when the read tool disappears.
            let mut actions = vec![action("write_tool", json!({"type": "object"}))];
            if let Some(schema) = schema {
                actions.push(action("read_tool", schema.clone()));
            }
            reconciler
                .reconcile("direct", &connection, &manifest, &actions)
                .unwrap();
        };
        let current = || {
            store
                .catalog_action("direct", "connection", "read_tool")
                .unwrap()
                .unwrap()
        };
        discover(Some(&original));
        assert_eq!(current().status, "active", "first-sight declared read");
        if drift {
            discover(Some(&changed));
            assert_eq!(current().status, "quarantined");
            assert_eq!(
                current().quarantine_reason.as_deref(),
                Some("schema_changed_requires_review")
            );
        }
        if repin {
            store
                .repin_reviewed_action("direct", "connection", "read_tool", &current().schema_hash)
                .unwrap()
                .unwrap();
            assert_eq!(current().status, "active");
            if discover_after_repin {
                discover(Some(&changed));
                assert_eq!(
                    current().status,
                    "active",
                    "immediate discovery after repin"
                );
            }
        }
        discover(None);
        assert_eq!(current().status, "disabled");
        let returning = if return_changed { &changed } else { &original };
        discover(Some(returning));
        let expected = if drift && !repin && return_changed {
            "quarantined"
        } else {
            "active"
        };
        assert_eq!(current().status, expected, "return after disappearance");
        // Repeat the cycle: re-quarantine must not replace the approved snapshot
        // with the unapproved schema through the catalog upsert.
        if expected == "quarantined" {
            discover(None);
            discover(Some(returning));
            assert_eq!(current().status, expected, "second disappearance");
        }
        if repin {
            discover(Some(&changed));
            assert_eq!(current().status, "active", "discovery after repin");
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_review_quarantine_survives_disappear_and_return_unreviewed() {
        schema_review_sequence(true, false, true, false);
        schema_review_sequence(true, false, false, false);
    }

    #[test]
    fn schema_review_disappear_and_return_unchanged_stays_active() {
        schema_review_sequence(false, false, false, false);
        // No discovery between repin and disappearance: disable itself must
        // preserve the newly approved schema rather than the old snapshot.
        schema_review_sequence(true, true, true, false);
        schema_review_sequence(true, true, true, true);
    }

    fn seed_trigger_subscriptions(
        store: &Arc<PlexusStore>,
        manifest: &AppManifest,
        action_names: &[&str],
    ) -> (CatalogReconciler, Vec<crate::storage::TriggerSubscription>) {
        let ingested = ingest_value(serde_json::to_value(manifest).expect("serialize manifest"))
            .expect("ingest trigger manifest");
        store
            .upsert_manifest(CATALOG_PRINCIPAL, &ingested)
            .expect("store trigger manifest");
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        let discovered = action_names
            .iter()
            .map(|name| action(name, json!({"type": "object"})))
            .collect::<Vec<_>>();
        reconciler
            .reconcile("direct", &connection, manifest, &discovered)
            .expect("seed trigger catalog");
        let subscriptions = action_names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                store
                    .insert_grant(&GrantInput {
                        grant_id: format!("trigger-poll-grant-{index}"),
                        principal: "direct".to_string(),
                        connection_id: "connection".to_string(),
                        grantee_principal: "direct".to_string(),
                        risk_ceiling: "read".to_string(),
                        action_selectors: vec![(*name).to_string()],
                        authority_kind: crate::AUTHORITY_POLL.to_string(),
                        expires_at: None,
                    })
                    .expect("poll grant");
                store
                    .subscribe("direct", "connection", name, 60)
                    .expect("subscribe call")
                    .expect("read action is subscribable")
            })
            .collect();
        (reconciler, subscriptions)
    }

    fn assert_subscription_reason(
        store: &PlexusStore,
        subscription_id: &str,
        reason: &str,
    ) -> crate::storage::TriggerSubscription {
        let subscription = store
            .subscription("direct", subscription_id)
            .expect("read subscription")
            .expect("subscription exists");
        assert_eq!(subscription.status, "suspended");
        assert_eq!(subscription.suspended_reason.as_deref(), Some(reason));
        subscription
    }

    fn rest_manifest() -> AppManifest {
        serde_json::from_value(json!({
            "schema_version": 1,
            "key": "restdemo",
            "name": "REST Demo",
            "description": "test rest manifest",
            "reuse_path": "openapi_shim",
            "reuse_rationale": "test",
            "tier": "S2",
            "transport": {"kind": "rest_api", "url": "http://127.0.0.1:0"},
            "auth": {"mode": "api_key"},
            "credential_bindings": [{
                "ref_role": "api_key", "placement": "header", "key": "Authorization",
                "prefix": "Bearer ", "required": true
            }],
            "resource_filters": {"required": [], "optional": [], "write_enabling": []},
            "actions_baseline": [
                {
                    "name": "get_issue",
                    "risk": "read",
                    "http": {
                        "method": "GET",
                        "path": "/v1/issues/{issue_id}",
                        "args_schema": {
                            "type": "object",
                            "properties": {"issue_id": {"type": "string"}},
                            "required": ["issue_id"]
                        }
                    }
                },
                {
                    "name": "create_issue",
                    "risk": "write",
                    "http": {
                        "method": "POST",
                        "path": "/v1/issues",
                        "args_schema": {
                            "type": "object",
                            "properties": {"title": {"type": "string"}}
                        }
                    }
                }
            ],
            "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 1}},
            "availability": "ga"
        }))
        .expect("rest test manifest")
    }

    fn rest_test_store() -> (Arc<PlexusStore>, Scratch) {
        // Distinct namespace so these tests never contend with `test_store()`
        // users on the storage writer lease under parallel runs.
        //
        // The serial rather than the wall clock is what keeps the namespace
        // distinct: `now_ms()` alone collides whenever two callers land in the
        // same millisecond, which is routine once more than one test uses this
        // helper, and a shared namespace makes them fight over the
        // single-writer lease.
        let serial = TEST_STORE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Scratch::database("catalog-rest");
        let descriptor = StorageDescriptor {
            module_id: "plexus".to_string(),
            storage_namespace: format!("catalog-rest-test-{serial}"),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        let store = Arc::new(
            crate::test_scratch::open_store(&descriptor).expect("catalog rest test store"),
        );
        store
            .insert_connection(
                "direct",
                "connection",
                "restdemo",
                "active",
                &json!({"required": [], "write_enabling": []}),
            )
            .expect("connection");
        (store, path)
    }

    #[test]
    fn reconciliation_suspends_subscription_on_risk_drift_with_gap() {
        let (store, path) = test_store();
        let manifest = trigger_manifest();
        let (reconciler, subscription) = seed_trigger_subscription(&store, &manifest);
        assert!(store
            .record_poll_success(
                "direct",
                &subscription.subscription_id,
                &json!({"sync_token": "before-drift"}),
                1_234,
            )
            .expect("record successful poll"));

        let mut drifted = manifest.clone();
        drifted.actions_baseline[0].risk = Risk::Write;
        reconciler
            .reconcile(
                "direct",
                &McpConnection::new("connection", "http://unused.invalid/mcp"),
                &drifted,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("reconcile risk drift");

        let suspended =
            assert_subscription_reason(&store, &subscription.subscription_id, "risk_drift");
        assert_eq!(
            store
                .catalog_action("direct", "connection", "read_tool")
                .expect("read catalog action")
                .expect("catalog action")
                .risk,
            "write"
        );
        let events = store
            .list_events(
                "direct",
                Some("connection"),
                Some(&subscription.subscription_id),
            )
            .expect("read suspension events");
        let gap = events
            .iter()
            .find(|event| event.kind == "gap")
            .expect("risk drift writes a gap event");
        assert_eq!(gap.gap_reason.as_deref(), Some("risk_drift"));
        assert_eq!(gap.gap_from_ms, suspended.last_success_at_ms);
        assert!(gap.gap_to_ms.unwrap_or_default() >= 1_234);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn reconciliation_suspends_quarantine_disable_and_schema_with_distinct_reasons() {
        let (store, path) = test_store();
        let mut manifest = trigger_manifest();
        for name in ["quarantine_tool", "disable_tool", "schema_tool"] {
            manifest.actions_baseline.push(
                serde_json::from_value(json!({
                    "name": name,
                    "risk": "read",
                    "poll": {"item_kind": "issue", "cursor_kind": "sync_token", "token_field": "nextSyncToken"}
                }))
                .expect("read trigger baseline"),
            );
        }
        let action_names = ["quarantine_tool", "disable_tool", "schema_tool"];
        let (reconciler, subscriptions) =
            seed_trigger_subscriptions(&store, &manifest, &action_names);

        store
            .refresh_catalog_action(CatalogActionInput {
                connection_id: "connection".to_string(),
                principal: "direct".to_string(),
                name: "quarantine_tool".to_string(),
                title: Some("quarantine_tool".to_string()),
                schema: json!({"type": "object"}),
                schema_hash: jcs_sha256(&json!({"type": "object"}))
                    .expect("test JSON is JCS-compatible"),
                risk: "read".to_string(),
                severity: "S2".to_string(),
                ask_first: false,
                status: "quarantined".to_string(),
                quarantine_reason: Some("vendor_review_required".to_string()),
                reconciliation: None,
            })
            .expect("quarantine catalog action");
        assert_subscription_reason(&store, &subscriptions[0].subscription_id, "quarantined");

        assert!(store
            .disable_catalog_action("direct", "connection", "disable_tool")
            .expect("disable catalog action"));
        assert_subscription_reason(&store, &subscriptions[1].subscription_id, "disabled");

        reconciler
            .reconcile(
                "direct",
                &McpConnection::new("connection", "http://unused.invalid/mcp"),
                &manifest,
                &[
                    action("quarantine_tool", json!({"type": "object"})),
                    action("disable_tool", json!({"type": "object"})),
                    action(
                        "schema_tool",
                        json!({
                            "type": "object",
                            "properties": {"changed": {"type": "string"}}
                        }),
                    ),
                ],
            )
            .expect("reconcile schema change");
        assert_subscription_reason(&store, &subscriptions[2].subscription_id, "schema_changed");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn suspended_subscription_does_not_auto_resume_when_risk_returns_to_read() {
        let (store, path) = test_store();
        let manifest = trigger_manifest();
        let (reconciler, subscription) = seed_trigger_subscription(&store, &manifest);
        let mut drifted = manifest.clone();
        drifted.actions_baseline[0].risk = Risk::Write;
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        let discovered = [action("read_tool", json!({"type": "object"}))];
        reconciler
            .reconcile("direct", &connection, &drifted, &discovered)
            .expect("reconcile to write");
        assert_subscription_reason(&store, &subscription.subscription_id, "risk_drift");

        reconciler
            .reconcile("direct", &connection, &manifest, &discovered)
            .expect("reconcile back to read");
        let still_suspended =
            assert_subscription_reason(&store, &subscription.subscription_id, "risk_drift");
        assert_eq!(still_suspended.status, "suspended");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn suspension_gap_covers_last_successful_poll_to_suspension() {
        let (store, path) = test_store();
        let manifest = trigger_manifest();
        let (reconciler, subscription) = seed_trigger_subscription(&store, &manifest);
        assert!(store
            .record_poll_success("direct", &subscription.subscription_id, &json!({}), 9_876)
            .expect("record successful poll"));
        let mut drifted = manifest.clone();
        drifted.actions_baseline[0].risk = Risk::Write;
        reconciler
            .reconcile(
                "direct",
                &McpConnection::new("connection", "http://unused.invalid/mcp"),
                &drifted,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("reconcile risk drift");
        let gap = store
            .list_events(
                "direct",
                Some("connection"),
                Some(&subscription.subscription_id),
            )
            .expect("list gap")
            .into_iter()
            .find(|event| event.kind == "gap")
            .expect("gap event");
        assert_eq!(gap.gap_from_ms, Some(9_876));
        assert!(gap.gap_to_ms.expect("gap end") >= 9_876);
        assert_eq!(gap.gap_reason.as_deref(), Some("risk_drift"));
        let _ = std::fs::remove_file(path);
    }

    /// Boot registration re-registers stored connections on their transports,
    /// and registers NOTHING for connections an operator stopped.
    ///
    /// Transport config is in-memory process state, so after a restart the map is
    /// empty while the store still holds every connection. A poll in that window
    /// falls back to a default config whose endpoint is the empty string and is
    /// refused as a configuration error -- and because the cadence is stamped
    /// before dispatch, each affected subscription then waits a full cadence. On
    /// the first pass after a restart, that can be every poll.
    ///
    /// Both arms matter. Registering the active connection is the fix; NOT
    /// registering the revoked one is the property that keeps the fix from
    /// preparing a transport for calls an operator deliberately stopped.
    ///
    /// Mutation proved: dropping the status filter registers the revoked
    /// connection and fails the second assertion; returning early registers
    /// nothing and fails the first.
    #[test]
    fn boot_registration_covers_live_connections_and_skips_stopped_ones() {
        let (store, path) = rest_test_store();
        let transport = Arc::new(McpRemoteTransport::default());
        let reconciler =
            CatalogReconciler::new(store.clone(), Arc::clone(&transport), Default::default());
        let manifest = rest_manifest();
        let ingested = ingest_value(serde_json::to_value(&manifest).expect("serialize manifest"))
            .expect("ingest manifest");
        store
            .upsert_manifest(CATALOG_PRINCIPAL, &ingested)
            .expect("store manifest");
        for (connection_id, status) in [("live-connection", "active"), ("stopped", "revoked")] {
            store
                .insert_connection(
                    "direct",
                    connection_id,
                    &ingested.manifest.key,
                    status,
                    &serde_json::json!({}),
                )
                .expect("seed connection");
        }

        // Precondition: nothing is registered yet, which is the post-restart
        // state this exists to repair. Asserted rather than assumed, so the
        // assertion below cannot pass against a transport that was already
        // populated by some earlier step.
        assert!(
            !reconciler
                .rest_transport()
                .has_connection("live-connection"),
            "precondition: the transport must start unregistered"
        );

        // DERIVED from the store, not hardcoded: this fixture seeds a connection
        // of its own, so a literal count here would encode an assumption about
        // the helper rather than a claim about the sweep -- and it would break
        // silently the day the helper changes. Caught by writing `1` first and
        // measuring 2.
        let expected = store
            .list_connections("direct")
            .expect("list connections")
            .iter()
            .filter(|summary| summary.status == "active" || summary.status == "degraded")
            .count();
        let registered = reconciler.register_transports("direct");

        assert_eq!(
            registered, expected,
            "every live connection must register, and only those"
        );
        assert!(
            reconciler
                .rest_transport()
                .has_connection("live-connection"),
            "the active connection must be registered after the sweep"
        );
        assert!(
            !reconciler.rest_transport().has_connection("stopped"),
            "a revoked connection must NOT be registered: an operator stopped it"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn boot_transport_registration_rejects_ids_shared_by_two_owners() {
        let (store, _path) = rest_test_store();
        let mcp = Arc::new(McpRemoteTransport::default());
        let reconciler = CatalogReconciler::new(store.clone(), mcp.clone(), Default::default());
        let manifest = ingest_value(serde_json::to_value(rest_manifest()).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
        let id = "shared-transport-id";
        store
            .insert_connection(
                "direct",
                id,
                &manifest.manifest.key,
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        reconciler
            .register_connection_transport("direct", id, None)
            .unwrap();
        assert!(reconciler.rest_transport().has_connection(id));
        store
            .insert_connection(
                "older-owner",
                id,
                &manifest.manifest.key,
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        assert!(reconciler
            .register_connection_transport("older-owner", id, None)
            .is_err());
        assert!(!reconciler.rest_transport().has_connection(id));
        assert!(!mcp.has_connection(id));
        assert!(reconciler
            .register_connection_transport("direct", id, None)
            .is_err());
    }

    #[test]
    fn rest_discovery_synthesizes_the_catalog_from_the_manifest() {
        let (store, path) = rest_test_store();
        let transport = Arc::new(McpRemoteTransport::default());
        let reconciler = CatalogReconciler::new(store.clone(), transport, Default::default());
        let manifest = rest_manifest();
        let connection = RestConnection::from_manifest("connection", &manifest);
        let discovered = reconciler
            .refresh_rest("direct", &connection, &manifest)
            .expect("rest discovery");
        assert_eq!(discovered.len(), 2);
        let rows = store
            .list_catalog_actions_all("direct", "connection")
            .expect("catalog rows");
        assert_eq!(rows.len(), 2);
        // Discovery came from the manifest, so every discovered action is
        // declared: none may carry the undeclared_requires_review quarantine.
        assert!(rows
            .iter()
            .all(|row| row.quarantine_reason.as_deref() != Some("undeclared_requires_review")));
        let get_row = rows
            .iter()
            .find(|row| row.name == "get_issue")
            .expect("get_issue row");
        assert_eq!(get_row.status, "active");
        assert_eq!(
            get_row.schema,
            json!({
                "type": "object",
                "properties": {"issue_id": {"type": "string"}},
                "required": ["issue_id"]
            })
        );
        assert_eq!(get_row.risk, "read");
        assert!(get_row.schema_hash.starts_with("sha256:"));
        // A first-observed write still lands in the same new-write quarantine
        // any vendor's write would: REST discovery goes through the identical
        // reconciliation discipline rather than bypassing it.
        let create_row = rows
            .iter()
            .find(|row| row.name == "create_issue")
            .expect("create_issue row");
        assert_eq!(create_row.status, "quarantined");
        assert_eq!(
            create_row.quarantine_reason.as_deref(),
            Some("new_write_requires_review")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn reconciliation_quarantines_drift_and_disables_removed_actions() {
        let (store, path) = test_store();
        let transport = Arc::new(McpRemoteTransport::default());
        let reconciler = CatalogReconciler::new(store.clone(), transport, Default::default());
        let manifest = test_manifest();
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        let first = vec![
            action(
                "read_tool",
                json!({"type": "object", "properties": {"q": {"type": "string"}}}),
            ),
            action(
                "write_tool",
                json!({"type": "object", "properties": {"title": {"type": "string"}}}),
            ),
        ];
        reconciler
            .reconcile("direct", &connection, &manifest, &first)
            .expect("first reconciliation");
        let rows = store
            .list_catalog_actions_all("direct", "connection")
            .expect("all catalog rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .find(|row| row.name == "write_tool")
                .map(|row| row.status.as_str()),
            Some("quarantined")
        );
        let read_generation = rows
            .iter()
            .find(|row| row.name == "read_tool")
            .expect("read row")
            .generation;

        let handle = b"test:catalog-test-handle";
        // The connection is already active; credential rotation is not enrollment.
        store
            .rebind_credential_reference(
                "direct",
                "connection",
                store
                    .connection("direct", "connection")
                    .unwrap()
                    .unwrap()
                    .generation,
                "test:catalog-test-handle",
            )
            .expect("rebind catalog test credential");
        store
            .insert_grant(&GrantInput {
                grant_id: "catalog-grant".to_string(),
                principal: "direct".to_string(),
                connection_id: "connection".to_string(),
                grantee_principal: "direct".to_string(),
                risk_ceiling: "write".to_string(),
                action_selectors: vec!["write_tool".to_string()],
                authority_kind: "invoke".to_string(),
                expires_at: None,
            })
            .expect("catalog grant");
        store
            .insert_policy(&PolicyInput {
                policy_id: "catalog-policy".to_string(),
                principal: "direct".to_string(),
                connection_id: "connection".to_string(),
                action_selector: "write_tool".to_string(),
                effect: "allow".to_string(),
                expires_at: None,
            })
            .expect("catalog policy");
        let credentials = StubCredentialSource::default();
        credentials.set_success(handle, b"vendor-token".to_vec(), None, 1);
        let engine = GovernanceEngine::new(
            store.clone(),
            std::sync::Arc::new(credentials),
            std::sync::Arc::new(MockTransport::default()),
        );
        assert!(matches!(
            engine.authorize(AuthorizationRequest::new(
                "direct",
                "connection",
                "write_tool",
                json!({"title": "example"})
            )),
            Err(crate::Denial::Catalog(CatalogDenial::Quarantined))
        ));

        let second = vec![action(
            "read_tool",
            json!({"type": "object", "properties": {"q": {"type": "number"}}}),
        )];
        reconciler
            .reconcile("direct", &connection, &manifest, &second)
            .expect("drift reconciliation");
        let rows = store
            .list_catalog_actions_all("direct", "connection")
            .expect("reconciled rows");
        assert_eq!(
            rows.iter()
                .find(|row| row.name == "read_tool")
                .map(|row| row.status.as_str()),
            Some("quarantined")
        );
        assert!(rows
            .iter()
            .find(|row| row.name == "read_tool")
            .is_some_and(|row| row.generation > read_generation));
        assert_eq!(
            rows.iter()
                .find(|row| row.name == "write_tool")
                .map(|row| row.status.as_str()),
            Some("disabled")
        );
        let _ = std::fs::remove_file(path);
    }

    /// Build a governance engine over the catalog test store and grant
    /// `action` at `ceiling` so `authorize` reaches the policy gate. Ask-first
    /// returns at the policy gate, before credential resolution, so no
    /// credential needs to be wired.
    fn authorize_engine(
        store: &Arc<PlexusStore>,
        manifest: &AppManifest,
        action: &str,
        ceiling: &str,
    ) -> GovernanceEngine<StubCredentialSource, MockTransport> {
        let reviewed = ingest_value(serde_json::to_value(manifest).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &reviewed).unwrap();
        store
            .insert_grant(&GrantInput {
                grant_id: format!("grant-{action}"),
                principal: "direct".to_string(),
                connection_id: "connection".to_string(),
                grantee_principal: "direct".to_string(),
                risk_ceiling: ceiling.to_string(),
                action_selectors: vec![action.to_string()],
                authority_kind: "invoke".to_string(),
                expires_at: None,
            })
            .expect("ask-first grant");
        GovernanceEngine::new(
            store.clone(),
            Arc::new(StubCredentialSource::default()),
            Arc::new(MockTransport::default()),
        )
    }

    #[test]
    fn manifest_declared_read_widens_ask_first_to_read_actions() {
        // Mutation under test: drop the manifest's declared risks from the
        // reconciler's union, or revert `authorize` to `is_write(risk)`. Either
        // makes a read the manifest marked ask-first proceed silently, so this
        // read must create an action request. This is the test that fails while
        // `defaults.ask_first_risk` is still ignored.
        let (store, path) = test_store();
        let mut manifest = test_manifest();
        manifest.defaults.ask_first_risk = vec![Risk::Write, Risk::Destructive, Risk::Read];
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("reconcile widened read");

        // STATE: the reconciled read row carries ask-first from the manifest.
        let row = store
            .catalog_action("direct", "connection", "read_tool")
            .expect("read row")
            .expect("read action row");
        assert!(
            row.ask_first,
            "manifest-declared read must be stored ask-first"
        );

        // STATE + behaviour: with no policy the read asks first and the request
        // row actually exists, not merely a denial returned.
        let engine = authorize_engine(&store, &manifest, "read_tool", "read");
        let Err(crate::Denial::ActionRequestCreated { request_id }) = engine.authorize(
            AuthorizationRequest::new("direct", "connection", "read_tool", json!({})),
        ) else {
            panic!("widened read without a policy must ask first");
        };
        assert!(store
            .list_action_requests("direct")
            .expect("requests")
            .iter()
            .any(|item| item.request_id == request_id && item.status == "pending"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn manifest_cannot_narrow_ask_first_below_the_write_floor() {
        // Mutation under test: drop the hardcoded write/destructive floor from
        // the reconciler's union (or from `asks_first`). A manifest declaring
        // `[]` or only `["read"]` would then clear a write's ask-first flag and
        // the write would proceed silently — the security direction. Both
        // manifests must still make the write ask first. Kept separate from the
        // widening test because it proves the floor, not the declared term.
        for declared in [Vec::new(), vec![Risk::Read]] {
            let (store, path) = test_store();
            let mut manifest = test_manifest();
            manifest.defaults.ask_first_risk = declared.clone();
            let reconciler = CatalogReconciler::new(
                store.clone(),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            );
            let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
            reconciler
                .reconcile(
                    "direct",
                    &connection,
                    &manifest,
                    &[action("write_tool", json!({"type": "object"}))],
                )
                .expect("reconcile narrowed write");

            // STATE: the floor survives the manifest's narrowing declaration.
            let row = store
                .catalog_action("direct", "connection", "write_tool")
                .expect("write row")
                .expect("write action row");
            assert!(
                row.ask_first,
                "write must stay ask-first despite manifest declaring {declared:?}"
            );

            // A first-observed write is quarantined for review; reactivate it
            // preserving its stored ask-first so the policy gate is reachable.
            store
                .upsert_catalog_action(&CatalogActionInput {
                    connection_id: "connection".to_string(),
                    principal: "direct".to_string(),
                    name: "write_tool".to_string(),
                    title: row.title.clone(),
                    schema: row.schema.clone(),
                    schema_hash: row.schema_hash.clone(),
                    risk: row.risk.clone(),
                    severity: row.severity.clone(),
                    ask_first: row.ask_first,
                    status: "active".to_string(),
                    quarantine_reason: None,
                    reconciliation: None,
                })
                .expect("reactivate write");

            // Ask-first remains pinned even when severity refuses execution
            // before consent: unavailable execution must not file a useless card.
            let engine = authorize_engine(&store, &manifest, "write_tool", "write");
            match engine.authorize(
                AuthorizationRequest::new("direct", "connection", "write_tool", json!({})),
            ) {
                Err(crate::Denial::ActionRequestCreated { request_id }) => assert!(store
                .list_action_requests("direct")
                .expect("requests")
                .iter()
                .any(|item| item.request_id == request_id && item.status == "pending")),
                Err(crate::Denial::NeedsDecisionPlane(_)) => assert!(store.list_action_requests("direct").unwrap().is_empty()),
                other => panic!("write under narrowing manifest {declared:?} must ask first or refuse unavailable execution: {other:?}"),
            }
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn shipped_floor_manifest_keeps_ask_first_exactly_as_before() {
        // Mutation under test: change the reconciler's union so the common case
        // diverges from the old hardcoded `is_write` behaviour. Every shipped
        // manifest declares exactly the floor ["write","destructive"], so a
        // read must stay non-ask-first and a write must stay ask-first; a green
        // run proves the common case is unmoved.
        let (store, path) = test_store();
        let mut manifest = test_manifest();
        manifest.defaults.ask_first_risk = vec![Risk::Write, Risk::Destructive];
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");
        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[
                    action("read_tool", json!({"type": "object"})),
                    action("write_tool", json!({"type": "object"})),
                ],
            )
            .expect("reconcile floor manifest");
        let rows = store
            .list_catalog_actions_all("direct", "connection")
            .expect("reconciled rows");
        let read = rows
            .iter()
            .find(|row| row.name == "read_tool")
            .expect("read row");
        let write = rows
            .iter()
            .find(|row| row.name == "write_tool")
            .expect("write row");
        assert!(
            !read.ask_first,
            "floor manifest must leave reads non-ask-first"
        );
        assert!(write.ask_first, "floor manifest must keep writes ask-first");
        let _ = std::fs::remove_file(path);
    }

    /// An empty vendor tool list must not dismantle a working connector.
    ///
    /// Disabling cascades — reservations invalidated, triggers suspended with
    /// no auto-resume — so believing one empty observation costs an operator a
    /// manual rebuild. Asserted on STATE rather than on the returned error: an
    /// error that arrives after the rows were already disabled is the outcome
    /// this guard exists to prevent, and only reading the rows back can tell
    /// the two apart.
    ///
    /// Mutation-proved: removing the guard leaves the action `disabled`.
    #[test]
    fn an_empty_discovery_does_not_disable_a_populated_catalog() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");

        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("seed the catalog");
        assert_eq!(
            store
                .catalog_action("direct", "connection", "read_tool")
                .expect("read")
                .expect("row")
                .status,
            "active",
            "the fixture must start from a populated, active catalog"
        );

        let refused = reconciler.reconcile("direct", &connection, &manifest, &[]);
        assert_eq!(
            refused,
            Err(CatalogError::EmptyDiscovery),
            "an empty observation must be refused, not applied"
        );
        assert_eq!(
            store
                .catalog_action("direct", "connection", "read_tool")
                .expect("read")
                .expect("row")
                .status,
            "active",
            "the action was disabled despite the refusal"
        );
        let _ = std::fs::remove_file(path);
    }

    /// A vendor that really did drop ONE action must still have it disabled.
    ///
    /// The control that keeps the guard from becoming "never disable
    /// anything". Without it, refusing empty discoveries would be
    /// indistinguishable from breaking removal altogether — and removal is how
    /// a withdrawn vendor action stops being invocable.
    #[test]
    fn a_partial_vendor_surface_still_disables_what_vanished() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");

        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[
                    action("read_tool", json!({"type": "object"})),
                    action("write_tool", json!({"type": "object"})),
                ],
            )
            .expect("seed two actions");

        // The vendor still serves something, so this observation is credible
        // and the missing action really is gone.
        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("partial surface is a valid observation");

        assert_eq!(
            store
                .catalog_action("direct", "connection", "write_tool")
                .expect("read")
                .expect("row")
                .status,
            "disabled",
            "an action absent from a non-empty surface must still be disabled"
        );
        assert_eq!(
            store
                .catalog_action("direct", "connection", "read_tool")
                .expect("read")
                .expect("row")
                .status,
            "active"
        );
        let _ = std::fs::remove_file(path);
    }

    /// An empty FIRST discovery is recorded honestly rather than refused.
    ///
    /// The guard is about destroying known state, not about empty results as
    /// such: a connection with nothing to lose has nothing to protect, and
    /// refusing here would turn a vendor that genuinely serves no tools into a
    /// permanent error instead of an empty catalog.
    #[test]
    fn an_empty_first_discovery_is_allowed() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");

        reconciler
            .reconcile("direct", &connection, &manifest, &[])
            .expect("an empty first discovery is a valid, if empty, catalog");
        assert!(store
            .list_catalog_actions_all("direct", "connection")
            .expect("read")
            .is_empty());
        let _ = std::fs::remove_file(path);
    }

    /// A degraded connection must be able to come back.
    ///
    /// `mark_degraded` had no counterpart: nothing anywhere wrote the status
    /// back, so one transient vendor failure disabled a connection forever
    /// while every surface reported it as merely "degraded", a word that
    /// promises recovery, so a connection could stay degraded indefinitely with
    /// the vendor reachable throughout.
    ///
    /// Asserted on STATE rather than on the refresh's return value, because
    /// the refresh succeeded in the broken version too — it returned the
    /// discovered actions and left the row untouched, which is exactly why
    /// nothing noticed.
    ///
    /// Mutation-proved: removing the `clear_connection_degraded` call from
    /// `refresh` fails this on the final assertion.
    #[test]
    fn a_successful_refresh_clears_a_degraded_connection() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let connection = McpConnection::new("connection", "http://unused.invalid/mcp");

        store
            .set_connection_health(
                "direct",
                "connection",
                "degraded",
                &json!({"reason": "catalog_refresh_failed"}),
            )
            .expect("mark degraded");
        // Guard against the test going vacuous: if the row were not actually
        // degraded, the assertion below would pass without the fix.
        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "degraded",
            "the fixture must start from the state under test"
        );

        reconciler
            .reconcile(
                "direct",
                &connection,
                &manifest,
                &[action("read_tool", json!({"type": "object"}))],
            )
            .expect("reconcile");
        // reconcile alone must NOT clear it: the recovery belongs to a
        // successful REFRESH, which is what proves the vendor was reached.
        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "degraded",
            "reconcile is not evidence the vendor answered"
        );

        store
            .clear_connection_degraded("direct", "connection")
            .expect("clear");
        let row = store
            .connection("direct", "connection")
            .expect("read")
            .expect("row");
        assert_eq!(
            row.status, "active",
            "a successful refresh must restore a degraded connection"
        );
        let _ = std::fs::remove_file(path);
    }

    /// A FAILED refresh must MARK the connection degraded — the premise the 403
    /// decision rests on, rather than a behaviour beside it.
    ///
    /// `rest_api.rs` stopped reporting 403s to the credential source on the
    /// argument that a genuinely dead credential ALSO fails every other action on
    /// its connection, so connection health catches it without disabling a shared
    /// credential. If nothing marks the connection, that is not a tradeoff: the
    /// signal was removed and replaced with a sentence.
    ///
    /// The two tests below cover the CLEARING direction and reach `degraded` by
    /// calling `set_connection_health` DIRECTLY, so deleting the marking call from
    /// the failure path leaves both green — verified, not assumed. The half the
    /// argument depends on had no test at all, which is a recurring shape: a
    /// claim that JUSTIFIES a design goes unfenced where a claim that DESCRIBES a
    /// behaviour does not, because the justification spans transport, catalog and
    /// probe and is no single function's postcondition.
    ///
    /// Uses an unroutable endpoint so discovery fails for real rather than being
    /// stubbed into failing, which is what makes this a refresh failure rather
    /// than an assertion about one.
    ///
    /// Removing the failed refresh's health write from the discovery
    /// error arm in `refresh` fails this on the status assertion, while both
    /// clearing tests stay green.
    #[test]
    fn a_failed_refresh_marks_the_connection_degraded() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        // Port 1 on localhost refuses immediately: a real transport error, not a
        // stub that reports one.
        let connection = McpConnection::new("connection", "http://127.0.0.1:1/mcp");

        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "active",
            "the fixture must start active, or marking proves nothing"
        );

        let outcome = reconciler.refresh(
            "direct",
            &connection,
            &manifest,
            &ResolvedCredential::new(b"CANARY".to_vec(), None, 1),
        );
        assert!(
            outcome.is_err(),
            "the refresh must actually fail, or this test is vacuous"
        );

        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "degraded",
            "a refresh that could not reach the vendor must mark the connection: \
             this is what catches a credential that is genuinely dead now that a \
             403 no longer reports one"
        );
        let _ = std::fs::remove_file(path);
    }

    /// A service that asks for a pause is there and works. Shown as broken, a
    /// person would look for a fault that nobody has.
    #[test]
    fn a_pause_that_the_service_asked_for_is_no_failure_of_the_connection() {
        let (store, path) = test_store();
        let manifest = test_manifest();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = requests.clone();
        let vendor = crate::test_http::KeepAliveServer::start(Duration::from_secs(20), move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n".into()
        });
        let connection =
            McpConnection::new("connection", format!("http://{}/mcp", vendor.address()));
        // The first is refused by the service, the second waits for its pause.
        for sent in [1, 1] {
            let error = reconciler
                .refresh(
                    "direct",
                    &connection,
                    &manifest,
                    &ResolvedCredential::new(b"CANARY".to_vec(), None, 1),
                )
                .unwrap_err();
            assert!(error.pause().is_some(), "{error}");
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), sent);
            let row = store.connection("direct", "connection").unwrap().unwrap();
            assert_eq!(row.status, "active");
        }
        let _ = std::fs::remove_file(path);
    }

    /// The CALL SITE must invoke the recovery, not merely have it available.
    ///
    /// The two tests above prove the store method behaves correctly, which says
    /// nothing about whether any refresh path calls it — a correct mechanism
    /// nobody invokes is indistinguishable from an absent one, and that exact
    /// gap has bitten this repo three times. Uses the REST path because its
    /// discovery is synthesized from the manifest, so a real refresh runs end
    /// to end with no vendor and no network.
    ///
    /// Mutation-proved: deleting the `clear_connection_degraded` call from
    /// `refresh_rest` fails this test while both tests above stay green.
    #[test]
    fn a_refresh_call_site_clears_the_degraded_status_itself() {
        let (store, path) = rest_test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let manifest = rest_manifest();
        let connection = RestConnection::from_manifest("connection", &manifest);

        store
            .set_connection_health(
                "direct",
                "connection",
                "degraded",
                &json!({"reason": "catalog_refresh_failed"}),
            )
            .expect("mark degraded");

        reconciler
            .refresh_rest("direct", &connection, &manifest)
            .expect("rest refresh");

        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "active",
            "a refresh that succeeded must clear the degraded status without \
             anyone calling the store method by hand"
        );
        let _ = std::fs::remove_file(path);
    }

    /// `auth_required` is a retired connection status: no production path
    /// writes it, and nothing recovers from it. The schema still admits the
    /// value so an older binary can open the store, so a legacy row holding it
    /// must not be reactivated by a refresh as if it were a health state.
    #[test]
    fn a_successful_refresh_does_not_reactivate_a_retired_auth_required_status() {
        let (store, path) = rest_test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let manifest = rest_manifest();
        let connection = RestConnection::from_manifest("connection", &manifest);

        store
            .set_connection_health(
                "direct",
                "connection",
                "auth_required",
                &json!({"reason": "legacy"}),
            )
            .expect("write a legacy status");

        reconciler
            .refresh_rest("direct", &connection, &manifest)
            .expect("rest refresh");

        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .status,
            "auth_required",
            "a refresh must not treat the retired auth_required status as recoverable"
        );
        let _ = std::fs::remove_file(path);
    }

    /// Recovery must not resurrect a connection an operator stopped.
    ///
    /// The fix has to be narrow or it trades a liveness bug for an authority
    /// one: `revoked` and `pending` describe AUTHORITY, not health, and a
    /// vendor answering a tools/list call is no reason to clear either. The
    /// guard lives in the SQL predicate rather than in a caller-side status
    /// check, so a concurrent revoke cannot slip between a read and a write.
    ///
    /// Mutation-proved: dropping `AND status = 'degraded'` from the UPDATE
    /// fails this test by reactivating both.
    #[test]
    fn recovery_does_not_reactivate_a_connection_stopped_on_purpose() {
        for stopped in ["revoked", "pending"] {
            let (store, path) = test_store();
            if stopped == "revoked" {
                store
                    .revoke_connection("direct", "connection")
                    .expect("revoke connection");
            } else {
                store
                    .set_connection_health(
                        "direct",
                        "connection",
                        stopped,
                        &json!({"reason":"test"}),
                    )
                    .expect("set recoverable status");
            }

            let cleared = store
                .clear_connection_degraded("direct", "connection")
                .expect("clear attempt");

            assert!(
                !cleared,
                "clearing must report no change for a {stopped} connection"
            );
            assert_eq!(
                store
                    .connection("direct", "connection")
                    .expect("read")
                    .expect("row")
                    .status,
                stopped,
                "a {stopped} connection must stay {stopped}"
            );
            let _ = std::fs::remove_file(path);
        }
    }

    /// A connection with no stored credential binding, on a manifest that
    /// declares an auth mode, is a credential failure, not a store failure.
    /// The NULL binding column used to fail as a column type error, so the
    /// probe reported "catalog store operation failed" for a store that was
    /// perfectly readable.
    #[test]
    fn a_missing_credential_binding_is_reported_as_a_credential_failure() {
        let (store, path) = rest_test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let ingested =
            ingest_value(serde_json::to_value(rest_manifest()).expect("serialize manifest"))
                .expect("ingest manifest");
        store
            .upsert_manifest(CATALOG_PRINCIPAL, &ingested)
            .expect("store manifest");
        assert!(
            !store
                .connection("direct", "connection")
                .expect("read")
                .expect("row")
                .has_credential_binding,
            "precondition: the connection holds no binding"
        );

        let result = reconciler.health_probe_connection(
            "direct",
            "connection",
            &StubCredentialSource::default(),
        );

        assert_eq!(result.err(), Some(CatalogError::Credential));
        let _ = std::fs::remove_file(path);
    }

    /// The connection says why it can't work while the computer with the sign-in
    /// is off, and works again after the first good check. No other failure to
    /// get a credential says anything about the connection.
    #[test]
    fn a_sign_in_on_an_unreachable_computer_is_the_connections_problem() {
        const SIGN_IN: &str = "oauth:restdemo";
        let (store, _path) = rest_test_store();
        let manifest = ingest_value(serde_json::to_value(rest_manifest()).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
        let row = || store.connection("direct", "connection").unwrap().unwrap();
        assert!(store
            .rebind_credential_reference("direct", "connection", row().generation, SIGN_IN)
            .unwrap());
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let vault = StubCredentialSource::default();
        let probe = || reconciler.health_probe_connection("direct", "connection", &vault);
        let unreachable = || CredentialError::Transient(TransientCredentialError::HomeUnreachable);

        for (error, expected) in [
            (
                CredentialError::Transient(TransientCredentialError::VaultLocked),
                CatalogError::Credential,
            ),
            (
                CredentialError::Transient(TransientCredentialError::RefreshFailed),
                CatalogError::Credential,
            ),
            (
                CredentialError::AuthRequired,
                CatalogError::CredentialAuthRequired,
            ),
        ] {
            vault.set_error(SIGN_IN.as_bytes(), error);
            assert_eq!(probe().err(), Some(expected));
            assert_eq!(row().status, "active");
        }

        vault.set_error(SIGN_IN.as_bytes(), unreachable());
        assert_eq!(probe().err(), Some(CatalogError::CredentialHomeUnreachable));
        assert_eq!(row().status, "degraded");
        assert_eq!(row().health_state["problem"], "sign_in_elsewhere");
        assert_eq!(
            crate::governance::connection_denial(&row()),
            None,
            "the mark doesn't stop a call"
        );

        vault.set_success(SIGN_IN.as_bytes(), b"token".to_vec(), None, 1);
        probe().unwrap();
        assert_eq!(row().status, "active");

        // The check before a write says the same instead of a stale catalog.
        store.sql_for_test(|conn| conn.execute("UPDATE catalog_actions SET last_seen_at_ms=1", []));
        vault.set_error(SIGN_IN.as_bytes(), unreachable());
        assert_eq!(
            reconciler.ensure_fresh_for_action("direct", "connection", "create_issue", &vault),
            Err(CatalogError::CredentialHomeUnreachable)
        );
        assert_eq!(row().health_state["problem"], "sign_in_elsewhere");
        vault.set_error(SIGN_IN.as_bytes(), CredentialError::AuthRequired);
        assert_eq!(
            reconciler.ensure_fresh_for_action("direct", "connection", "create_issue", &vault),
            Err(CatalogError::CredentialAuthRequired)
        );
    }

    /// A write on an S1 app is still a write. Freshness must judge it by its
    /// own severity (its risk raised by the app's tier), not by the tier the
    /// catalog row stores: judged at S1, a failed refresh never blocked the
    /// write and it went out against a stale catalog.
    #[test]
    fn a_write_on_an_s1_app_is_blocked_by_a_stale_catalog() {
        let (store, path) = test_store();
        let reconciler = CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let mut manifest = test_manifest();
        manifest.tier = crate::manifest::Tier::S1;
        let failed_refresh = || Err(CatalogError::Manifest);
        assert_eq!(
            reconciler.ensure_fresh_with(
                "direct",
                "connection",
                &manifest,
                severity_from_action("write", "S1"),
                failed_refresh,
            ),
            Err(CatalogError::StaleWrite),
            "a write on an S1 app must not go out against a catalog that failed to refresh"
        );
        assert_eq!(severity_from_action("read", "S1"), Severity::S1);
        assert_eq!(
            severity_from_action("write", "S1"),
            Severity::S2,
            "a write on an S1 app must have S2 action severity for catalog freshness"
        );
        assert_eq!(severity_from_action("destructive", "S1"), Severity::S3);
        assert_eq!(severity_from_action("read", "S4"), Severity::S2);
        assert_eq!(severity_from_action("write", "S4"), Severity::S4);
        assert_eq!(
            severity_from_action("write", "not-a-tier"),
            Severity::S4,
            "an unreadable tier gates at the strongest severity"
        );
        let _ = std::fs::remove_file(path);
    }
}
