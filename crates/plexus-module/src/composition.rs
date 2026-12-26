//! Runtime composition for the facade: credential source, MCP transport, and
//! catalog reconciler. Production wiring is fail-closed on the vault route;
//! stub credentials and mock transport are available only through explicit
//! test constructors.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use crate::fleet_guard::writing::OnCards;
use plexus_core::catalog::{check_local_server_entry, LocalMcpTransport};
use plexus_core::credentials::CLAUSTRUM_MODULE_ID;
use plexus_core::github::credential::{HandleCredentialPreparer, HandleCredentialProvider};
use plexus_core::storage::catalog_plugins::LocalServer;
use plexus_core::storage::github_store::GithubGovernanceSeams;
use plexus_core::usage::UsageDrain;
use plexus_core::web_search::WebSearchService;
use plexus_core::{
    AgentRegistry, CatalogReconciler, CatalogRefreshPolicy, CkcredCredentialSource, ConsentCards,
    CredentialSource, EntorhinalAgentRegistry, ExpectDigestSupport, FailClosedAgentRegistry,
    FailClosedCredentialSource, Freshness, GovernanceEngine, LocalRouteObserver,
    McpManagementReply, McpRemoteTransport, McpRouteError, McpRouteFrame, McpRoutePeer,
    McpRouteTransport, PlexusStore, RestTransport, SubcCkcredRoutePeer, SubcMcpRoutePeer,
    SubcPrefrontalRoutePeer, Transport, TransportRequest, TransportResponse,
};
#[cfg(any(test, feature = "test-support"))]
use plexus_core::{MockTransport, StubAgentRegistry, StubCredentialSource};
use subc_protocol::BindIdentity;

fn plexus_bind_identity() -> BindIdentity {
    BindIdentity::new("plexus", "module")
}

fn configured_peer<T, E>(result: Result<T, E>, role: &str, target: &str) -> Option<T> {
    match result {
        Ok(peer) => Some(peer),
        Err(_) => {
            // Called once per startup connection attempt, never by retry loops.
            // Peer error bodies and connection-file contents are not printable.
            tracing::warn!(
                target: "wire",
                role,
                target_module = %crate::diagnostic_label(target),
                "configured peer unavailable; keeping the route fail-closed"
            );
            None
        }
    }
}

/// Shared engine type used by the wire facade. Both production and test
/// constructors erase the concrete credential and transport types so the
/// handler code stays monomorphic.
pub type FacadeEngine = GovernanceEngine<dyn CredentialSource, dyn Transport>;

/// The module id of the supervised adapter that runs local MCP servers.
pub(crate) const LOCAL_MCP_ADAPTER_MODULE_ID: &str = "mcp-stdio-adapter";

/// The route peer for the local MCP adapter. Production connects it once at
/// composition; until then, and when the route cannot be opened, every
/// request is refused as not sent. Tests put a stand-in adapter in its place.
#[derive(Default)]
pub(crate) struct LocalAdapterPeer(std::sync::RwLock<Option<Arc<dyn McpRoutePeer>>>);

impl LocalAdapterPeer {
    pub(crate) fn set(&self, peer: Arc<dyn McpRoutePeer>) {
        if let Ok(mut slot) = self.0.write() {
            *slot = Some(peer);
        }
    }

    fn current(&self) -> Option<Arc<dyn McpRoutePeer>> {
        self.0.read().ok().and_then(|slot| slot.clone())
    }
}

impl McpRoutePeer for LocalAdapterPeer {
    fn call(&self, request: serde_json::Value) -> Result<McpRouteFrame, McpRouteError> {
        self.current().ok_or(McpRouteError::NotSent)?.call(request)
    }

    fn management(&self, request: serde_json::Value) -> Result<McpManagementReply, McpRouteError> {
        self.current()
            .ok_or(McpRouteError::NotSent)?
            .management(request)
    }
    fn expect_digest_support(&self) -> ExpectDigestSupport {
        self.current().map_or(ExpectDigestSupport::Unknown, |peer| {
            peer.expect_digest_support()
        })
    }
}

/// The owner of the local MCP adapter's connections. It supplies each
/// connection's reviewed digest for `expect_digest`, reads the adapter's entry
/// again after a tool call starts a program, and holds a server the adapter
/// says has changed. A connection whose entry cannot be read or matched is
/// taken off the route, so its calls fail closed until a discovery or boot
/// registration reads it again.
struct LocalServers {
    store: Arc<PlexusStore>,
    route: std::sync::Weak<LocalMcpTransport>,
}

impl LocalRouteObserver for LocalServers {
    fn expected_digest(&self, connection_id: &str) -> Option<String> {
        match self.store.local_server(LOCAL_SERVER_OWNER, connection_id) {
            Ok(LocalServer::Record(record)) => Some(record.reviewed_digest),
            _ => None,
        }
    }

    fn program_started(&self, connection_id: &str) {
        let Some(route) = self.route.upgrade() else {
            return;
        };
        if let Err(error) =
            check_local_server_entry(&self.store, &route, LOCAL_SERVER_OWNER, connection_id)
        {
            route.unregister_connection(connection_id);
            tracing::warn!(
                target: "catalog",
                %connection_id,
                %error,
                "local MCP server entry check after a program start failed; its calls are held until the entry is read again"
            );
        }
    }

    fn server_changed(&self, connection_id: &str) {
        if let Some(route) = self.route.upgrade() {
            route.unregister_connection(connection_id);
        }
        if let Err(error) =
            self.store
                .hold_local_server(LOCAL_SERVER_OWNER, connection_id, "server_changed")
        {
            tracing::warn!(
                target: "catalog",
                %connection_id,
                %error,
                "local MCP server could not be held"
            );
        }
    }
}

/// The local MCP adapter's transport over a swappable peer, owned by
/// [`LocalServers`].
fn compose_local_mcp(store: &Arc<PlexusStore>) -> (Arc<LocalAdapterPeer>, Arc<LocalMcpTransport>) {
    let peer = Arc::new(LocalAdapterPeer::default());
    let transport: Arc<LocalMcpTransport> = Arc::new(McpRouteTransport::new(
        Arc::clone(&peer) as Arc<dyn McpRoutePeer>
    ));
    transport.set_observer(Arc::new(LocalServers {
        store: Arc::clone(store),
        route: Arc::downgrade(&transport),
    }));
    (peer, transport)
}

/// Added servers, local ones included, belong to the operator.
const LOCAL_SERVER_OWNER: &str = plexus_core::storage::catalog_plugins::OWNER;

/// Dispatch registered REST and local-adapter connections, with remote MCP as
/// the fail-closed fallback.
struct VendorTransportRouter {
    mcp: Arc<McpRemoteTransport>,
    rest: Arc<RestTransport>,
    local: Arc<LocalMcpTransport>,
}

impl Transport for VendorTransportRouter {
    fn dispatch_github_facade(
        &self,
        request: TransportRequest,
        credential: &plexus_core::ResolvedCredential,
    ) -> TransportResponse {
        if self.rest.has_connection(&request.connection_id) {
            self.rest.dispatch_github_facade(request, credential)
        } else {
            self.dispatch(request, credential)
        }
    }

    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &plexus_core::ResolvedCredential,
    ) -> TransportResponse {
        if self.rest.has_connection(&request.connection_id) {
            self.rest.dispatch(request, credential)
        } else if self.local.has_connection(&request.connection_id) {
            self.local.dispatch(request, credential)
        } else {
            self.mcp.dispatch(request, credential)
        }
    }

    // Forwarded so the check runs inside the owning transport, after its wait
    // for the connection; the trait's default would run it here, before.
    fn dispatch_after_check(
        &self,
        request: TransportRequest,
        credential: &plexus_core::ResolvedCredential,
        github_facade: bool,
        before_send: &mut plexus_core::transport::BeforeSend<'_>,
    ) -> TransportResponse {
        if self.rest.has_connection(&request.connection_id) {
            self.rest
                .dispatch_after_check(request, credential, github_facade, before_send)
        } else if self.local.has_connection(&request.connection_id) {
            self.local
                .dispatch_after_check(request, credential, github_facade, before_send)
        } else {
            self.mcp
                .dispatch_after_check(request, credential, github_facade, before_send)
        }
    }
}

pub struct ModuleRuntime {
    pub(crate) machine_id: Option<String>,
    pub(crate) fleet_guard: Arc<crate::fleet_guard::Shared>,
    pub(crate) federated_admission: crate::federated::Admission,
    pub(crate) catalog_consumer_connection_file: Option<std::path::PathBuf>,
    pub(crate) catalog_plugin_wakes: crate::catalog_consumer::activation::Wakes,
    pub(crate) probe_waits: Arc<crate::health_probes::ProbeWaits>,
    #[cfg(test)]
    pub(crate) plugin_access_fleet: Option<crate::plugin_access::tests::FixtureFleet>,
    #[cfg(test)]
    pub(crate) plugin_skill_peer: Option<crate::catalog_consumer::skills::FixturePeer>,
    /// Keeps a test offline: added-server discovery, which now runs on every
    /// computer, would otherwise reach the fixture's unreachable server.
    #[cfg(test)]
    pub(crate) offline_added_discovery: bool,
    pub(crate) plugin_tools: Arc<crate::tool_provider::PluginTools>,
    pub(crate) vault_peer: Option<Arc<dyn plexus_core::credentials::CkcredRoutePeer>>,
    pub(crate) watch_github: Arc<crate::role_lease::RoleLease>,
    pub(crate) bot_skips: crate::bot_setup::SkipLog,
    pub(crate) fleet_watch_ready: Option<tokio::sync::watch::Sender<bool>>,
    pub store: Arc<PlexusStore>,
    pub engine: FacadeEngine,
    pub reconciler: CatalogReconciler,
    pub mcp_transport: Arc<McpRemoteTransport>,
    pub rest_transport: Arc<RestTransport>,
    /// Route transport to the local MCP adapter, for servers the person added
    /// from programs on this computer.
    pub(crate) local_mcp: Arc<LocalMcpTransport>,
    /// The adapter's configured servers that no connection uses yet, for the
    /// overview's `not_added` rows.
    pub(crate) adapter_servers: Arc<crate::local_mcp::AdapterServers>,
    /// The slot holding the adapter peer, so tests can put a stand-in in it.
    #[cfg(test)]
    pub(crate) local_adapter: Arc<LocalAdapterPeer>,
    /// Registry lookup runs when an operator sets an explicit delivery target
    /// and in hourly and Entorhinal-woken sweeps for retired agents' grants.
    pub agent_registry: Arc<dyn AgentRegistry>,
    pub agent_sweep_resume: Arc<plexus_core::agent_retirement::SweepResume>,
    pub(crate) agent_sweep_throttle: Arc<crate::bus_wakes::AgentSweepThrottle>,
    pub flow_audiences: crate::flow_audience::FlowAudiences,
    /// Which projects' stored events a Fonso's flow may read.
    pub agent_projects: plexus_core::agent_projects::AgentProjects,
    pub(crate) github_bot_package: crate::github_bot_package::Runtime,
    pub repository_registry: Option<Arc<dyn plexus_core::repository_ownership::RepositoryRegistry>>,
    /// One cursor and whole-pass lock for hourly and bus-woken ownership checks.
    pub ownership_resume: Arc<plexus_core::repository_ownership::OwnershipResume>,
    /// Lets a changed GitHub key start scheduler work before its timer.
    pub(crate) scheduler_wakes: Arc<plexus_core::scheduler::SchedulerWakes>,
    pub(crate) manifest_binding_wake: Arc<tokio::sync::Notify>,
    /// A probe was registered or resumed, so the probe sandbox is needed.
    pub(crate) probe_activated: Arc<tokio::sync::Notify>,
    /// The person answered a card that asks for more access at a service.
    pub(crate) access_card_settled: Arc<tokio::sync::Notify>,
    pub(crate) keep_card_settled: tokio::sync::Notify,
    /// Look again at the vault's Apps: a move ended here, or agents changed.
    pub(crate) app_import_wake: Arc<tokio::sync::Notify>,
    pub(crate) route_facts: Arc<crate::bus::RouteFactBus>,
    pub github_handle_credentials: Option<Arc<dyn HandleCredentialProvider>>,
    /// Optional read-only installation peer for management ceremonies.
    pub github_control_reader:
        Option<Arc<dyn plexus_core::github::control::InstallationReader + Send + Sync>>,
    /// Optional endpoint override used by the conformance harness when the
    /// reviewed manifest URL should not be contacted.
    pub endpoint_override: Option<String>,
    /// Whether to make the built-in connections by itself. Off in the test
    /// constructors, whose fixtures must not reach the public services.
    pub(crate) connect_built_ins: bool,
    /// The `web_search` tool's backend, rate limiter and result cache. Held
    /// behind an `Arc` so its in-memory state outlives any one call.
    pub web_search: Arc<WebSearchService>,
    pub code_search: Arc<plexus_core::code_search::CodeSearchService>,
    /// Keeps routing's view of plexus's search routes current. Set once the
    /// daemon connection is known, after composition.
    pub(crate) search_declarations: Option<Arc<crate::search_declarations::SearchDeclarations>>,
    pub(crate) display_peer: Option<Arc<dyn crate::tool_display::DisplayPeer>>,
    pub(crate) display_discovery: Arc<crate::tool_display::DisplayDiscovery>,
    /// The one consumer of the usage reports, until its background task takes it.
    pub(crate) usage_drain: std::sync::Mutex<Option<UsageDrain>>,
}

impl ModuleRuntime {
    /// Override dormant admission only in Rust tests, never through the wire.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_federated_callers_enabled_for_test(&mut self, enabled: bool) {
        self.federated_admission.set_for_test(enabled);
    }

    /// Leave this computer without the `watch.github` role, with the guard
    /// production uses, for tests of what works without any role.
    #[cfg(test)]
    pub(crate) fn without_a_role(&mut self) {
        self.watch_github = Arc::new(crate::role_lease::RoleLease::unavailable());
        self.engine = self
            .engine
            .clone()
            .with_dispatch_guard(self.watch_github.dispatch_guard());
    }

    /// Production composition: REST and remote MCP transports,
    /// and credentials supplied by the claustrum vault when its route is
    /// configured and reachable. Missing or unreachable credential routes fail
    /// closed; they never fall back to stubs.
    pub fn production(store: Arc<PlexusStore>, connection_file: &Path) -> Self {
        let watch_github = Arc::new(crate::role_lease::RoleLease::production(connection_file));
        let leg_gate = watch_github.vendor_gate();
        let connect_diagnostics = plexus_core::VendorConnectDiagnostics::default();
        let mcp_transport = Arc::new(
            McpRemoteTransport::default()
                .with_vendor_leg_gate(leg_gate.clone())
                .with_connect_diagnostics(connect_diagnostics.clone()),
        );
        let rest_transport = Arc::new(
            RestTransport::default()
                .with_vendor_leg_gate(leg_gate)
                .with_connect_diagnostics(connect_diagnostics),
        );
        let (local_adapter, local_mcp) = compose_local_mcp(&store);
        if let Some(peer) = configured_peer(
            SubcMcpRoutePeer::connect(
                connection_file,
                LOCAL_MCP_ADAPTER_MODULE_ID,
                plexus_bind_identity(),
            ),
            "local MCP adapter",
            LOCAL_MCP_ADAPTER_MODULE_ID,
        ) {
            local_adapter.set(Arc::new(peer));
        }
        let (credentials, vault_peer) = production_credential_source(connection_file);
        let agent_registry = production_agent_registry(connection_file);
        let github_handle_credentials = production_handle_credential_provider(connection_file);
        let consent_cards = production_consent_cards(connection_file);
        let engine = GovernanceEngine::new(
            Arc::clone(&store),
            credentials,
            Arc::new(VendorTransportRouter {
                mcp: Arc::clone(&mcp_transport),
                rest: Arc::clone(&rest_transport),
                local: Arc::clone(&local_mcp),
            }) as Arc<dyn Transport>,
        )
        .with_dispatch_guard(watch_github.dispatch_guard())
        .with_grant_revoke_gate(Arc::default())
        .with_governance_seams(Arc::new(GithubGovernanceSeams {
            store: Arc::clone(&store),
            credential_provider: github_handle_credentials.clone(),
        }))
        .with_github_agent_registry(agent_registry.clone());
        let engine =
            with_freshness_check(engine, &store, &mcp_transport, &rest_transport, &local_mcp);
        let probe_waits = Arc::new(crate::health_probes::ProbeWaits::default());
        let engine = with_call_observer(engine, &probe_waits);
        let fleet_guard: Arc<crate::fleet_guard::Shared> = Arc::default();
        let engine = engine.with_persons_computers(Arc::new(OnCards(Arc::clone(&fleet_guard))));
        let engine = match consent_cards {
            Some(cards) => engine.with_consent_cards(cards),
            None => engine,
        };
        let reconciler = CatalogReconciler::new(
            Arc::clone(&store),
            Arc::clone(&mcp_transport),
            CatalogRefreshPolicy::default(),
        )
        .with_rest_transport(Arc::clone(&rest_transport))
        .with_route_transport(Arc::clone(&local_mcp));
        let route_facts = Arc::new(crate::bus::RouteFactBus::default());
        let (plugin_tools, mut catalog_plugin_wakes) = compose_plugin_tools(&store);
        catalog_plugin_wakes.access_sink =
            OnceLock::from(crate::plugin_access::bus_sink(route_facts.clone()));
        catalog_plugin_wakes.skills_sink =
            OnceLock::from(crate::plugin_skills::bus_sink(route_facts.clone()));
        let (web_search, usage_peer) = production_web_search(connection_file);
        if let Err(error) = web_search.recover_spending_cards(&store) {
            tracing::warn!(target: "wire", %error, "could not recover unsettled search cards");
        }
        Self {
            federated_admission: crate::federated::Admission::default(),
            catalog_consumer_connection_file: Some(connection_file.to_owned()),
            catalog_plugin_wakes,
            #[cfg(test)]
            plugin_access_fleet: None,
            #[cfg(test)]
            plugin_skill_peer: None,
            #[cfg(test)]
            offline_added_discovery: false,
            plugin_tools,
            vault_peer,
            machine_id: None,
            fleet_guard,
            probe_waits,
            watch_github,
            bot_skips: Default::default(),
            fleet_watch_ready: Some(tokio::sync::watch::channel(false).0),
            store: Arc::clone(&store),
            engine,
            reconciler,
            mcp_transport,
            rest_transport,
            local_mcp,
            adapter_servers: Default::default(),
            #[cfg(test)]
            local_adapter,
            agent_registry,
            flow_audiences: crate::flow_audience::FlowAudiences::new(
                production_flow_audience_peer(connection_file)
                    .map(|peer| peer.with_call_timeout(std::time::Duration::from_secs(3))),
            ),
            agent_projects: production_agent_projects(connection_file),
            github_bot_package: Default::default(),
            repository_registry: production_repository_registry(connection_file),
            ownership_resume: Default::default(),
            scheduler_wakes: Default::default(),
            agent_sweep_resume: Default::default(),
            agent_sweep_throttle: Default::default(),
            manifest_binding_wake: Default::default(),
            probe_activated: Default::default(),
            access_card_settled: Default::default(),
            keep_card_settled: Default::default(),
            app_import_wake: Default::default(),
            github_handle_credentials,
            github_control_reader: None,
            endpoint_override: None,
            connect_built_ins: true,
            web_search: Arc::new(web_search.with_route_fact_publisher(route_facts.clone())),
            display_peer: usage_peer
                .as_ref()
                .map(|peer| Arc::clone(peer) as Arc<dyn crate::tool_display::DisplayPeer>),
            display_discovery: Default::default(),
            usage_drain: std::sync::Mutex::new(
                usage_peer.map(|peer| UsageDrain::new(Arc::clone(&store), peer)),
            ),
            route_facts,
            code_search: Arc::new(plexus_core::code_search::CodeSearchService::default()),
            search_declarations: None,
        }
    }

    /// Explicit dev/test constructor: stub credentials + mock transport. The
    /// MCP transport and reconciler still exist so connect-time discovery can
    /// be exercised against an in-process stub server when an endpoint
    /// override is supplied.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_stub_credentials_and_mock_transport(
        store: Arc<PlexusStore>,
        credentials: Arc<StubCredentialSource>,
        mock_transport: Arc<MockTransport>,
    ) -> Self {
        let mcp_transport = Arc::new(McpRemoteTransport::default());
        let rest_transport = Arc::new(RestTransport::default());
        #[cfg_attr(not(test), allow(unused_variables))]
        let (local_adapter, local_mcp) = compose_local_mcp(&store);
        let agent_registry: Arc<dyn AgentRegistry> =
            Arc::new(StubAgentRegistry::default().with_local_bots());
        let engine = GovernanceEngine::new(
            Arc::clone(&store),
            credentials as Arc<dyn CredentialSource>,
            mock_transport as Arc<dyn Transport>,
        );
        let engine =
            with_freshness_check(engine, &store, &mcp_transport, &rest_transport, &local_mcp);
        let probe_waits = Arc::new(crate::health_probes::ProbeWaits::default());
        let engine = with_call_observer(engine, &probe_waits);
        let fleet_guard: Arc<crate::fleet_guard::Shared> = Arc::default();
        let engine = engine.with_persons_computers(Arc::new(OnCards(Arc::clone(&fleet_guard))));
        let reconciler = CatalogReconciler::new(
            Arc::clone(&store),
            Arc::clone(&mcp_transport),
            CatalogRefreshPolicy::default(),
        )
        .with_rest_transport(Arc::clone(&rest_transport))
        .with_route_transport(Arc::clone(&local_mcp));
        let (plugin_tools, catalog_plugin_wakes) = compose_plugin_tools(&store);
        Self {
            federated_admission: crate::federated::Admission::default(),
            catalog_consumer_connection_file: None,
            catalog_plugin_wakes,
            #[cfg(test)]
            plugin_access_fleet: None,
            #[cfg(test)]
            plugin_skill_peer: None,
            #[cfg(test)]
            offline_added_discovery: false,
            plugin_tools,
            vault_peer: None,
            machine_id: None,
            fleet_guard,
            probe_waits,
            watch_github: Arc::new(crate::role_lease::RoleLease::test_admitted()),
            bot_skips: Default::default(),
            fleet_watch_ready: None,
            store: Arc::clone(&store),
            engine,
            reconciler,
            mcp_transport,
            rest_transport,
            local_mcp,
            adapter_servers: Default::default(),
            #[cfg(test)]
            local_adapter,
            agent_registry,
            flow_audiences: crate::flow_audience::FlowAudiences::global_fixture(),
            agent_projects: plexus_core::agent_projects::AgentProjects::without_agents(),
            github_bot_package: Default::default(),
            repository_registry: None,
            ownership_resume: Default::default(),
            scheduler_wakes: Default::default(),
            agent_sweep_resume: Default::default(),
            agent_sweep_throttle: Default::default(),
            manifest_binding_wake: Default::default(),
            probe_activated: Default::default(),
            access_card_settled: Default::default(),
            keep_card_settled: Default::default(),
            app_import_wake: Default::default(),
            route_facts: Default::default(),
            github_handle_credentials: None,
            github_control_reader: None,
            endpoint_override: None,
            connect_built_ins: false,
            web_search: Arc::new(
                WebSearchService::production().with_stored_order_router_for_test(),
            ),
            code_search: Arc::new(plexus_core::code_search::CodeSearchService::default()),
            search_declarations: None,
            display_peer: None,
            display_discovery: Default::default(),
            usage_drain: Default::default(),
        }
    }

    /// Explicit test constructor: stub credentials + real MCP transport (for
    /// harness runs against an in-process stub MCP server).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_stub_credentials_and_mcp_transport(
        store: Arc<PlexusStore>,
        credentials: Arc<StubCredentialSource>,
        mcp_transport: Arc<McpRemoteTransport>,
        endpoint_override: Option<String>,
    ) -> Self {
        let rest_transport = Arc::new(RestTransport::default());
        #[cfg_attr(not(test), allow(unused_variables))]
        let (local_adapter, local_mcp) = compose_local_mcp(&store);
        let agent_registry: Arc<dyn AgentRegistry> =
            Arc::new(StubAgentRegistry::default().with_local_bots());
        let engine = GovernanceEngine::new(
            Arc::clone(&store),
            credentials as Arc<dyn CredentialSource>,
            Arc::new(VendorTransportRouter {
                mcp: Arc::clone(&mcp_transport),
                rest: Arc::clone(&rest_transport),
                local: Arc::clone(&local_mcp),
            }) as Arc<dyn Transport>,
        );
        let engine =
            with_freshness_check(engine, &store, &mcp_transport, &rest_transport, &local_mcp);
        let probe_waits = Arc::new(crate::health_probes::ProbeWaits::default());
        let engine = with_call_observer(engine, &probe_waits);
        let fleet_guard: Arc<crate::fleet_guard::Shared> = Arc::default();
        let engine = engine.with_persons_computers(Arc::new(OnCards(Arc::clone(&fleet_guard))));
        let reconciler = CatalogReconciler::new(
            Arc::clone(&store),
            Arc::clone(&mcp_transport),
            CatalogRefreshPolicy::default(),
        )
        .with_rest_transport(Arc::clone(&rest_transport))
        .with_route_transport(Arc::clone(&local_mcp));
        let (plugin_tools, catalog_plugin_wakes) = compose_plugin_tools(&store);
        Self {
            federated_admission: crate::federated::Admission::default(),
            catalog_consumer_connection_file: None,
            catalog_plugin_wakes,
            #[cfg(test)]
            plugin_access_fleet: None,
            #[cfg(test)]
            plugin_skill_peer: None,
            #[cfg(test)]
            offline_added_discovery: false,
            plugin_tools,
            vault_peer: None,
            machine_id: None,
            fleet_guard,
            probe_waits,
            watch_github: Arc::new(crate::role_lease::RoleLease::test_admitted()),
            bot_skips: Default::default(),
            fleet_watch_ready: None,
            store: Arc::clone(&store),
            engine,
            reconciler,
            mcp_transport,
            rest_transport,
            local_mcp,
            adapter_servers: Default::default(),
            #[cfg(test)]
            local_adapter,
            agent_registry,
            flow_audiences: crate::flow_audience::FlowAudiences::global_fixture(),
            agent_projects: plexus_core::agent_projects::AgentProjects::without_agents(),
            github_bot_package: Default::default(),
            repository_registry: None,
            ownership_resume: Default::default(),
            scheduler_wakes: Default::default(),
            agent_sweep_resume: Default::default(),
            agent_sweep_throttle: Default::default(),
            github_handle_credentials: None,
            github_control_reader: None,
            endpoint_override,
            connect_built_ins: false,
            manifest_binding_wake: Default::default(),
            probe_activated: Default::default(),
            access_card_settled: Default::default(),
            keep_card_settled: Default::default(),
            app_import_wake: Default::default(),
            route_facts: Default::default(),
            web_search: Arc::new(
                WebSearchService::production().with_stored_order_router_for_test(),
            ),
            code_search: Arc::new(plexus_core::code_search::CodeSearchService::default()),
            search_declarations: None,
            display_peer: None,
            display_discovery: Default::default(),
            usage_drain: Default::default(),
        }
    }

    pub fn credential_source(&self) -> &Arc<dyn CredentialSource> {
        self.engine.credential_source()
    }
}

fn compose_plugin_tools(
    store: &Arc<PlexusStore>,
) -> (
    Arc<crate::tool_provider::PluginTools>,
    crate::catalog_consumer::activation::Wakes,
) {
    let tools = Arc::new(crate::tool_provider::PluginTools::new(store));
    let refresh = {
        let tools = Arc::clone(&tools);
        let store = Arc::clone(store);
        Arc::new(move || tools.replace(&store)) as Arc<dyn Fn() + Send + Sync>
    };
    (
        tools,
        crate::catalog_consumer::activation::Wakes {
            tools_changed: OnceLock::from(refresh),
            ..Default::default()
        },
    )
}

/// The web search service, choosing providers through the routing provider
/// found in the daemon catalog. When no consumer connection can be opened the
/// service has no router, and every search that needs a vendor is refused as
/// retryable; cache hits still answer.
fn production_web_search(
    connection_file: &Path,
) -> (
    WebSearchService,
    Option<Arc<plexus_core::SubcPrefrontalRoutePeer>>,
) {
    match plexus_core::SubcPrefrontalRoutePeer::connect_unbound(
        connection_file,
        plexus_bind_identity(),
    ) {
        Ok(route) => {
            let route = Arc::new(route);
            let search = WebSearchService::production()
                .with_router(Arc::new(
                    plexus_core::web_search::routing::CatalogRoutingPeer::new(route.clone()),
                ))
                .with_budget_peer(plexus_core::web_search::budget::CatalogBudgetPeer::new(
                    route.clone(),
                ));
            (search, Some(route))
        }
        Err(_) => {
            tracing::warn!(
                target: "wire",
                role = "web search routing",
                target_module = "routing/v1",
                "configured peer unavailable; keeping the route fail-closed"
            );
            (WebSearchService::production(), None)
        }
    }
}

/// Tell the health probes how each call ended, so that a server that is back is
/// noticed by the first call it answers.
fn with_call_observer(
    engine: FacadeEngine,
    waits: &Arc<crate::health_probes::ProbeWaits>,
) -> FacadeEngine {
    let waits = Arc::clone(waits);
    engine.with_call_observer(Arc::new(move |principal, connection_id, end| {
        waits.call_ended(principal, connection_id, end);
    }))
}

/// Add the pre-write catalog check to the engine. Before a write or
/// destructive action is sent, the connection's stored catalog of vendor
/// actions must be current; the check refreshes it from the vendor when it is
/// stale. Reads skip the check. When the check refreshes the catalog or
/// refuses, an audit row is written for the call being checked, and a refused
/// write is not sent.
fn with_freshness_check(
    engine: FacadeEngine,
    store: &Arc<PlexusStore>,
    mcp_transport: &Arc<McpRemoteTransport>,
    rest_transport: &Arc<RestTransport>,
    local_mcp: &Arc<LocalMcpTransport>,
) -> FacadeEngine {
    let engine =
        engine.with_consent_wait_hook(Arc::new(crate::request_execution::ConsentWaitCapacity));
    let reconciler = CatalogReconciler::new(
        Arc::clone(store),
        Arc::clone(mcp_transport),
        CatalogRefreshPolicy::default(),
    )
    .with_rest_transport(Arc::clone(rest_transport))
    .with_route_transport(Arc::clone(local_mcp));
    let store = Arc::clone(store);
    let credentials: Arc<dyn CredentialSource> = Arc::clone(engine.credential_source());
    engine.with_freshness_check(Arc::new(move |reservation| {
        if !matches!(
            reservation.risk,
            plexus_core::manifest::Risk::Write | plexus_core::manifest::Risk::Destructive
        ) {
            return Ok(());
        }
        let result = reconciler.ensure_fresh_for_action(
            &reservation.principal,
            &reservation.connection_id,
            &reservation.action,
            credentials.as_ref(),
        );
        let refreshed = matches!(&result, Ok(Freshness::Refreshed));
        let refusal = match result {
            Ok(_) => None,
            Err(plexus_core::CatalogError::StaleWrite) => Some((
                "catalog_stale_write".to_string(),
                "catalog is stale and writes are blocked".to_string(),
            )),
            Err(plexus_core::CatalogError::TransportUnavailable { kind }) => Some((
                "transport_unavailable".to_string(),
                format!("transport kind '{kind}' is not available"),
            )),
            Err(other) => {
                tracing::warn!(
                    target: "catalog",
                    connection_id = %reservation.connection_id,
                    action = %reservation.action,
                    error = %other,
                    "freshness check could not complete"
                );
                Some((
                    "freshness_check_failed".to_string(),
                    "the check that this write's target is current could not run, so the write was not sent".to_string(),
                ))
            }
        };
        if refusal.is_none() && !refreshed {
            return Ok(());
        }
        let reason_code = refusal
            .as_ref()
            .map_or("catalog_refreshed", |(code, _)| code.as_str());
        let audit = plexus_core::AuditRecord::for_reservation(
            reservation,
            if refusal.is_some() { "deny" } else { "allow" },
            reason_code,
            "freshness",
        );
        if let Err(error) = store.append_audit(&audit) {
            tracing::error!(
                target: "governance",
                connection_id = %reservation.connection_id,
                action = %reservation.action,
                %error,
                "audit append failed: freshness check"
            );
        }
        refusal.map_or(Ok(()), Err)
    }))
}

fn production_handle_credential_provider(
    connection_file: &Path,
) -> Option<Arc<dyn HandleCredentialProvider>> {
    let identity = plexus_bind_identity();
    let peer = configured_peer(
        SubcCkcredRoutePeer::connect(connection_file, CLAUSTRUM_MODULE_ID, identity),
        "handle credential",
        CLAUSTRUM_MODULE_ID,
    )?;
    let source = CkcredCredentialSource::new(Arc::new(peer));
    Some(Arc::new(HandleCredentialPreparer::new(
        source,
        Arc::new(plexus_core::storage::now_ms),
    )))
}

fn production_credential_source(
    connection_file: &Path,
) -> (
    Arc<dyn CredentialSource>,
    Option<Arc<dyn plexus_core::credentials::CkcredRoutePeer>>,
) {
    let identity = plexus_bind_identity();
    match configured_peer(
        SubcCkcredRoutePeer::connect(connection_file, CLAUSTRUM_MODULE_ID, identity),
        "credential source",
        CLAUSTRUM_MODULE_ID,
    ) {
        Some(peer) => {
            let peer = Arc::new(peer);
            (
                Arc::new(CkcredCredentialSource::new(peer.clone())),
                Some(peer),
            )
        }
        None => (Arc::new(FailClosedCredentialSource), None),
    }
}

fn production_repository_registry(
    connection_file: &Path,
) -> Option<Arc<dyn plexus_core::repository_ownership::RepositoryRegistry>> {
    let identity = plexus_bind_identity();
    match SubcPrefrontalRoutePeer::connect(connection_file, "entorhinal", identity) {
        Ok(peer) => Some(Arc::new(
            plexus_core::repository_ownership::EntorhinalRepositoryRegistry::new(Arc::new(
                peer.with_call_timeout(plexus_core::repository_ownership::OWNERSHIP_CALL_TIMEOUT),
            )),
        )),
        Err(_) => {
            tracing::warn!(
                target: "scheduler",
                role = "repository ownership",
                target_module = "entorhinal",
                "configured peer unavailable; keeping the route fail-closed"
            );
            None
        }
    }
}

fn production_agent_registry(connection_file: &Path) -> Arc<dyn AgentRegistry> {
    match configured_peer(
        SubcPrefrontalRoutePeer::connect(connection_file, "entorhinal", plexus_bind_identity()),
        "agent registry",
        "entorhinal",
    ) {
        // Background passes ask about one Fonso after another.
        Some(peer) => Arc::new(EntorhinalAgentRegistry::new(Arc::new(
            peer.with_call_timeout(std::time::Duration::from_secs(3)),
        ))),
        None => Arc::new(FailClosedAgentRegistry),
    }
}

fn production_agent_projects(connection_file: &Path) -> plexus_core::agent_projects::AgentProjects {
    let peer = configured_peer(
        SubcPrefrontalRoutePeer::connect(connection_file, "entorhinal", plexus_bind_identity()),
        "Fonso projects",
        "entorhinal",
    );
    plexus_core::agent_projects::AgentProjects::new(peer.map(|peer| {
        Arc::new(peer.with_call_timeout(plexus_core::repository_ownership::OWNERSHIP_CALL_TIMEOUT))
            as _
    }))
}

/// Basal approves automation flows, so it answers which projects an agentless
/// flow may reach (`flow.audience`). The route type is the generic daemon
/// route peer that the other first-party lookups use.
fn production_flow_audience_peer(connection_file: &Path) -> Option<SubcPrefrontalRoutePeer> {
    configured_peer(
        SubcPrefrontalRoutePeer::connect(
            connection_file,
            FLOW_AUDIENCE_MODULE_ID,
            plexus_bind_identity(),
        ),
        "flow audience",
        FLOW_AUDIENCE_MODULE_ID,
    )
}

/// The module that serves `flow.audience`.
pub(crate) const FLOW_AUDIENCE_MODULE_ID: &str = "basal";

/// Filing, reading, withdrawing and detaching a card each get five seconds,
/// so a stalled approval service cannot exhaust the held tool call's budget.
const CONSENT_CARD_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Cingulate is the consent module that shows approval cards on the user's
/// phone. Each card is filed on a route opened under the held call's own
/// session scope (its owner, reference and epoch), so Cingulate learns which
/// agent is asking from the daemon's stamp on that route. The identity plexus
/// binds with names only plexus; it never claims an agent or subject itself.
fn production_consent_cards(connection_file: &Path) -> Option<Arc<ConsentCards>> {
    let module_id = "cingulate";
    let identity = plexus_bind_identity();
    let peer = configured_peer(
        SubcPrefrontalRoutePeer::connect(connection_file, module_id, identity),
        "consent cards",
        module_id,
    )?
    .with_call_timeout(CONSENT_CARD_CALL_TIMEOUT);
    let connection_file = connection_file.to_owned();
    let cards = ConsentCards::new(Arc::new(peer)).with_fleet_labels(move |agents| {
        use crate::catalog_consumer::{card_fleet_labels, EntorhinalFleet};
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Default::default();
        };
        if runtime.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
            return Default::default();
        }
        crate::blocking_section(|| {
            runtime.block_on(card_fleet_labels(
                &EntorhinalFleet(Some(&connection_file)),
                agents,
            ))
        })
    });
    Some(Arc::new(cards))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::test_logging as diagnostic_logging;

    #[test]
    fn configured_peer_warning_names_role_and_target_without_error_contents() {
        const TEST: &str = "composition::tests::configured_peer_warning_names_role_and_target_without_error_contents";
        if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
            let output = crate::bounded::child_output(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env("PLEXUS_LOG_STDERR_CHILD", "1"),
                "configured peer warning child",
            )
            .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stderr}");
            assert!(
                stderr.contains("configured peer unavailable"),
                "configured peer failure must be visible: {stderr}"
            );
            let line = stderr
                .lines()
                .find(|line| line.contains("configured peer unavailable"))
                .expect("configured peer failure must be visible");
            diagnostic_logging::assert_diagnostic(line, cortexkit_log::ParsedLevel::Warn, "plexus.wire",
                "configured peer unavailable; keeping the route fail-closed role=\"agent registry\" target_module=entorhinal");
            assert!(
                !stderr.contains("opaque-token-secret"),
                "peer errors must not be dumped: {stderr}"
            );
            return;
        }
        diagnostic_logging::init_child();
        assert!(configured_peer::<u8, _>(
            Err("opaque-token-secret"),
            "agent registry",
            "entorhinal"
        )
        .is_none());
        assert_eq!(
            configured_peer::<u8, &str>(Ok(7), "agent registry", "entorhinal"),
            Some(7)
        );
    }

    /// A connection registered on the local adapter's route is sent there,
    /// naming the adapter's server, not to the remote MCP fallback.
    #[test]
    fn registered_local_connections_dispatch_through_the_adapter_route() {
        #[derive(Default)]
        struct Adapter(std::sync::Mutex<Vec<serde_json::Value>>);
        impl McpRoutePeer for Adapter {
            fn call(&self, request: serde_json::Value) -> Result<McpRouteFrame, McpRouteError> {
                self.0.lock().unwrap().push(request);
                Ok(McpRouteFrame::Success {
                    served_from: plexus_core::McpRouteServedFrom::Live,
                    observed_at_ms: 1,
                    spawn_elapsed_ms: None,
                    payload: json!({"content":[{"type":"text","text":"{\"ok\":true}"}]}),
                })
            }
        }
        let adapter = Arc::new(Adapter::default());
        let local: Arc<LocalMcpTransport> = Arc::new(McpRouteTransport::new(
            Arc::clone(&adapter) as Arc<dyn McpRoutePeer>
        ));
        local.register_connection(plexus_core::McpRouteConnection::new("local", "acme-files"));
        let router = VendorTransportRouter {
            mcp: Arc::new(McpRemoteTransport::default()),
            rest: Arc::new(RestTransport::default()),
            local,
        };
        let response = router.dispatch(
            TransportRequest {
                request_id: "request".to_string(),
                connection_id: "local".to_string(),
                action: "read_note".to_string(),
                args: json!({}),
                input_schema: None,
                credential_fingerprint: "unused".to_string(),
                consent: plexus_core::transport::DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &plexus_core::ResolvedCredential::anonymous(),
        );
        assert_eq!(response.response, Some(json!({"ok":true})));
        let sent = adapter.0.lock().unwrap();
        assert_eq!(sent[0]["server"], "acme-files");
        assert_eq!(sent[0]["op"], "tools/call");
    }

    #[test]
    fn unregistered_connections_fail_closed_in_the_remote_transport() {
        let router = VendorTransportRouter {
            mcp: Arc::new(McpRemoteTransport::default()),
            rest: Arc::new(RestTransport::default()),
            local: Arc::new(McpRouteTransport::new(
                Arc::new(LocalAdapterPeer::default()) as Arc<dyn McpRoutePeer>,
            )),
        };
        let response = router.dispatch(
            TransportRequest {
                request_id: "request".to_string(),
                connection_id: "local".to_string(),
                action: "read".to_string(),
                args: json!({}),
                input_schema: None,
                credential_fingerprint: "unused".to_string(),
                consent: plexus_core::transport::DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &plexus_core::ResolvedCredential::anonymous(),
        );
        assert!(response.response.is_none());
    }
}

#[cfg(test)]
mod github_facade_wiring_tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use plexus_core::storage::CatalogActionInput;
    use plexus_core::{AuthorizationRequest, Denial};
    use serde_json::json;

    #[test]
    fn production_engine_refuses_ordinary_handle_write_before_grant_matching() {
        let scratch = plexus_core::test_scratch::Scratch::database("module-github-seams");
        let descriptor = StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "module-github-seams".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: scratch.path().to_string_lossy().into_owned(),
            },
        };
        let store = Arc::new(plexus_core::test_scratch::open_store(&descriptor).unwrap());
        store
            .insert_connection(
                "direct",
                "github-connection",
                "github_rest",
                "active",
                &json!({}),
            )
            .unwrap();
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: "github-connection".into(),
                principal: "direct".into(),
                name: "add_issue_comment".into(),
                title: None,
                schema: json!({}),
                schema_hash: "schema".into(),
                risk: "write".into(),
                severity: "S1".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        // A bot write sent straight to `authorize` is refused unless it came
        // through the GitHub bot-request entry point.
        let runtime = ModuleRuntime::production(store, Path::new("/unavailable-route"));
        let denied = runtime.engine.authorize(AuthorizationRequest::new(
            "direct",
            "github-connection",
            "add_issue_comment",
            json!({"repository":"org/repo"}),
        ));
        assert!(
            matches!(denied, Err(Denial::BotActionRequiresFacade)),
            "{denied:?}"
        );
    }
}

#[cfg(test)]
mod web_search_composition_tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use plexus_core::web_search::providers::PROVIDER_NAMES;
    use plexus_core::web_search::registered_backend;

    #[test]
    fn production_composition_registers_every_backend_in_the_name_table_registry() {
        let scratch = plexus_core::test_scratch::Scratch::database("module-web-search-composition");
        let store = Arc::new(
            plexus_core::test_scratch::open_store(&StorageDescriptor {
                module_id: "plexus".into(),
                storage_namespace: "module-web-search-composition".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: scratch.path().to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let runtime = ModuleRuntime::production(store, Path::new("/unavailable-route"));

        let mut registered = Vec::new();
        for provider in PROVIDER_NAMES {
            if let Some(backend) = registered_backend(provider) {
                assert_eq!(
                    (backend.name(), backend.app_key(), backend.action()),
                    (provider.name, provider.app_key, provider.action),
                    "a registered backend serves exactly its name-table row"
                );
                registered.push(provider.name);
            }
        }
        registered.sort_unstable();
        assert!(registered.contains(&"exa"), "{registered:?}");
        assert_eq!(
            runtime.web_search.chain_backend_names(),
            registered,
            "the production service offers an order every registered backend"
        );
        assert_eq!(
            runtime.web_search.backend_name(),
            "exa",
            "searches with no order still use Exa"
        );
    }
}
