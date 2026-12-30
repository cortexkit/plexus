//! Pure domain primitives for the ck-plexus connector substrate.
//!
//! This crate owns the closed AppManifest model, ingest hashing, fingerprint
//! helper, versioned storage schema, MCP transport, catalog reconciler, and
//! credential-vault route adapter. The pure domain portions remain testable without a
//! daemon; the route adapter is only exercised when a route peer is supplied.

#![forbid(unsafe_code)]

/// Refuse a bare `eprintln!` in this crate. A daemon diagnostic goes to the
/// shared log through `tracing`, as `plexus_core::logging` describes; standard
/// error meant for a person at a terminal is written `std::eprintln!`.
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($arg:tt)*) => {
        compile_error!(
            "log through tracing with a literal target (see plexus_core::logging), \
             or write std::eprintln! for text a person reads on a terminal"
        )
    };
}

// Most tests use parts that exist only with this feature. Without it each use
// would be an error of its own.
#[cfg(all(test, not(feature = "test-support")))]
compile_error!(
    "the tests of plexus-core need its test-support feature. Run them with: \
     cargo test --locked -p plexus-core --features plexus-core/test-support \
     (for the whole workspace: cargo test --locked --workspace --features plexus-module/test-support)"
);

pub mod actor_attribution;
pub mod agent_projects;
pub mod agent_registry;
pub mod agent_retirement;
pub mod backoff;
pub mod boot_clock;
#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/bounded.rs"]
pub(crate) mod bounded;
// One copy of the diagnostic-child helpers for every in-crate test module.
// The integration test binaries include the same file through their own path.
pub mod card_words;
pub mod catalog;
pub mod causes;
pub mod clock;
pub mod code_search;
pub mod connect_problem;
pub mod connection_routes;
pub mod consent_card;
pub mod credentials;
pub mod decision_plane;
mod error_signals;
pub mod event_body_schema;
pub mod event_envelope;
pub mod event_key;
pub mod federated;
mod federated_journal;
pub mod fingerprint;
pub mod fleet_guard;
pub mod github;
pub mod github_app_list;
pub mod github_identity;
pub mod github_watch;
pub mod governance;
mod grant_journal;
mod label_journal;
mod paired_deny_journal;
mod restriction_journal;
mod rule_journal;
pub mod safety_settings;
mod shared_deny_journal;
mod shared_removal_journal;
/// Flush directory metadata through a Windows directory handle and `FlushFileBuffers`.
#[cfg(windows)]
pub use cortexkit_lease::sync_dir as sync_directory;
pub mod instance_url;
pub mod jcs;
pub mod logging;
pub mod mail_limit;
pub mod manifest;
mod mcp_payload;
/// Test seam: what the MCP transports hand Plexus for a vendor's
/// CallToolResult, so samples can start from the vendor's own reply.
#[cfg(any(test, feature = "test-support"))]
pub fn decode_mcp_tool_result(result: serde_json::Value) -> serde_json::Value {
    mcp_payload::decode_tool_result(result)
}
pub mod mcp_remote;
pub mod mcp_route;
mod own_requests;
pub mod permissions;
pub mod poller;
#[cfg(test)]
mod proxy_tests;
pub mod recipients;
pub mod reconciliation;
pub mod repository_ownership;
pub mod rest_api;
pub mod restore;
mod review_body;
pub mod scheduler;
pub mod scope;
pub mod scope_challenge;
pub mod scope_labels;
mod security_body;
pub mod service_message;
pub mod storage;
mod stored_vendor_object;
mod subc_catalog;
pub mod targets;
#[cfg(test)]
mod test_http;
#[cfg(test)]
pub(crate) mod test_log_capture;
#[cfg(test)]
#[path = "../tests/support/logging.rs"]
pub(crate) mod test_logging;
#[cfg(any(test, feature = "test-support"))]
pub mod test_scratch;
/// Emit a core-owned INFO event so logger tests can verify this crate's namespace.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn log_ownership_test_info() {
    tracing::info!(target: "storage", "plexus-core-ownership-positive-control");
}
#[cfg(any(test, feature = "test-support"))]
pub mod tests_stay_here;
pub mod text;
pub mod thread_protection;
pub mod transport;
pub mod usage;
pub mod web_search;
pub mod withdraw;

mod http_support;
pub mod tls;

pub use actor_attribution::{ActorAttribution, ActorUnknown, ActorUnknownClass, ActorUnknownCode};
#[cfg(any(test, feature = "test-support"))]
pub use agent_registry::StubAgentRegistry;
pub use agent_registry::{
    resolve_agent_lookup_reply, AgentLookup, AgentRegistry, EntorhinalAgentRegistry,
    FailClosedAgentRegistry, AGENT_RESOLVE_OPERATION,
};
pub use catalog::{CatalogError, CatalogReconciler, CatalogRefreshPolicy, Freshness};
pub use consent_card::{
    consent_request_body, ConsentCards, ElicitationCallError, ElicitationRoute, ParkedApproval,
};
pub use credentials::{
    CkcredCredentialSource, CkcredRouteError, CkcredRoutePeer, CredentialError, CredentialSource,
    FailClosedCredentialSource, PermanentCredentialError, ResolvedCredential, SubcCkcredRoutePeer,
    TransientCredentialError,
};
#[cfg(any(test, feature = "test-support"))]
pub use credentials::{StubCredentialResponse, StubCredentialSource};
#[cfg(any(test, feature = "test-support"))]
pub use decision_plane::StubDecisionPlane;
pub use decision_plane::{
    compute_grant_hash, verify_grant_hash, DecisionEnvelope, DecisionPlane, DecisionPlaneError,
    GrantHashInput, OutcomeReport, OutcomeTerminal, Verdict,
};
pub use event_key::{derive_event_key, EventKeyError};
pub use fingerprint::fingerprint;
pub use github_identity::{PrefrontalRouteError, PrefrontalRoutePeer, SubcPrefrontalRoutePeer};
pub use governance::{
    AuthorizationRequest, CallEnd, CallObserver, CatalogDenial, ConnectionDenial, CredentialDenial,
    DecisionPlaneEnvelope, Denial, DispatchOutcome, GovernanceEngine, GrantDenial, OtherComputers,
    PersonsComputers, PolicyDenial, PollAuthorizationRefusal, Reservation, ResourceDenial,
    Severity, SeverityDenial, TransportOutcome, AUTHORITY_EVENTS_CONSUME, AUTHORITY_INVOKE,
    AUTHORITY_POLL, OUTCOME_REPORT_ATTEMPTS,
};
pub use http_support::VendorConnectDiagnostics;
pub use jcs::{jcs_sha256, JcsError};
pub use manifest::{
    ingest_value, ActionBaseline, AppManifest, CursorKind, HttpMethod, HttpOperation,
    IngestedManifest, ManifestError, PollPagination, PollShape, Risk, TransportKind,
};
pub use mcp_remote::{
    DiscoveredAction, McpConnection, McpRemoteConfig, McpRemoteError, McpRemoteTransport,
};
pub use mcp_route::{
    CapabilityAnswer, CapabilityCache, ExpectDigestSupport, LocalRouteObserver, LocalServerEntry,
    LocalServerListing, LocalServerSettings, McpManagementReply, McpRouteConnection, McpRouteError,
    McpRouteFrame, McpRoutePeer, McpRouteServedFrom, McpRouteTransport, RouteDiscoveryError,
    ServerEntryError, ServerListError, SubcMcpRoutePeer, EXPECT_DIGEST_CAPABILITY,
};
pub use poller::{
    CursorAdvance, CursorError, CursorStrategy, DerivedEvent, OrderedTimestampStrategy, PollCycle,
    Poller, SyncTokenStrategy, ACTOR_ENRICHMENT_MAX_CALLS_PER_CYCLE, ACTOR_TIMELINE_ACTION,
};
pub use reconciliation::{
    parse_reconciliation_class, OutcomeUnknownRecord, ReconcileResult, ReconciliationClass,
};
pub use rest_api::{actions_from_manifest, RestConfig, RestConnection, RestTransport};
pub use scheduler::{PassOutcome, Scheduler};
pub use storage::event_outbox::{
    CanonicalEvent, EventHeaders, EventLookupOutcome, EventReader, KeyedEventIdentity,
    KeyedPollEventInput, OutboxHealth, PollGapInput, QuotaAdmission, QuotaRequest,
    RepoIdCacheEntry, RepoIdUpdate, RepoResolutionAdmission,
};
pub use storage::now_ms;
pub use storage::{
    ActionRequestRecord, ActorSource, AuditRecord, BindingTicket, CatalogAction,
    CatalogActionInput, CatalogActionReview, Ceiling, CeremonyRefusal, ConfigureOutcome,
    ConnectionAdminRevokeOutcome, ConnectionRecord, ConnectionSummary, ConsentSettlement,
    DeleteConnectionOutcome, GrantInput, GrantMintRequest, GrantRecord, ManifestSummary,
    ManifestWriteOutcome, PlexusStore, PolicyInput, PolicyRecord, PollEventInput, RelayOrigin,
    RepinActionRefusal, ReservationRecord, SnapshotGenerations, SubscriptionRefusal,
    SubscriptionResumeRefusal, TriggerEventInsertOutcome, TriggerSubscription, CATALOG_PRINCIPAL,
    CIRCUIT_BREAKER_SUSPENSION_REASON, MIGRATIONS, NO_CREDENTIAL_REF_ROLE,
};
#[cfg(any(test, feature = "test-support"))]
pub use storage::{AuditRow, TriggerEvent};
#[cfg(any(test, feature = "test-support"))]
pub use transport::{MockResponse, MockTransport};
pub use transport::{
    Retryability, TransmissionState, Transport, TransportRequest, TransportResponse,
};

pub mod secret_input;

pub mod grant_refusal;
pub use storage::invoke_audit;
pub mod email;
